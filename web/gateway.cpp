#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr std::size_t kHeaderMax = 8192;
constexpr std::size_t kWsMax = 9u << 20; // 略大于协议单帧上限，多出来的是网页套接字自己的头
constexpr std::size_t kBufMax = 1u << 20;
const char* kWsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// 读环境变量。没设或是空串时用 def。
std::string env_or(const char* key, const char* def) {
    const char* v = std::getenv(key);
    if (!v || !*v) return def;
    return v;
}

// 小写一份副本，用来比较 HTTP 头的名字。
std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// 去掉首尾空白。
std::string trim(const std::string& s) {
    std::size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    std::size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

// 标准 Base64。WebSocket 握手只拿它编码 20 字节的 SHA1。
std::string base64(const unsigned char* p, std::size_t n) {
    static const char* tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((n + 2) / 3 * 4);
    for (std::size_t i = 0; i < n; i += 3) {
        unsigned v = static_cast<unsigned>(p[i]) << 16;
        int pad = 2;
        if (i + 1 < n) {
            v |= static_cast<unsigned>(p[i + 1]) << 8;
            pad = 1;
        }
        if (i + 2 < n) {
            v |= static_cast<unsigned>(p[i + 2]);
            pad = 0;
        }
        out.push_back(tab[(v >> 18) & 63]);
        out.push_back(tab[(v >> 12) & 63]);
        out.push_back(pad == 2 ? '=' : tab[(v >> 6) & 63]);
        out.push_back(pad >= 1 ? '=' : tab[v & 63]);
    }
    return out;
}

// 小帧立刻发出去，避免网页端的心跳被攒住。
void set_nodelay(int fd) {
    int opt = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
}

// 代理循环要同时看两端，套接字改成读不到就立刻返回。
bool set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

// 阻塞地把整段写完。握手和页面还在阻塞的 TLS 连接上，用这个。
bool ssl_write_all(SSL* ssl, const std::string& data) {
    std::size_t off = 0;
    while (off < data.size()) {
        int n = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
        return false;
    }
    return true;
}

// 把 buf 尽量写完。对端关掉或出错返回 false。EAGAIN 时返回 true，并留下还没写的部分。
bool write_some(int fd, std::string& buf) {
    while (!buf.empty()) {
        ssize_t n = ::send(fd, buf.data(), buf.size(), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
            return false;
        }
        if (n == 0) return false;
        buf.erase(0, static_cast<std::size_t>(n));
    }
    return true;
}

// 读一些字节追加到 buf。返回 1 表示读到了，0 表示此刻没有，-1 表示对端关闭或出错。
int read_some(int fd, std::string& buf) {
    char tmp[16384];
    ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    if (n == 0) return -1;
    buf.append(tmp, static_cast<std::size_t>(n));
    return 1;
}

// 阻塞读到 HTTP 头结束。头太长返回 false。头后面多读到的字节放进 rest。
bool read_http_head(SSL* ssl, std::string& head, std::string& rest) {
    std::string acc;
    char tmp[1024];
    while (acc.find("\r\n\r\n") == std::string::npos) {
        if (acc.size() > kHeaderMax) return false;
        int n = SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)));
        if (n <= 0) return false;
        acc.append(tmp, static_cast<std::size_t>(n));
    }
    auto pos = acc.find("\r\n\r\n");
    head = acc.substr(0, pos);
    rest = acc.substr(pos + 4);
    return true;
}

// 拼一条短 HTTP 响应。body 按原始字节附在头后面。
std::string http_msg(int code, const std::string& reason, const std::string& type, const std::string& body) {
    std::ostringstream o;
    o << "HTTP/1.1 " << code << ' ' << reason << "\r\n"
      << "Content-Type: " << type << "\r\n"
      << "Content-Length: " << body.size() << "\r\n"
      << "Cache-Control: no-cache\r\n"
      << "Connection: close\r\n\r\n"
      << body;
    return o.str();
}

// 读整个文件。打不开返回 false。网页文件都很小，一次读完。
bool read_file(const std::string& path, std::string& body) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    body = ss.str();
    return true;
}

// 只允许这几个页面文件，避免用 .. 读到目录外面。
bool static_file(const std::string& root, const std::string& path, std::string& file, std::string& type) {
    if (path == "/" || path == "/index.html") {
        file = root + "/index.html";
        type = "text/html; charset=utf-8";
        return true;
    }
    if (path == "/app.js" || path == "/proto.js" || path == "/store.js" || path == "/e2e.js") {
        file = root + path;
        type = "text/javascript; charset=utf-8";
        return true;
    }
    if (path == "/style.css") {
        file = root + "/style.css";
        type = "text/css; charset=utf-8";
        return true;
    }
    return false;
}

// 组一个发给浏览器的 WebSocket 帧。服务器发给浏览器的帧不打掩码。
std::string ws_frame(uint8_t opcode, const char* data, std::size_t n) {
    std::string s;
    s.push_back(static_cast<char>(0x80 | opcode));
    if (n < 126) {
        s.push_back(static_cast<char>(n));
    } else if (n <= 65535) {
        s.push_back(126);
        s.push_back(static_cast<char>((n >> 8) & 0xff));
        s.push_back(static_cast<char>(n & 0xff));
    } else {
        s.push_back(127);
        for (int i = 7; i >= 0; --i) s.push_back(static_cast<char>((n >> (8 * i)) & 0xff));
    }
    s.append(data, n);
    return s;
}

// 浏览器发来的 WebSocket 帧。载荷取出来交给 TCP，控制帧在这里处理。
struct WsIn {
    std::string buf;
    std::size_t off = 0;
    std::string frag;
    int frag_op = -1;
    bool failed = false;

    // 追加刚读到的字节，并把已经齐的帧拆出来。payloads 是要原样写进聊天 TCP 的字节。
    void feed(std::string& payloads, std::string& pongs) {
        while (!failed) {
            if (buf.size() - off < 2) break;
            auto b0 = static_cast<uint8_t>(buf[off]);
            auto b1 = static_cast<uint8_t>(buf[off + 1]);
            if (b0 & 0x70) {
                failed = true;
                break;
            } // 扩展位，本程序不使用
            bool fin = (b0 & 0x80) != 0;
            uint8_t op = b0 & 0x0f;
            bool masked = (b1 & 0x80) != 0;
            uint64_t len = b1 & 0x7f;
            std::size_t hdr = 2;
            if (len == 126) hdr += 2;
            else if (len == 127) hdr += 8;
            if (buf.size() - off < hdr) break;
            if (len == 126) {
                len = (static_cast<uint8_t>(buf[off + 2]) << 8) | static_cast<uint8_t>(buf[off + 3]);
            } else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; ++i) len = (len << 8) | static_cast<uint8_t>(buf[off + 2 + i]);
            }
            if (!masked) {
                failed = true;
                break;
            } // 浏览器发来的帧必须带掩码
            if (len > kWsMax) {
                failed = true;
                break;
            }
            hdr += 4;
            if (buf.size() - off < hdr + len) break;
            unsigned char mask[4];
            std::memcpy(mask, buf.data() + off + hdr - 4, 4);
            std::string data(len, '\0');
            for (uint64_t i = 0; i < len; ++i) {
                data[static_cast<std::size_t>(i)] = static_cast<char>(buf[off + hdr + i] ^ mask[i & 3]);
            }
            off += hdr + static_cast<std::size_t>(len);
            if (op >= 0x8) {
                if (!fin || data.size() > 125) {
                    failed = true;
                    break;
                }
                if (op == 0x8) {
                    failed = true;
                    break;
                } // 对端要关闭，结束这条转发
                if (op == 0x9) pongs += ws_frame(0xA, data.data(), data.size());
                continue;
            }
            if (op == 0) {
                if (frag_op < 0) {
                    failed = true;
                    break;
                }
                frag += data;
            } else if (op == 1 || op == 2) {
                if (frag_op >= 0) {
                    failed = true;
                    break;
                }
                frag_op = op;
                frag = std::move(data);
            } else {
                failed = true;
                break;
            }
            if (frag.size() > kWsMax) {
                failed = true;
                break;
            }
            if (fin) {
                payloads += frag;
                frag.clear();
                frag_op = -1;
            }
        }
        if (off > 4096 && off * 2 >= buf.size()) {
            buf.erase(0, off);
            off = 0;
        }
    }
};

// 连到聊天服务端。host 可以是 IP，也可以是 compose 里的服务名。
int dial(const std::string& host, int port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string ps = std::to_string(port);
    if (getaddrinfo(host.c_str(), ps.c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd >= 0) set_nodelay(fd);
    return fd;
}

// 把 "主机:端口" 拆开。端口缺了或不合法返回 false。
bool split_host(const std::string& s, std::string& host, int& port) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos || pos == 0) return false;
    host = s.substr(0, pos);
    int p = std::atoi(s.c_str() + pos + 1);
    if (p <= 0 || p > 65535) return false;
    port = p;
    return true;
}

// 往浏览器写一段。非阻塞时写不完就留下，并记下 TLS 要等读还是等写。返回 false 表示连接坏了。
bool tls_write_some(SSL* ssl, std::string& buf, int& wait_dir) {
    wait_dir = 0;
    while (!buf.empty()) {
        int n = SSL_write(ssl, buf.data(), static_cast<int>(buf.size()));
        if (n > 0) {
            buf.erase(0, static_cast<std::size_t>(n));
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ) {
            wait_dir = 1;
            return true;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            wait_dir = 2;
            return true;
        }
        return false;
    }
    return true;
}

// 从浏览器读一些字节。0 表示此刻没有，-1 表示关掉了。wait_dir 与 tls_write_some 相同。
int tls_read_some(SSL* ssl, std::string& buf, int& wait_dir) {
    wait_dir = 0;
    char tmp[16384];
    int n = SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)));
    if (n > 0) {
        buf.append(tmp, static_cast<std::size_t>(n));
        return 1;
    }
    int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ) {
        wait_dir = 1;
        return 0;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        wait_dir = 2;
        return 0;
    }
    return -1;
}

// 浏览器和聊天服务端之间来回搬字节。浏览器这一端已经是 TLS。任何一端关掉就结束。
void proxy(SSL* ssl, int upstream, const std::string& already) {
    int browser = SSL_get_fd(ssl);
    if (!set_nonblock(browser) || !set_nonblock(upstream)) return;
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    WsIn ws;
    ws.buf = already;
    std::string to_tcp;
    std::string to_ws;
    ws.feed(to_tcp, to_ws);
    bool ws_open = true;
    bool tcp_open = true;
    int tls_wait = 0; // 0 无，1 等浏览器可读，2 等浏览器可写
    while (!ws.failed && (ws_open || tcp_open || !to_tcp.empty() || !to_ws.empty())) {
        if (!to_ws.empty() && !tls_write_some(ssl, to_ws, tls_wait)) break;
        if (!to_tcp.empty() && !write_some(upstream, to_tcp)) break;
        if (SSL_pending(ssl) > 0 && ws_open && to_tcp.size() < kBufMax) {
            int n = tls_read_some(ssl, ws.buf, tls_wait);
            if (n < 0) ws_open = false;
            else if (n > 0) {
                ws.feed(to_tcp, to_ws);
                continue;
            }
        }
        pollfd pf[2]{};
        pf[0].fd = browser;
        pf[1].fd = upstream;
        if (tls_wait == 1) pf[0].events |= POLLIN;
        else if (tls_wait == 2 || !to_ws.empty()) pf[0].events |= POLLOUT;
        else if (ws_open && to_tcp.size() < kBufMax) pf[0].events |= POLLIN;
        if (tcp_open && to_ws.size() < kBufMax) pf[1].events |= POLLIN;
        if (!to_tcp.empty()) pf[1].events |= POLLOUT;
        int rc = poll(pf, 2, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        tls_wait = 0;
        if (pf[0].revents & (POLLIN | POLLOUT)) {
            if (ws_open && to_tcp.size() < kBufMax && (pf[0].revents & POLLIN)) {
                int n = tls_read_some(ssl, ws.buf, tls_wait);
                if (n < 0) ws_open = false;
                else if (n > 0) ws.feed(to_tcp, to_ws);
            }
        }
        if (pf[1].revents & POLLIN) {
            std::string chunk;
            int n = read_some(upstream, chunk);
            if (n < 0) tcp_open = false;
            else if (!chunk.empty()) to_ws += ws_frame(0x2, chunk.data(), chunk.size());
        }
        if ((pf[0].revents & (POLLERR | POLLHUP | POLLNVAL)) && !(pf[0].revents & POLLIN)) ws_open = false;
        if ((pf[1].revents & (POLLERR | POLLHUP | POLLNVAL)) && !(pf[1].revents & POLLIN)) tcp_open = false;
        if (!ws_open && !tcp_open) break;
        if (!ws_open && to_tcp.empty() && to_ws.empty()) break;
        if (!tcp_open && to_ws.empty() && to_tcp.empty()) break;
    }
}

// 处理一条已经握完 TLS 的浏览器连接。普通页面直接回文件，/ws 则转接到聊天服务端。
void handle_client(SSL* ssl, const std::string& root, const std::string& up_host, int up_port) {
    std::string head, rest;
    if (!read_http_head(ssl, head, rest)) return;
    std::istringstream lines(head);
    std::string req;
    if (!std::getline(lines, req)) return;
    if (!req.empty() && req.back() == '\r') req.pop_back();
    std::istringstream rl(req);
    std::string method, target, version;
    rl >> method >> target >> version;
    auto q = target.find('?');
    if (q != std::string::npos) target.erase(q);

    std::string upgrade, wskey;
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = lower_copy(trim(line.substr(0, colon)));
        std::string value = trim(line.substr(colon + 1));
        if (name == "upgrade") upgrade = lower_copy(value);
        else if (name == "sec-websocket-key") wskey = value;
    }

    if (method == "GET" && target == "/ws" && upgrade == "websocket") {
        if (wskey.empty()) {
            ssl_write_all(ssl, http_msg(400, "Bad Request", "text/plain; charset=utf-8", "缺少握手密钥\n"));
            return;
        }
        std::string src = wskey + kWsMagic;
        unsigned char dig[SHA_DIGEST_LENGTH];
        SHA1(reinterpret_cast<const unsigned char*>(src.data()), src.size(), dig);
        std::string accept = base64(dig, SHA_DIGEST_LENGTH);
        std::string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n";
        if (!ssl_write_all(ssl, resp)) return;
        int up = dial(up_host, up_port);
        if (up < 0) {
            std::cerr << "网页端连不上聊天服务 " << up_host << ':' << up_port << std::endl;
            return;
        }
        proxy(ssl, up, rest);
        close(up);
        return;
    }

    if (method != "GET") {
        ssl_write_all(ssl, http_msg(405, "Method Not Allowed", "text/plain; charset=utf-8", "不支持这个方法\n"));
        return;
    }
    std::string file, type, body;
    if (!static_file(root, target, file, type) || !read_file(file, body)) {
        ssl_write_all(ssl, http_msg(404, "Not Found", "text/plain; charset=utf-8", "没有这个页面\n"));
        return;
    }
    ssl_write_all(ssl, http_msg(200, "OK", type, body));
}

// 在 port 上监听所有网卡。失败返回 -1。
int listen_on(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 || listen(fd, 128) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

} // namespace

// 提供网页，并把 /ws 上的字节原样转到聊天服务端的 TCP。程序不解析聊天内容。
// 页面走 TLS，浏览器才能使用加密接口。证书由启动脚本生成，浏览器会提示不受信任。
int main() {
    signal(SIGPIPE, SIG_IGN);
    OPENSSL_init_ssl(0, nullptr);
    std::string root = env_or("TCPCHAT_WEB_ROOT", "/app/static");
    std::string upstream = env_or("TCPCHAT_UPSTREAM", "127.0.0.1:8080");
    std::string cert = env_or("TCPCHAT_CERT", "/app/cert/cert.pem");
    std::string key = env_or("TCPCHAT_KEY", "/app/cert/key.pem");
    int web_port = std::atoi(env_or("TCPCHAT_WEB_PORT", "8081").c_str());
    std::string up_host;
    int up_port = 0;
    if (web_port <= 0 || web_port > 65535 || !split_host(upstream, up_host, up_port)) {
        std::cerr << "网页端地址或转发目标不合法" << std::endl;
        return 1;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 || SSL_CTX_use_certificate_file(ctx, cert.c_str(), SSL_FILETYPE_PEM) != 1 || SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1) {
        std::cerr << "网页端证书打不开" << std::endl;
        return 1;
    }
    int listen_fd = listen_on(web_port);
    if (listen_fd < 0) {
        std::cerr << "网页端监听失败，端口 " << web_port << std::endl;
        return 1;
    }
    std::cerr << "网页端已在端口 " << web_port << "，转发到 " << up_host << ':' << up_port << std::endl;
    while (true) {
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd < 0) {
            if (errno == EINTR) continue;
            std::cerr << "网页端接受连接失败" << std::endl;
            continue;
        }
        set_nodelay(fd);
        std::thread([fd, ctx, root, up_host, up_port] {
            SSL* ssl = SSL_new(ctx);
            if (!ssl) {
                close(fd);
                return;
            }
            SSL_set_fd(ssl, fd);
            try {
                if (SSL_accept(ssl) == 1) handle_client(ssl, root, up_host, up_port);
            } catch (...) {
                std::cerr << "网页端处理连接时出错" << std::endl;
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(fd);
        }).detach();
    }
}
