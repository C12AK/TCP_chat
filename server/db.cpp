#include "db.h"

#include "pass.h"
#include "sqlite3_min.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <map>
#include <stdexcept>
#include <unordered_set>

namespace {

thread_local Database* g_writer_owner = nullptr;

bool exec_on(sqlite3* db, const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

// 墙上时钟的毫秒数，写进用户创建时间和消息时间戳。
int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// 读文本列。NULL 当成空串。指针在下次 step 前有效，所以立刻拷走。
std::string col_text(sqlite3_stmt* st, int i) {
    auto* p = sqlite3_column_text(st, i);
    if (!p) return {};
    return reinterpret_cast<const char*>(p);
}

// 读 BLOB 列。同样立刻拷进 string，不能留着 SQLite 的内部指针。
std::string col_blob(sqlite3_stmt* st, int i) {
    const void* p = sqlite3_column_blob(st, i);
    int n = sqlite3_column_bytes(st, i);
    if (!p || n <= 0) return {};
    return std::string(static_cast<const char*>(p), static_cast<std::size_t>(n));
}

} // namespace

// 打开或创建库文件，建好用户、会话、消息、好友、群这几张表，并写入 id=1 的系统用户
Database::Database(const std::string& path, const Options& options) : options(options) {
    if (options.read_connection_count == 0) {
        throw std::invalid_argument("数据库读连接数必须大于 0");
    }
    if (options.message_batch_max_size == 0) {
        throw std::invalid_argument("消息提交批次上限必须大于 0");
    }
    const std::string busy_timeout = "PRAGMA busy_timeout=" +
                                     std::to_string(options.sqlite_busy_timeout_ms) + ";";
    std::filesystem::path p(path);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
        throw std::runtime_error("无法打开数据库");
    }

    exec_on(db, "PRAGMA journal_mode=WAL;");
    exec_on(db, "PRAGMA synchronous=NORMAL;");
    exec_on(db, busy_timeout.c_str());

    exec_on(db,
            "CREATE TABLE IF NOT EXISTS users ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " username TEXT UNIQUE NOT NULL,"
            " pass_salt BLOB NOT NULL,"
            " pass_hash BLOB NOT NULL,"
            " pubkey BLOB NOT NULL,"
            " created_ms INTEGER NOT NULL);");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS conversations ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " kind INTEGER NOT NULL,"
            " title TEXT NOT NULL,"
            " owner_id INTEGER NOT NULL,"
            " alive INTEGER NOT NULL DEFAULT 1);");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS conv_members ("
            " conv_id INTEGER NOT NULL,"
            " user_id INTEGER NOT NULL,"
            " PRIMARY KEY(conv_id, user_id));");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS messages ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " conv_id INTEGER NOT NULL,"
            " sender_id INTEGER NOT NULL,"
            " client_nonce INTEGER NOT NULL,"
            " ts_ms INTEGER NOT NULL,"
            " UNIQUE(sender_id, client_nonce));");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS message_copies ("
            " msg_id INTEGER NOT NULL,"
            " recipient_id INTEGER NOT NULL,"
            " ciphertext BLOB NOT NULL,"
            " PRIMARY KEY(msg_id, recipient_id));");
    exec_on(db, "CREATE INDEX IF NOT EXISTS idx_copies_user ON message_copies(recipient_id, msg_id);");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS read_cursors ("
            " user_id INTEGER NOT NULL,"
            " conv_id INTEGER NOT NULL,"
            " last_read_id INTEGER NOT NULL,"
            " PRIMARY KEY(user_id, conv_id));");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS friend_requests ("
            " from_id INTEGER NOT NULL,"
            " to_id INTEGER NOT NULL,"
            " PRIMARY KEY(from_id, to_id));");
    exec_on(db,
            "CREATE TABLE IF NOT EXISTS friends ("
            " a INTEGER NOT NULL,"
            " b INTEGER NOT NULL,"
            " conv_id INTEGER NOT NULL,"
            " PRIMARY KEY(a, b));");

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db, "SELECT id FROM users WHERE id=1", -1, &st, nullptr);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW) {
        std::string salt, hash;
        std::string secret(32, '\x5a');
        if (!make_pass_hash(secret, salt, hash)) throw std::runtime_error("系统账号初始化失败");
        sqlite3_prepare_v2(db,
                           "INSERT INTO users(id, username, pass_salt, pass_hash, pubkey, created_ms)"
                           " VALUES(1, '系统', ?, ?, ?, ?)",
                           -1, &st, nullptr);
        std::string pub(32, '\0');
        sqlite3_bind_blob(st, 1, salt.data(), static_cast<int>(salt.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, hash.data(), static_cast<int>(hash.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, pub.data(), 32, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, now_ms());
        if (sqlite3_step(st) != SQLITE_DONE) {
            sqlite3_finalize(st);
            throw std::runtime_error("系统账号初始化失败");
        }
        sqlite3_finalize(st);
    }

    read_conns.reserve(options.read_connection_count);
    try {
        for (std::size_t i = 0; i < options.read_connection_count; ++i) {
            auto conn = std::make_unique<ReadConn>();
            if (sqlite3_open(path.c_str(), &conn->db) != SQLITE_OK) {
                throw std::runtime_error("无法打开数据库读连接");
            }
            exec_on(conn->db, busy_timeout.c_str());
            exec_on(conn->db, "PRAGMA query_only=ON;");
            read_conns.push_back(std::move(conn));
        }
        writer_thread = std::thread([this] { writer_loop(); });
    } catch (...) {
        for (auto& conn : read_conns) {
            if (conn->db) sqlite3_close(conn->db);
        }
        read_conns.clear();
        sqlite3_close(db);
        db = nullptr;
        throw;
    }
}

// 关闭库文件。
Database::~Database() {
    flush_writes();
    {
        std::lock_guard lock(writer_queue_mu);
        writer_stopping = true;
    }
    writer_queue_cv.notify_all();
    if (writer_thread.joinable()) writer_thread.join();
    for (auto& conn : read_conns) {
        if (conn->db) sqlite3_close(conn->db);
    }
    read_conns.clear();
    if (db) sqlite3_close(db);
}

// 执行不带参数的 SQL。错误串由 SQLite 分配，用完必须 free。
bool Database::exec(const char* sql) {
    return exec_on(db, sql);
}

bool Database::on_writer_thread() const {
    return g_writer_owner == this;
}

Database::ReadLease Database::acquire_read() {
    const std::size_t count = read_conns.size();
    const std::size_t start = next_read.fetch_add(1, std::memory_order_relaxed) % count;
    for (std::size_t i = 0; i < count; ++i) {
        ReadConn& conn = *read_conns[(start + i) % count];
        std::unique_lock lock(conn.mu, std::try_to_lock);
        if (lock.owns_lock()) return ReadLease{std::move(lock), conn.db};
    }
    ReadConn& conn = *read_conns[start];
    std::unique_lock lock(conn.mu);
    return ReadLease{std::move(lock), conn.db};
}

void Database::enqueue_write(std::function<void()> job) {
    {
        std::lock_guard lock(writer_queue_mu);
        write_jobs.push_back(std::move(job));
    }
    writer_queue_cv.notify_one();
}

void Database::flush_writes() {
    std::unique_lock lock(writer_queue_mu);
    writer_idle_cv.wait(lock, [this] {
        return writer_active == 0 && write_jobs.empty() && message_jobs.empty();
    });
}

void Database::submit_message(MessageWrite message, MessageCallback done) {
    bool stopping = false;
    {
        std::lock_guard lock(writer_queue_mu);
        stopping = writer_stopping;
        if (!stopping) {
            PendingMessage pending;
            pending.message = std::move(message);
            pending.done = std::move(done);
            message_jobs.push_back(std::move(pending));
        }
    }
    if (stopping) {
        MessageResult result;
        result.err = "数据库正在关闭";
        result.copies = std::move(message.copies);
        if (done) done(std::move(result));
        return;
    }
    writer_queue_cv.notify_one();
}

void Database::writer_loop() {
    g_writer_owner = this;
    while (true) {
        std::function<void()> job;
        std::vector<PendingMessage> batch;
        {
            std::unique_lock lock(writer_queue_mu);
            writer_queue_cv.wait(lock, [this] {
                return writer_stopping || !write_jobs.empty() || !message_jobs.empty();
            });

            if (!write_jobs.empty()) {
                job = std::move(write_jobs.front());
                write_jobs.pop_front();
                ++writer_active;
            } else if (message_jobs.empty()) {
                if (writer_stopping) break;
                continue;
            } else {
                const auto deadline =
                    std::chrono::steady_clock::now() + options.message_batch_max_wait;
                writer_queue_cv.wait_until(lock, deadline, [this] {
                    return writer_stopping ||
                           message_jobs.size() >= options.message_batch_max_size ||
                           !write_jobs.empty();
                });
                if (!write_jobs.empty()) continue;

                const std::size_t take =
                    std::min(options.message_batch_max_size, message_jobs.size());
                batch.reserve(take);
                for (std::size_t i = 0; i < take; ++i) {
                    batch.push_back(std::move(message_jobs.front()));
                    message_jobs.pop_front();
                }
                ++writer_active;
            }
        }

        if (job) {
            job();
        } else {
            process_message_batch(batch);
        }

        {
            std::lock_guard lock(writer_queue_mu);
            --writer_active;
            if (writer_active == 0 && write_jobs.empty() && message_jobs.empty()) {
                writer_idle_cv.notify_all();
            }
        }
    }
    g_writer_owner = nullptr;
}

bool Database::insert_message_rows(uint64_t conv_id, uint64_t sender_id, uint64_t nonce,
                                   uint64_t ts_ms, const std::vector<MemberSeal>& copies,
                                   uint64_t& msg_id, std::string& err) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db,
                       "INSERT INTO messages(conv_id, sender_id, client_nonce, ts_ms) VALUES(?, ?, ?, ?)",
                       -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
    sqlite3_bind_int64(st, 2, static_cast<long long>(sender_id));
    sqlite3_bind_int64(st, 3, static_cast<long long>(nonce));
    sqlite3_bind_int64(st, 4, static_cast<long long>(ts_ms));
    if (sqlite3_step(st) != SQLITE_DONE) {
        sqlite3_finalize(st);
        err = "消息写入失败";
        return false;
    }
    sqlite3_finalize(st);
    msg_id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db));

    sqlite3_prepare_v2(db, "INSERT INTO message_copies(msg_id, recipient_id, ciphertext) VALUES(?, ?, ?)",
                       -1, &st, nullptr);
    for (const auto& c : copies) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, static_cast<long long>(msg_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(c.user_id));
        sqlite3_bind_blob(st, 3, c.ciphertext.data(), static_cast<int>(c.ciphertext.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(st) != SQLITE_DONE) {
            sqlite3_finalize(st);
            err = "消息写入失败";
            return false;
        }
    }
    sqlite3_finalize(st);
    return true;
}

void Database::process_message_batch(std::vector<PendingMessage>& batch) {
    std::vector<MessageResult> results(batch.size());
    std::vector<bool> need_insert(batch.size(), false);
    std::vector<std::size_t> duplicate_of(batch.size(), static_cast<std::size_t>(-1));
    std::map<std::pair<uint64_t, uint64_t>, std::size_t> seen_in_batch;

    {
        std::lock_guard lock(mu);
        for (std::size_t i = 0; i < batch.size(); ++i) {
            const MessageWrite& m = batch[i].message;
            int kind = 0;
            int alive = 0;
            sqlite3_stmt* st = nullptr;
            sqlite3_prepare_v2(db, "SELECT kind, alive FROM conversations WHERE id=?", -1, &st, nullptr);
            sqlite3_bind_int64(st, 1, static_cast<long long>(m.conv_id));
            bool conv_ok = sqlite3_step(st) == SQLITE_ROW;
            if (conv_ok) {
                kind = static_cast<int>(sqlite3_column_int64(st, 0));
                alive = static_cast<int>(sqlite3_column_int64(st, 1));
            }
            sqlite3_finalize(st);
            if (!conv_ok || alive != 1 || kind == 2) {
                results[i].err = "不能往这个会话发消息";
                continue;
            }

            std::unordered_set<uint64_t> members_set;
            sqlite3_prepare_v2(db, "SELECT user_id FROM conv_members WHERE conv_id=?", -1, &st, nullptr);
            sqlite3_bind_int64(st, 1, static_cast<long long>(m.conv_id));
            while (sqlite3_step(st) == SQLITE_ROW) {
                members_set.insert(static_cast<uint64_t>(sqlite3_column_int64(st, 0)));
            }
            sqlite3_finalize(st);
            if (!members_set.contains(m.sender_id)) {
                results[i].err = "不能往这个会话发消息";
                continue;
            }
            if (m.copies.size() != members_set.size()) {
                results[i].err = "请为每位成员各封一份";
                continue;
            }
            std::unordered_set<uint64_t> recipients;
            bool recipients_ok = true;
            for (const auto& copy : m.copies) {
                if (!recipients.insert(copy.user_id).second ||
                    !members_set.contains(copy.user_id)) {
                    recipients_ok = false;
                    break;
                }
            }
            if (!recipients_ok) {
                results[i].err = "收件人不是会话成员";
                continue;
            }

            sqlite3_prepare_v2(db, "SELECT id FROM messages WHERE sender_id=? AND client_nonce=?", -1, &st, nullptr);
            sqlite3_bind_int64(st, 1, static_cast<long long>(m.sender_id));
            sqlite3_bind_int64(st, 2, static_cast<long long>(m.nonce));
            if (sqlite3_step(st) == SQLITE_ROW) {
                results[i].ok = true;
                results[i].dup = true;
                results[i].msg_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
                sqlite3_finalize(st);
                continue;
            }
            sqlite3_finalize(st);

            const std::pair<uint64_t, uint64_t> key{m.sender_id, m.nonce};
            auto [it, inserted] = seen_in_batch.emplace(key, i);
            if (!inserted) {
                results[i].ok = true;
                results[i].dup = true;
                duplicate_of[i] = it->second;
                continue;
            }
            results[i].ok = true;
            need_insert[i] = true;
        }

        bool transaction = false;
        for (bool needed : need_insert) {
            if (needed) {
                transaction = exec("BEGIN IMMEDIATE");
                break;
            }
        }
        if (transaction) {
            for (std::size_t i = 0; i < batch.size(); ++i) {
                if (!need_insert[i]) continue;
                exec("SAVEPOINT insert_message");
                uint64_t msg_id = 0;
                std::string err;
                const MessageWrite& m = batch[i].message;
                if (!insert_message_rows(m.conv_id, m.sender_id, m.nonce, m.ts_ms, m.copies, msg_id, err)) {
                    exec("ROLLBACK TO insert_message");
                    exec("RELEASE insert_message");
                    results[i].ok = false;
                    results[i].err = std::move(err);
                } else {
                    exec("RELEASE insert_message");
                    results[i].msg_id = msg_id;
                }
            }
            if (!exec("COMMIT")) {
                exec("ROLLBACK");
                for (std::size_t i = 0; i < batch.size(); ++i) {
                    if (need_insert[i]) {
                        results[i].ok = false;
                        results[i].msg_id = 0;
                        results[i].err = "消息提交失败";
                    }
                }
            }
        } else {
            for (std::size_t i = 0; i < batch.size(); ++i) {
                if (need_insert[i]) {
                    results[i].ok = false;
                    results[i].err = "消息写入失败";
                }
            }
        }

        for (std::size_t i = 0; i < batch.size(); ++i) {
            const std::size_t source = duplicate_of[i];
            if (source == static_cast<std::size_t>(-1)) continue;
            if (results[source].ok) {
                results[i].msg_id = results[source].msg_id;
            } else {
                results[i].ok = false;
                results[i].dup = false;
                results[i].err = results[source].err;
            }
        }
    }

    for (std::size_t i = 0; i < batch.size(); ++i) {
        results[i].copies = std::move(batch[i].message.copies);
        MessageCallback done = std::move(batch[i].done);
        if (done) {
            try {
                done(std::move(results[i]));
            } catch (...) {
            }
        }
    }
}

// 校验用户名、口令和公钥，写入 users，并给这个用户建一条系统会话。失败原因放进 err。
bool Database::register_user(const std::string& username, const std::string& password,
                             const std::string& pubkey, uint64_t& out_id, std::string& err) {
    if (username.empty() || username.size() > 500 || username == "系统") {
        err = "用户名不合法";
        return false;
    }
    if (password.empty() || password.size() > 128) {
        err = "密码不合法";
        return false;
    }
    if (pubkey.size() != 32) {
        err = "公钥长度不对";
        return false;
    }

    std::string salt, hash;
    if (!make_pass_hash(password, salt, hash)) {
        err = "口令处理失败";
        return false;
    }

    return run_write([&] {
        std::lock_guard lock(mu);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db,
                           "INSERT INTO users(username, pass_salt, pass_hash, pubkey, created_ms)"
                           " VALUES(?, ?, ?, ?, ?)",
                           -1, &st, nullptr);
        sqlite3_bind_text(st, 1, username.data(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, salt.data(), static_cast<int>(salt.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, hash.data(), static_cast<int>(hash.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 4, pubkey.data(), static_cast<int>(pubkey.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 5, now_ms());
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_CONSTRAINT) {
            err = "用户名已存在"; // username 有 UNIQUE
            return false;
        }
        if (rc != SQLITE_DONE) {
            err = "注册失败";
            return false;
        }
        out_id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db));
        ensure_system_conv(out_id);
        return true;
    });
}

// 按用户名取出盐和哈希并核对。系统账号一律失败，且不区分「没有此人」和「口令错」。
bool Database::verify_login(const std::string& username, const std::string& password,
                            User& out, std::string& err) {
    std::string salt, hash;
    {
        auto lease = acquire_read();
        sqlite3* rdb = lease.db;
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(rdb, "SELECT id, username, pass_salt, pass_hash, pubkey FROM users WHERE username=?",
                           -1, &st, nullptr);
        sqlite3_bind_text(st, 1, username.data(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc != SQLITE_ROW) {
            sqlite3_finalize(st);
            err = "用户名或密码错误";
            return false;
        }
        out.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        out.username = col_text(st, 1);
        salt = col_blob(st, 2);
        hash = col_blob(st, 3);
        out.pubkey = col_blob(st, 4);
        sqlite3_finalize(st);
    }
    if (out.id == kSystemId || !check_pass_hash(password, salt, hash)) {
        err = "用户名或密码错误";
        return false;
    }
    return true;
}

// 按 id 取用户名和公钥。找不到返回 false。
bool Database::user_by_id(uint64_t id, User& out) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT id, username, pubkey FROM users WHERE id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(id));
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return false;
    }
    out.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    out.username = col_text(st, 1);
    out.pubkey = col_blob(st, 2);
    sqlite3_finalize(st);
    return true;
}

// 按完整用户名取 id 和公钥。找不到返回 false。
bool Database::user_by_name(const std::string& username, User& out) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT id, username, pubkey FROM users WHERE username=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, username.data(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return false;
    }
    out.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    out.username = col_text(st, 1);
    out.pubkey = col_blob(st, 2);
    sqlite3_finalize(st);
    return true;
}

// 找到或创建该用户和「系统」的会话。调用方已经持有 mu，这里不再加锁。
uint64_t Database::ensure_system_conv(uint64_t user_id) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db,
                       "SELECT c.id FROM conversations c JOIN conv_members m ON m.conv_id=c.id"
                       " WHERE c.kind=2 AND m.user_id=?",
                       -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(user_id));
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        uint64_t id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
        return id;
    }
    sqlite3_finalize(st);

    sqlite3_prepare_v2(db, "INSERT INTO conversations(kind, title, owner_id, alive) VALUES(2, '系统', 1, 1)",
                       -1, &st, nullptr);
    sqlite3_step(st);
    sqlite3_finalize(st);
    uint64_t conv = static_cast<uint64_t>(sqlite3_last_insert_rowid(db));

    sqlite3_prepare_v2(db, "INSERT INTO conv_members(conv_id, user_id) VALUES(?, ?)", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv));
    sqlite3_bind_int64(st, 2, static_cast<long long>(kSystemId));
    sqlite3_step(st);
    sqlite3_reset(st);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv));
    sqlite3_bind_int64(st, 2, static_cast<long long>(user_id));
    sqlite3_step(st);
    sqlite3_finalize(st);
    return conv;
}

// 对外入口：加锁后交给 ensure_system_conv。
uint64_t Database::system_conv(uint64_t user_id) {
    return run_write([&] {
        std::lock_guard lock(mu);
        return ensure_system_conv(user_id);
    });
}

// 列出这个用户还在里面、且会话仍然有效的那些会话，并填上已读位置和最新消息 id。
std::vector<Database::Conv> Database::list_convs(uint64_t user_id) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    std::vector<Conv> out;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb,
                       "SELECT c.id, c.kind, c.title, c.owner_id FROM conversations c"
                       " JOIN conv_members m ON m.conv_id=c.id"
                       " WHERE m.user_id=? AND c.alive=1 ORDER BY c.id",
                       -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(user_id));
    while (sqlite3_step(st) == SQLITE_ROW) {
        Conv c;
        c.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        c.kind = static_cast<int>(sqlite3_column_int64(st, 1));
        c.title = col_text(st, 2);
        c.owner_id = static_cast<uint64_t>(sqlite3_column_int64(st, 3));
        out.push_back(c);
    }
    sqlite3_finalize(st);

    for (auto& c : out) {
        if (c.kind == 0) { // 私聊标题换成对方用户名，建会话时标题是空的
            sqlite3_prepare_v2(rdb,
                               "SELECT u.username FROM conv_members m JOIN users u ON u.id=m.user_id"
                               " WHERE m.conv_id=? AND m.user_id<>?",
                               -1, &st, nullptr);
            sqlite3_bind_int64(st, 1, static_cast<long long>(c.id));
            sqlite3_bind_int64(st, 2, static_cast<long long>(user_id));
            if (sqlite3_step(st) == SQLITE_ROW) c.title = col_text(st, 0);
            sqlite3_finalize(st);
        }

        sqlite3_prepare_v2(rdb, "SELECT last_read_id FROM read_cursors WHERE user_id=? AND conv_id=?",
                           -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(user_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(c.id));
        if (sqlite3_step(st) == SQLITE_ROW) c.last_read_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);

        sqlite3_prepare_v2(rdb, "SELECT COALESCE(MAX(id),0) FROM messages WHERE conv_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(c.id));
        if (sqlite3_step(st) == SQLITE_ROW) c.latest_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
    }
    return out;
}

// 读取会话种类和群主。会话不存在或已经关闭（alive=0）时返回 false。
bool Database::conv_kind(uint64_t conv_id, int& kind, uint64_t& owner_id) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT kind, owner_id, alive FROM conversations WHERE id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return false;
    }
    kind = static_cast<int>(sqlite3_column_int64(st, 0));
    owner_id = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
    int alive = static_cast<int>(sqlite3_column_int64(st, 2));
    sqlite3_finalize(st);
    return alive == 1;
}

// 这个用户现在是否还在该会话的成员表里。
bool Database::is_member(uint64_t conv_id, uint64_t user_id) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT 1 FROM conv_members WHERE conv_id=? AND user_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
    sqlite3_bind_int64(st, 2, static_cast<long long>(user_id));
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW;
}

// 当前成员 id 列表。退群或解散之后，离开的人不会出现在这里。
std::vector<uint64_t> Database::members(uint64_t conv_id) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    std::vector<uint64_t> ids;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT user_id FROM conv_members WHERE conv_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
    while (sqlite3_step(st) == SQLITE_ROW) ids.push_back(static_cast<uint64_t>(sqlite3_column_int64(st, 0)));
    sqlite3_finalize(st);
    return ids;
}

// 写入一条消息的多份密文。同一发送者的 nonce 已存在则返回旧 id，并把 dup 设为 true。
bool Database::insert_message(uint64_t conv_id, uint64_t sender_id, uint64_t nonce, uint64_t ts_ms,
                              const std::vector<MemberSeal>& copies, uint64_t& msg_id, bool& dup,
                              std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        dup = false;
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "SELECT id FROM messages WHERE sender_id=? AND client_nonce=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(sender_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(nonce));
        if (sqlite3_step(st) == SQLITE_ROW) {
            msg_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            sqlite3_finalize(st);
            dup = true;
            return true;
        }
        sqlite3_finalize(st);

        if (!exec("BEGIN IMMEDIATE")) {
            err = "消息写入失败";
            return false;
        }
        if (!insert_message_rows(conv_id, sender_id, nonce, ts_ms, copies, msg_id, err)) {
            exec("ROLLBACK");
            return false;
        }
        if (!exec("COMMIT")) {
            exec("ROLLBACK");
            msg_id = 0;
            err = "消息提交失败";
            return false;
        }
        return true;
    });
}

// 该用户 id 大于 after_id 的密文，按消息 id 升序，最多 limit 条。不看会话是否还活着。
std::vector<Database::Copy> Database::sync_for(uint64_t user_id, uint64_t after_id, int limit) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    std::vector<Copy> out;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb,
                       "SELECT m.id, m.conv_id, m.sender_id, m.ts_ms, c.ciphertext"
                       " FROM message_copies c JOIN messages m ON m.id=c.msg_id"
                       " WHERE c.recipient_id=? AND m.id>? ORDER BY m.id LIMIT ?",
                       -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(user_id));
    sqlite3_bind_int64(st, 2, static_cast<long long>(after_id));
    sqlite3_bind_int64(st, 3, limit);
    while (sqlite3_step(st) == SQLITE_ROW) {
        Copy c;
        c.msg_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        c.conv_id = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
        c.sender_id = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
        c.ts_ms = static_cast<uint64_t>(sqlite3_column_int64(st, 3));
        c.ciphertext = col_blob(st, 4);
        out.push_back(std::move(c));
    }
    sqlite3_finalize(st);
    return out;
}

// 查出这条消息属于哪个会话、是谁发的。回执要转给原发送者时用。
bool Database::message_info(uint64_t msg_id, uint64_t& conv_id, uint64_t& sender_id) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT conv_id, sender_id FROM messages WHERE id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(msg_id));
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return false;
    }
    conv_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    sender_id = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
    sqlite3_finalize(st);
    return true;
}

// 把已读位置推进到 msg_id。已有更大的游标时保持不动，旧回执不能把它拉回去。
bool Database::set_read(uint64_t user_id, uint64_t conv_id, uint64_t msg_id) {
    return run_write([&] {
        std::lock_guard lock(mu);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db,
                           "INSERT INTO read_cursors(user_id, conv_id, last_read_id) VALUES(?, ?, ?)"
                           " ON CONFLICT(user_id, conv_id) DO UPDATE SET"
                           " last_read_id=MAX(last_read_id, excluded.last_read_id)",
                           -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(user_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 3, static_cast<long long>(msg_id));
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        return rc == SQLITE_DONE;
    });
}

// 编号不超过 msg_id 的消息，发送者里去掉正在读的这个人。同一个人只出现一次。
std::vector<uint64_t> Database::senders_up_to(uint64_t conv_id, uint64_t msg_id, uint64_t except_user) {
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    std::vector<uint64_t> ids;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb,
                       "SELECT DISTINCT sender_id FROM messages WHERE conv_id=? AND id<=? AND sender_id!=?",
                       -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
    sqlite3_bind_int64(st, 2, static_cast<long long>(msg_id));
    sqlite3_bind_int64(st, 3, static_cast<long long>(except_user));
    while (sqlite3_step(st) == SQLITE_ROW) ids.push_back(static_cast<uint64_t>(sqlite3_column_int64(st, 0)));
    sqlite3_finalize(st);
    return ids;
}

// 按完整用户名查人，并把和自己的关系写入 relation：0 无，1 已申请，2 待我处理，3 好友，4 自己。
bool Database::search_user(uint64_t self, const std::string& username, User& out, int& relation) {
    if (!user_by_name(username, out)) return false;
    if (out.id == self) {
        relation = 4;
        return true;
    }
    auto lease = acquire_read();
    sqlite3* rdb = lease.db;
    uint64_t a = std::min(self, out.id); // 好友行只存 a < b，谁先申请都是同一行
    uint64_t b = std::max(self, out.id);
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(rdb, "SELECT 1 FROM friends WHERE a=? AND b=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(a));
    sqlite3_bind_int64(st, 2, static_cast<long long>(b));
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_finalize(st);
        relation = 3;
        return true;
    }
    sqlite3_finalize(st);

    sqlite3_prepare_v2(rdb, "SELECT 1 FROM friend_requests WHERE from_id=? AND to_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(self));
    sqlite3_bind_int64(st, 2, static_cast<long long>(out.id));
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_finalize(st);
        relation = 1;
        return true;
    }
    sqlite3_finalize(st);

    sqlite3_prepare_v2(rdb, "SELECT 1 FROM friend_requests WHERE from_id=? AND to_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, static_cast<long long>(out.id));
    sqlite3_bind_int64(st, 2, static_cast<long long>(self));
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_finalize(st);
        relation = 2;
        return true;
    }
    sqlite3_finalize(st);
    relation = 0;
    return true;
}

// 记下 from 向 to 发出的申请。已是好友、已经申请过、或目标是自己和系统，都失败。
bool Database::add_request(uint64_t from, uint64_t to, std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        if (from == to || to == kSystemId || from == kSystemId) {
            err = "不能添加该用户";
            return false;
        }
        User u;
        if (!user_by_id(to, u)) {
            err = "没有这个用户";
            return false;
        }
        int rel = 0;
        User found;
        search_user(from, u.username, found, rel);
        if (rel == 3) {
            err = "已经是好友";
            return false;
        }
        if (rel == 1) {
            err = "已发送请求";
            return false;
        }
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "INSERT INTO friend_requests(from_id, to_id) VALUES(?, ?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(from));
        sqlite3_bind_int64(st, 2, static_cast<long long>(to));
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            err = "申请失败";
            return false;
        }
        return true;
    });
}

// 处理 requester 发给 self 的申请。同意时建立私聊并把会话 id 写入 conv_id；拒绝只删申请。
bool Database::respond_request(uint64_t self, uint64_t requester, bool accept, uint64_t& conv_id,
                               std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "DELETE FROM friend_requests WHERE from_id=? AND to_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(requester));
        sqlite3_bind_int64(st, 2, static_cast<long long>(self));
        sqlite3_step(st);
        int changed = 0;
        sqlite3_finalize(st);

        // changes() 未声明，用再查一次是否还在来判断。上面已删，用 rowcount 近似：再 SELECT
        // changes() 是本连接最近一次增删改动了几行。为 0 表示根本没有这条申请
        sqlite3_prepare_v2(db, "SELECT changes()", -1, &st, nullptr);
        if (sqlite3_step(st) == SQLITE_ROW) changed = static_cast<int>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
        if (changed == 0) {
            err = "没有这条申请";
            return false;
        }
        if (!accept) {
            conv_id = 0;
            return true;
        }

        sqlite3_prepare_v2(db, "DELETE FROM friend_requests WHERE from_id=? AND to_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(self));
        sqlite3_bind_int64(st, 2, static_cast<long long>(requester));
        sqlite3_step(st);
        sqlite3_finalize(st);

        uint64_t a = std::min(self, requester);
        uint64_t b = std::max(self, requester);
        sqlite3_prepare_v2(db, "SELECT conv_id FROM friends WHERE a=? AND b=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(a));
        sqlite3_bind_int64(st, 2, static_cast<long long>(b));
        if (sqlite3_step(st) == SQLITE_ROW) {
            conv_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            sqlite3_finalize(st);
            return true;
        }
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "INSERT INTO conversations(kind, title, owner_id, alive) VALUES(0, '', 0, 1)",
                           -1, &st, nullptr);
        sqlite3_step(st);
        sqlite3_finalize(st);
        conv_id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db));

        sqlite3_prepare_v2(db, "INSERT INTO conv_members(conv_id, user_id) VALUES(?, ?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(self));
        sqlite3_step(st);
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(requester));
        sqlite3_step(st);
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "INSERT INTO friends(a, b, conv_id) VALUES(?, ?, ?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(a));
        sqlite3_bind_int64(st, 2, static_cast<long long>(b));
        sqlite3_bind_int64(st, 3, static_cast<long long>(conv_id));
        sqlite3_step(st);
        sqlite3_finalize(st);
        return true;
    });
}

// 解除好友：删掉好友行和成员，会话标成关闭。历史密文留在 message_copies 里。
bool Database::delete_friend(uint64_t a_id, uint64_t b_id, uint64_t& conv_id) {
    return run_write([&] {
        std::lock_guard lock(mu);
        uint64_t a = std::min(a_id, b_id);
        uint64_t b = std::max(a_id, b_id);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "SELECT conv_id FROM friends WHERE a=? AND b=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(a));
        sqlite3_bind_int64(st, 2, static_cast<long long>(b));
        if (sqlite3_step(st) != SQLITE_ROW) {
            sqlite3_finalize(st);
            return false;
        }
        conv_id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "DELETE FROM friends WHERE a=? AND b=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(a));
        sqlite3_bind_int64(st, 2, static_cast<long long>(b));
        sqlite3_step(st);
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "DELETE FROM conv_members WHERE conv_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_step(st);
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "UPDATE conversations SET alive=0 WHERE id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id)); // 列表只返回 alive=1
        sqlite3_step(st);
        sqlite3_finalize(st);
        return true;
    });
}

// 建群。创建者同时是群主和唯一成员。群名不能空，也不能超过 64 字节。
bool Database::create_group(uint64_t owner, const std::string& title, uint64_t& conv_id, std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        if (title.empty() || title.size() > 64) {
            err = "群名不合法";
            return false;
        }
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "INSERT INTO conversations(kind, title, owner_id, alive) VALUES(1, ?, ?, 1)",
                           -1, &st, nullptr);
        sqlite3_bind_text(st, 1, title.data(), static_cast<int>(title.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, static_cast<long long>(owner));
        if (sqlite3_step(st) != SQLITE_DONE) {
            sqlite3_finalize(st);
            err = "建群失败";
            return false;
        }
        sqlite3_finalize(st);
        conv_id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db));
        sqlite3_prepare_v2(db, "INSERT INTO conv_members(conv_id, user_id) VALUES(?, ?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(owner));
        sqlite3_step(st);
        sqlite3_finalize(st);
        return true;
    });
}

// 把 user_id 拉进群。by 必须已在群里，且两人是好友，群人数还不到 50。
bool Database::invite_group(uint64_t conv_id, uint64_t by, uint64_t user_id, std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        int kind = 0;
        uint64_t owner = 0;
        if (!conv_kind(conv_id, kind, owner) || kind != 1) {
            err = "群不存在";
            return false;
        }
        if (!is_member(conv_id, by)) {
            err = "你不在这个群里";
            return false;
        }
        if (user_id == kSystemId) {
            err = "不能邀请该用户";
            return false;
        }
        if (is_member(conv_id, user_id)) {
            err = "已经在群里";
            return false;
        }
        uint64_t a = std::min(by, user_id);
        uint64_t b = std::max(by, user_id);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "SELECT 1 FROM friends WHERE a=? AND b=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(a));
        sqlite3_bind_int64(st, 2, static_cast<long long>(b));
        if (sqlite3_step(st) != SQLITE_ROW) {
            sqlite3_finalize(st);
            err = "只能邀请好友";
            return false;
        }
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM conv_members WHERE conv_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_step(st);
        int n = static_cast<int>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
        if (n >= 50) { // 含邀请者在内，加完这人不能超过 50
            err = "群人数已满";
            return false;
        }

        sqlite3_prepare_v2(db, "INSERT INTO conv_members(conv_id, user_id) VALUES(?, ?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(user_id));
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            err = "邀请失败";
            return false;
        }
        return true;
    });
}

// 普通成员退出。群主不能走这里，会话仍然有效，其他人的历史还在。
bool Database::leave_group(uint64_t conv_id, uint64_t user_id, std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        int kind = 0;
        uint64_t owner = 0;
        if (!conv_kind(conv_id, kind, owner) || kind != 1) {
            err = "群不存在";
            return false;
        }
        if (user_id == owner) {
            err = "群主不能退出，只能解散";
            return false;
        }
        if (!is_member(conv_id, user_id)) {
            err = "你不在这个群里";
            return false;
        }
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "DELETE FROM conv_members WHERE conv_id=? AND user_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_bind_int64(st, 2, static_cast<long long>(user_id));
        sqlite3_step(st);
        sqlite3_finalize(st);
        return true;
    });
}

// 只有群主能解散。former 带回解散前的成员，调用方用它发系统说明。历史密文不删。
bool Database::dissolve_group(uint64_t conv_id, uint64_t owner, std::vector<uint64_t>& former, std::string& err) {
    return run_write([&] {
        std::lock_guard lock(mu);
        int kind = 0;
        uint64_t own = 0;
        if (!conv_kind(conv_id, kind, own) || kind != 1) {
            err = "群不存在";
            return false;
        }
        if (own != owner) {
            err = "只有群主能解散";
            return false;
        }
        former = members(conv_id); // 先抄名单，下面删掉成员后就查不到了
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "DELETE FROM conv_members WHERE conv_id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_step(st);
        sqlite3_finalize(st);
        sqlite3_prepare_v2(db, "UPDATE conversations SET alive=0 WHERE id=?", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, static_cast<long long>(conv_id));
        sqlite3_step(st);
        sqlite3_finalize(st);
        return true;
    });
}
