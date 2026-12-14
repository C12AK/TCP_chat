#ifndef DB_H
#define DB_H

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

struct sqlite3;

// 服务端 SQLite。写操作由专用线程和一个写连接串行执行，读操作使用独立只读连接池。
class Database {
  public:
    static constexpr uint64_t kSystemId = 1;

    struct User {
        uint64_t id = 0;
        std::string username;
        std::string pubkey;
    };

    struct Conv {
        uint64_t id = 0;
        int kind = 0;  // 0 私聊  1 群  2 系统
        std::string title;
        uint64_t owner_id = 0;
        uint64_t last_read_id = 0;
        uint64_t latest_id = 0;
    };

    struct Copy {
        uint64_t msg_id = 0;
        uint64_t conv_id = 0;
        uint64_t sender_id = 0;
        uint64_t ts_ms = 0;
        std::string ciphertext;
    };

    struct MemberSeal {
        uint64_t user_id = 0;
        std::string ciphertext;
    };

    struct Options {
        std::size_t read_connection_count = 0;
        std::size_t message_batch_max_size = 0;
        std::chrono::microseconds message_batch_max_wait{0};
        int sqlite_busy_timeout_ms = 0;
    };

    struct MessageWrite {
        uint64_t conv_id = 0;
        uint64_t sender_id = 0;
        uint64_t nonce = 0;
        uint64_t ts_ms = 0;
        std::vector<MemberSeal> copies;
    };

    struct MessageResult {
        bool ok = false;
        bool dup = false;
        uint64_t msg_id = 0;
        std::string err;
        std::vector<MemberSeal> copies;
    };

    using MessageCallback = std::move_only_function<void(MessageResult)>;

    explicit Database(const std::string& path, const Options& options);
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    // 注册。成功时 out_id 为新用户 id，并已建好与系统的会话
    bool register_user(const std::string& username, const std::string& password,
                       const std::string& pubkey, uint64_t& out_id, std::string& err);

    // 核对口令。成功时 out 带 id、用户名和长期公钥。系统账号不能登录
    bool verify_login(const std::string& username, const std::string& password,
                      User& out, std::string& err);

    bool user_by_id(uint64_t id, User& out);                  // 找不到返回 false
    bool user_by_name(const std::string& username, User& out);

    // 该用户能看到的会话（系统、私聊、群）
    // 已解散或已删除好友的会话不在这里
    std::vector<Conv> list_convs(uint64_t user_id);

    bool conv_kind(uint64_t conv_id, int& kind, uint64_t& owner_id); // 会话已关闭时返回 false
    bool is_member(uint64_t conv_id, uint64_t user_id);
    std::vector<uint64_t> members(uint64_t conv_id);

    // 写入一条消息的多份密文。nonce 重复则返回已有 msg_id，dup=true
    bool insert_message(uint64_t conv_id, uint64_t sender_id, uint64_t nonce, uint64_t ts_ms,
                        const std::vector<MemberSeal>& copies, uint64_t& msg_id, bool& dup,
                        std::string& err);

    // ChatSend 热路径：验证成员与写库都交给 writer，完成后按批次回调
    void submit_message(MessageWrite message, MessageCallback done);

    // 等 writer 队列与正在执行的批次全部完成，包括完成回调
    void flush_writes();

    // 该用户 id 大于 after_id 的密文，按消息 id 升序，最多 limit 条
    std::vector<Copy> sync_for(uint64_t user_id, uint64_t after_id, int limit);

    bool set_read(uint64_t user_id, uint64_t conv_id, uint64_t msg_id); // 只把已读位置往更大的 id 推

    // 这个会话里编号不超过 msg_id、且不是 except_user 的发送者。已读要通知到他们。
    std::vector<uint64_t> senders_up_to(uint64_t conv_id, uint64_t msg_id, uint64_t except_user);

    bool message_info(uint64_t msg_id, uint64_t& conv_id, uint64_t& sender_id);

    // 精确用户名。relation: 0 没有  1 已申请  2 对方申请了我  3 已是好友  4 是自己
    bool search_user(uint64_t self, const std::string& username, User& out, int& relation);

    bool add_request(uint64_t from, uint64_t to, std::string& err); // 已是好友或已申请过则失败
    // 同意时建立私聊会话并写入 conv_id；拒绝则只删申请
    bool respond_request(uint64_t self, uint64_t requester, bool accept, uint64_t& conv_id, std::string& err);
    bool delete_friend(uint64_t a, uint64_t b, uint64_t& conv_id); // 双方都退出该私聊，历史密文仍留在库里

    uint64_t system_conv(uint64_t user_id); // 没有就创建。注册时已经建过

    bool create_group(uint64_t owner, const std::string& title, uint64_t& conv_id, std::string& err);
    bool invite_group(uint64_t conv_id, uint64_t by, uint64_t user_id, std::string& err); // by 必须已在群里，且与 user_id 是好友
    bool leave_group(uint64_t conv_id, uint64_t user_id, std::string& err);               // 群主不能走这条，只能解散
    bool dissolve_group(uint64_t conv_id, uint64_t owner, std::vector<uint64_t>& former, std::string& err);

  private:
    struct ReadConn {
        sqlite3* db = nullptr;
        std::mutex mu;
    };

    struct ReadLease {
        std::unique_lock<std::mutex> lock;
        sqlite3* db = nullptr;
    };

    struct PendingMessage {
        MessageWrite message;
        MessageCallback done;
    };

    template<class F>
    auto run_write(F&& f) -> std::invoke_result_t<F> {
        if (on_writer_thread()) return std::invoke(std::forward<F>(f));
        using Result = std::invoke_result_t<F>;
        auto task = std::make_shared<std::packaged_task<Result()>>(std::forward<F>(f));
        auto future = task->get_future();
        enqueue_write([task] { (*task)(); });
        return future.get();
    }

    bool exec(const char* sql);
    uint64_t ensure_system_conv(uint64_t user_id);
    bool on_writer_thread() const;
    ReadLease acquire_read();
    void enqueue_write(std::function<void()> job);
    void writer_loop();
    void process_message_batch(std::vector<PendingMessage>& batch);
    bool insert_message_rows(uint64_t conv_id, uint64_t sender_id, uint64_t nonce, uint64_t ts_ms,
                             const std::vector<MemberSeal>& copies, uint64_t& msg_id, std::string& err);

    sqlite3* db = nullptr;
    const Options options;
    std::recursive_mutex mu; // writer 内部可能递归调用，写连接始终只有 writer 使用
    std::vector<std::unique_ptr<ReadConn>> read_conns;
    std::atomic<std::size_t> next_read{0};

    std::thread writer_thread;
    std::mutex writer_queue_mu;
    std::condition_variable writer_queue_cv;
    std::condition_variable writer_idle_cv;
    std::deque<std::function<void()>> write_jobs;
    std::deque<PendingMessage> message_jobs;
    bool writer_stopping = false;
    std::size_t writer_active = 0;
};

#endif
