#ifndef SYSPARAM_H
#define SYSPARAM_H

#include <chrono>
#include <cstddef>
#include <string>

struct SysParam {
    std::size_t read_connection_count = 0;
    std::size_t message_batch_max_size = 0;
    std::chrono::microseconds message_batch_max_wait{0};
    int idle_timeout_ms = 0;
    int per_user_queue_cap = 0;
    std::size_t worker_thread_count = 0; // 0 表示自动读取 hardware_concurrency
    std::size_t max_pending_tasks = 0;
    std::string log_path;
    std::size_t log_max_bytes = 0;
    int sqlite_busy_timeout_ms = 0;
};

SysParam load_sysparam(const std::string& path);

#endif // SYSPARAM_H
