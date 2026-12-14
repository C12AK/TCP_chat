#include "db.h"
#include "log.h"
#include "reactor.h"
#include "sysparam.h"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <format>
#include <iostream>
#include <thread>

// 启动顺序：读取 sysparam.conf、日志、SQLite、Reactor。
int main(int argc, char* argv[]) {
    if (argc < 2 || argc > 3) {
        std::cerr << std::format("用法: {} <端口> [数据库路径]", argv[0]) << std::endl;
        return 1;
    }
    int port = std::atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        std::cerr << "端口不合法" << std::endl;
        return 1;
    }
    std::string db_path = argc == 3 ? argv[2] : "data/server.db";
    const char* config_env = std::getenv("TCPCHAT_SYSPARAM");
    std::string config_path = config_env ? config_env : "sysparam.conf";

    try {
        SysParam param = load_sysparam(config_path);
        if (!log_open(param.log_path, param.log_max_bytes)) {
            std::cerr << "无法打开日志" << std::endl;
            return 1;
        }
        Database::Options db_options{
            param.read_connection_count,
            param.message_batch_max_size,
            param.message_batch_max_wait,
            param.sqlite_busy_timeout_ms,
        };
        Database db(db_path, db_options);
        std::size_t workers = param.worker_thread_count;
        if (workers == 0) workers = std::thread::hardware_concurrency();
        if (workers == 0) workers = 4; // 读不到逻辑处理器个数时不要起 0 个工人
        Reactor reactor(port, db, workers, param.max_pending_tasks,
                        param.idle_timeout_ms, param.per_user_queue_cap);
        reactor.run();
    } catch (const std::exception& e) {
        log_error(std::string("启动失败: ") + e.what());
        std::cerr << "启动失败: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
