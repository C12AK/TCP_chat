#include "thread_pool.h"

#include <cstdio>
#include <exception>
#include <stdexcept>

// 拉起 thread_num 个工人。每个工人睡在条件变量上，被叫醒且队列非空就取一个任务执行。
ThreadPool::ThreadPool(int thread_num, std::size_t max_pending) : max_pending(max_pending) {
    if (thread_num <= 0) throw std::invalid_argument("线程池工人数必须大于 0");
    if (max_pending == 0) throw std::invalid_argument("线程池待处理任务上限必须大于 0");

    try {
        workers.reserve(static_cast<std::size_t>(thread_num));
        for (int i = 0; i < thread_num; ++i) {
            workers.emplace_back([this] {
                while (true) {
                    Task task;
                    {
                        std::unique_lock<std::mutex> lock(queue_mtx);
                        // 谓词为假就继续睡。内核有时会在没有 notify 时叫醒线程
                        cv.wait(lock, [this] { return stop || !task_queue.empty(); });
                        if (stop && task_queue.empty()) return; // 执行完所有任务才退出
                        task = std::move(task_queue.front());
                        task_queue.pop();
                    }
                    try {
                        task();
                    } catch (const std::exception& e) {
                        std::fprintf(stderr, "线程池任务异常: %s\n", e.what());
                    } catch (...) {
                        std::fputs("线程池任务异常: 未知异常\n", stderr);
                    }
                }
            });
        }
    } catch (...) {
        shutdown(); // 已创建的工人仍可 join，不能留给 vector 析构直接 terminate
        throw;
    }
}

ThreadPool::~ThreadPool() { shutdown(); }

void ThreadPool::shutdown() noexcept {
    std::lock_guard shutdown_lock(shutdown_mtx);
    if (shutdown_started) return;
    shutdown_started = true;

    {
        std::lock_guard queue_lock(queue_mtx);
        stop = true;
    }
    cv.notify_all();
    for (std::thread& worker : workers) {
        if (worker.joinable()) worker.join();
    }
}
