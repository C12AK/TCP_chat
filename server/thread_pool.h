#ifndef THREAD_POOL_H
#define THREAD_POOL_H

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <utility>
#include <vector>


// 固定工作线程数的线程池。任务为任意可调用对象
class ThreadPool {
  public:
    static constexpr std::size_t kDefaultMaxPending = 1u << 18;

    explicit ThreadPool(std::size_t thread_num, std::size_t max_pending = kDefaultMaxPending);
    ~ThreadPool();

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    // 返回 false 表示已关停或待处理任务达到上限。调用方据此回退已占用的资源
    template<class F>
    bool enqueue(F&& f) {
        {
            std::lock_guard lock(queue_mtx);
            if (stop || task_queue.size() >= max_pending) return false;
            task_queue.emplace(std::forward<F>(f));
        }
        cv.notify_one();
        return true;
    }

    // 拒绝新任务，处理完队列中已有任务，并等待所有工人退出
    void shutdown() noexcept;

  private:
    using Task = std::move_only_function<void()>;

    const std::size_t max_pending;
    std::vector<std::thread> workers;
    std::queue<Task> task_queue;
    std::mutex queue_mtx;
    std::condition_variable cv;
    bool stop = false; // 受 queue_mtx 保护。为真并且队列已空，工人才退出
    std::mutex shutdown_mtx;
    bool shutdown_started = false;
};

#endif // THREAD_POOL_H
