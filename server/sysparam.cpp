#include "sysparam.h"

#include <cctype>
#include <charconv>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace {

std::string trim(std::string_view s) {
    std::size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    std::size_t end = s.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(begin, end - begin));
}

uint64_t parse_uint(const std::string& value, const std::string& key, std::size_t line) {
    uint64_t result = 0;
    const char* begin = value.data();
    const char* end = begin + value.size();
    auto [ptr, ec] = std::from_chars(begin, end, result);
    if (value.empty() || ec != std::errc{} || ptr != end) {
        throw std::runtime_error("sysparam 第 " + std::to_string(line) + " 行: " + key + " 不是非负整数");
    }
    return result;
}

int parse_int(const std::string& value, const std::string& key, std::size_t line) {
    uint64_t n = parse_uint(value, key, line);
    if (n > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("sysparam 第 " + std::to_string(line) + " 行: " + key + " 超出范围");
    }
    return static_cast<int>(n);
}

} // namespace

SysParam load_sysparam(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("无法打开系统参数文件: " + path);

    constexpr uint32_t kReadConnections = 1u << 0;
    constexpr uint32_t kBatchSize = 1u << 1;
    constexpr uint32_t kBatchWait = 1u << 2;
    constexpr uint32_t kIdleTimeout = 1u << 3;
    constexpr uint32_t kQueueCap = 1u << 4;
    constexpr uint32_t kWorkerThreads = 1u << 5;
    constexpr uint32_t kMaxPending = 1u << 6;
    constexpr uint32_t kLogPath = 1u << 7;
    constexpr uint32_t kLogMaxBytes = 1u << 8;
    constexpr uint32_t kBusyTimeout = 1u << 9;
    constexpr uint32_t kAll = (1u << 10) - 1;

    SysParam result;
    uint32_t seen = 0;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(in, line)) {
        ++line_number;
        if (auto comment = line.find('#'); comment != std::string::npos) line.erase(comment);
        line = trim(line);
        if (line.empty()) continue;
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos) {
            throw std::runtime_error("sysparam 第 " + std::to_string(line_number) + " 行缺少 '='");
        }
        const std::string key = trim(std::string_view(line).substr(0, eq));
        const std::string value = trim(std::string_view(line).substr(eq + 1));
        uint32_t bit = 0;

        if (key == "read_connection_count") {
            bit = kReadConnections;
            result.read_connection_count = static_cast<std::size_t>(
                parse_uint(value, key, line_number));
            if (result.read_connection_count == 0) throw std::runtime_error("read_connection_count 必须大于 0");
        } else if (key == "message_batch_max_size") {
            bit = kBatchSize;
            result.message_batch_max_size = static_cast<std::size_t>(
                parse_uint(value, key, line_number));
            if (result.message_batch_max_size == 0) {
                throw std::runtime_error("message_batch_max_size 必须大于 0");
            }
        } else if (key == "message_batch_max_wait_us") {
            bit = kBatchWait;
            const uint64_t n = parse_uint(value, key, line_number);
            if (n > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw std::runtime_error("message_batch_max_wait_us 超出范围");
            }
            result.message_batch_max_wait = std::chrono::microseconds(n);
        } else if (key == "idle_timeout_ms") {
            bit = kIdleTimeout;
            result.idle_timeout_ms = parse_int(value, key, line_number);
            if (result.idle_timeout_ms < 1000) throw std::runtime_error("idle_timeout_ms 不能小于 1000");
        } else if (key == "per_user_queue_cap") {
            bit = kQueueCap;
            result.per_user_queue_cap = parse_int(value, key, line_number);
            if (result.per_user_queue_cap < 1) throw std::runtime_error("per_user_queue_cap 必须大于 0");
        } else if (key == "worker_thread_count") {
            bit = kWorkerThreads;
            result.worker_thread_count = static_cast<std::size_t>(
                parse_uint(value, key, line_number));
        } else if (key == "max_pending_tasks") {
            bit = kMaxPending;
            result.max_pending_tasks = static_cast<std::size_t>(
                parse_uint(value, key, line_number));
            if (result.max_pending_tasks == 0) throw std::runtime_error("max_pending_tasks 必须大于 0");
        } else if (key == "log_path") {
            bit = kLogPath;
            result.log_path = value;
            if (result.log_path.empty()) throw std::runtime_error("log_path 不能为空");
        } else if (key == "log_max_bytes") {
            bit = kLogMaxBytes;
            result.log_max_bytes = static_cast<std::size_t>(
                parse_uint(value, key, line_number));
            if (result.log_max_bytes < 4096) throw std::runtime_error("log_max_bytes 不能小于 4096");
        } else if (key == "sqlite_busy_timeout_ms") {
            bit = kBusyTimeout;
            result.sqlite_busy_timeout_ms = parse_int(value, key, line_number);
        } else {
            throw std::runtime_error("sysparam 第 " + std::to_string(line_number) +
                                     " 行含未知参数: " + key);
        }

        if (seen & bit) {
            throw std::runtime_error("sysparam 第 " + std::to_string(line_number) +
                                     " 行重复参数: " + key);
        }
        seen |= bit;
    }
    if (seen != kAll) {
        throw std::runtime_error("sysparam 缺少必要参数，请对照仓库中的 sysparam.conf");
    }
    return result;
}
