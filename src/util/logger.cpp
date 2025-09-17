module logger;
import std.socks;

namespace logger {

enum class LogLevel { INFO, WARNING, ERROR };

struct LogMessage {
    LogLevel level;
    std::chrono::system_clock::time_point timestamp;
    std::string message;
};

// multi-producer single-consumer queue
class ThreadSafeQueue {
  private:
    static constexpr size_t kCapacity = 1024;
    static_assert((kCapacity & (kCapacity - 1)) == 0,
                  "kCapacity must be a power of 2");
    static constexpr size_t kMask = kCapacity - 1;

    std::array<LogMessage, kCapacity> buffer_;
    // Use cache line padding to avoid false sharing, can improve performance
    // under high concurrency
    alignas(64) std::atomic<size_t> write_index_{0};
    alignas(64) std::atomic<size_t> read_index_{0};
    // Protect write conflicts between multiple producers
    std::mutex write_mutex_;

  public:
    bool push(LogLevel level, const std::string &message) {
        std::lock_guard<std::mutex> lock(write_mutex_);

        const auto current_write = write_index_.load(std::memory_order_relaxed);
        const auto next_write = (current_write + 1) & kMask;

        if (next_write == read_index_.load(std::memory_order_acquire)) {
            return false;
        }

        buffer_[current_write].level = level;
        buffer_[current_write].timestamp = std::chrono::system_clock::now();
        buffer_[current_write].message = message;

        write_index_.store(next_write, std::memory_order_release);
        return true;
    }

    bool pop(LogMessage &msg) {
        const auto current_read = read_index_.load(std::memory_order_relaxed);

        if (current_read == write_index_.load(std::memory_order_acquire)) {
            return false;
        }

        msg = std::move(buffer_[current_read]);

        read_index_.store((current_read + 1) & kMask,
                          std::memory_order_release);
        return true;
    }

    bool empty() const {
        return read_index_.load(std::memory_order_acquire) ==
               write_index_.load(std::memory_order_acquire);
    }
};

class Logger {
  public:
    Logger(const std::string &log_file_path, size_t max_file_size);
    ~Logger();

    Logger(const Logger &) = delete;
    Logger &operator=(const Logger &) = delete;

    void info(const std::string &message);
    void warning(const std::string &message);
    void error(const std::string &message);

  private:
    void log(LogLevel level, const std::string &message);
    void rotate_log();
    void log_thread_func();
    void write_log(const LogMessage &msg);

    std::string log_file_path_;
    size_t max_file_size_;
    std::ofstream log_file_;
    ThreadSafeQueue log_queue_;

    std::thread log_thread_;
    std::mutex queue_mutex_;
    std::atomic<bool> stop_{false};
    std::condition_variable cv_;
    static std::mutex
        time_format_mutex_; // Used to protect non-thread-safe localtime

    void notify() {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        cv_.notify_one();
    }
};

std::mutex Logger::time_format_mutex_;

static std::unique_ptr<Logger> g_logger;
static std::mutex g_logger_mutex;

Logger::Logger(const std::string &log_file_path, size_t max_file_size)
    : log_file_path_(log_file_path), max_file_size_(max_file_size) {
    std::filesystem::path log_path(log_file_path_);
    if (!log_path.parent_path().empty()) {
        std::filesystem::create_directories(log_path.parent_path());
    }

    log_file_.open(log_file_path_, std::ios::app);
    if (!log_file_.is_open()) {
        throw std::runtime_error("Failed to open log file: " + log_file_path_);
    }

    log_thread_ = std::thread(&Logger::log_thread_func, this);
}

Logger::~Logger() {
    stop_.store(true, std::memory_order_release);
    // Wake up potentially waiting log thread so it can check stop_ flag and
    // exit
    notify();

    if (log_thread_.joinable()) {
        log_thread_.join();
    }

    if (log_file_.is_open()) {
        log_file_.close();
    }
}

void Logger::log(LogLevel level, const std::string &message) {
    if (!log_queue_.push(level, message)) {
        std::cerr << "[ERROR] Log queue is full, dropping message: " << message
                  << std::endl;
        return;
    }
    notify();
}

void Logger::info(const std::string &message) { log(LogLevel::INFO, message); }
void Logger::warning(const std::string &message) {
    log(LogLevel::WARNING, message);
}
void Logger::error(const std::string &message) {
    log(LogLevel::ERROR, message);
}

void Logger::log_thread_func() {
    while (true) {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        cv_.wait(lock, [this] {
            // Wait condition: stop signal is set, or queue is not empty
            return stop_.load(std::memory_order_acquire) || !log_queue_.empty();
        });

        if (stop_.load(std::memory_order_acquire) && log_queue_.empty()) {
            break;
        }

        LogMessage msg;
        while (log_queue_.pop(msg)) {
            lock.unlock();
            write_log(msg);
            lock.lock();
        }
    }
}

void Logger::write_log(const LogMessage &msg) {
    if (log_file_.tellp() > static_cast<std::streampos>(max_file_size_)) {
        log_file_.close();
        rotate_log();
        log_file_.open(log_file_path_, std::ios::app);
        if (!log_file_.is_open()) {
            std::cerr << "Failed to reopen log file: " << log_file_path_
                      << std::endl;
            return;
        }
    }

    auto time_t = std::chrono::system_clock::to_time_t(msg.timestamp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  msg.timestamp.time_since_epoch()) %
              1000;

    std::ostringstream time_ss;
    {
        // std::localtime is not thread-safe, needs mutex protection
        std::lock_guard<std::mutex> lock(time_format_mutex_);
        time_ss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    }
    time_ss << '.' << std::setfill('0') << std::setw(3) << ms.count();

    const char *level_str;
    switch (msg.level) {
    case LogLevel::INFO:
        level_str = "INFO";
        break;
    case LogLevel::WARNING:
        level_str = "WARNING";
        break;
    case LogLevel::ERROR:
        level_str = "ERROR";
        break;
    default:
        level_str = "UNKNOWN";
        break;
    }

    if (log_file_.is_open()) {
        log_file_ << "[" << time_ss.str() << "] [" << level_str << "] "
                  << msg.message << '\n';
        log_file_.flush();
    } else {
        std::cerr << "[" << time_ss.str() << "] [" << level_str << "] "
                  << msg.message << std::endl;
    }
}

void Logger::rotate_log() {
    std::string old_log_file = log_file_path_ + ".old";
    std::error_code ec;
    std::filesystem::remove(old_log_file, ec);
    std::filesystem::rename(log_file_path_, old_log_file, ec);
    if (ec) {
        std::cerr << "Failed to rotate log file: " << ec.message() << std::endl;
    } else {
        std::cerr << "Rotated log file to: " << old_log_file << std::endl;
    }
}

void log_init(const std::string &log_file_path, size_t max_file_size) {
    if (g_logger)
        g_logger.reset();

    g_logger = std::make_unique<Logger>(log_file_path, max_file_size);
}

void log_info(const std::string &message) {
    if (g_logger) [[likely]]
        g_logger->info(message);
}

void log_warning(const std::string &message) {
    if (g_logger) [[likely]]
        g_logger->warning(message);
}

void log_error(const std::string &message) {
    if (g_logger) [[likely]]
        g_logger->error(message);
}

} // namespace logger
