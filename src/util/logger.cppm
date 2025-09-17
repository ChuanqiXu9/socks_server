export module logger;
import std.socks;

namespace logger {

export void log_init(const std::string &log_file_path,
                     size_t max_file_size = 10 * 1024 * 1024);

void format_helper(std::ostringstream &oss, const std::string &format) {
    oss << format;
}

template <typename T, typename... Args>
void format_helper(std::ostringstream &oss, const std::string &format,
                   T &&value, Args &&...args) {
    size_t pos = format.find("{}");
    if (pos != std::string::npos) {
        oss << format.substr(0, pos) << value;
        format_helper(oss, format.substr(pos + 2), std::forward<Args>(args)...);
    } else {
        oss << format;
    }
}

template <typename... Args>
std::string format_string(const std::string &format, Args &&...args) {
    std::ostringstream oss;
    format_helper(oss, format, std::forward<Args>(args)...);
    return oss.str();
}

void log_info(const std::string &message);
void log_warning(const std::string &message);
void log_error(const std::string &message);

export template <typename... Args>
void log(const std::string &format, Args &&...args) {
    std::string message = format_string(format, std::forward<Args>(args)...);
    log_info(message);
}

export template <typename... Args>
void wlog(const std::string &format, Args &&...args) {
    std::string message = format_string(format, std::forward<Args>(args)...);
    log_warning(message);
}

export template <typename... Args>
void elog(const std::string &format, Args &&...args) {
    std::string message = format_string(format, std::forward<Args>(args)...);
    log_error(message);
}

} // namespace logger
