export module socks:server;
import std.socks;

namespace socks {

export struct SocksServerConfig {
    std::string method;
    std::string password;
    std::size_t max_threads; // 0 for unlimited

    SocksServerConfig() = default;
    SocksServerConfig(const std::string &method, const std::string &password,
                      std::size_t max_threads)
        : method(method), password(password), max_threads(max_threads) {}
};

export void run_socks_server(const std::string &host, uint16_t port,
                             const SocksServerConfig &config);

} // namespace socks
