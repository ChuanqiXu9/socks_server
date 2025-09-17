import socks;
import std.socks;
import argparse;
import crypto;
import logger;

int main(int argc, char *argv[]) {
    using argparse::ArgumentParser;

    ArgumentParser parser("encrypted-socks", "Encrypted SOCKS5 proxy server");

    parser.add_argument("port", "p", "Server port", "1080");
    parser.add_argument("host", "h", "Server address", "0.0.0.0");
    parser.add_argument("encryption_method", "m", "Encryption method",
                        "aes-256-gcm");
    parser.add_argument("password", "e", "Encryption password", "passwords");
    parser.add_argument("max_threads", "t",
                        "Maximum threads. 0 for unlimited. Default is 0.", "0");
    parser.add_argument("log_file", "", "Log file path",
                        "logs/socks_server.log");
    parser.add_argument("max_log_size", "", "Maximum log file size",
                        std::to_string(10 * 1024 * 1024));

    parser.parse_args(argc, argv);

    std::string host = parser.get_string("host");
    uint16_t port = parser.get_uint16("port");
    std::string encryption_method = parser.get_string("encryption_method");
    std::string password = parser.get_string("password");
    std::size_t max_threads = parser.get_int("max_threads");
    std::string log_file = parser.get_string("log_file");
    std::size_t max_log_size = parser.get_int("max_log_size");

    logger::log_init(log_file, max_log_size);

    logger::log("Encrypted SOCKS5 Server");
    logger::log("Server address: {}:{}", host, port);
    logger::log("Encryption: Method: {}", encryption_method);

    logger::log("Press Ctrl+C to stop the server");

    try {
        crypto::init_crypto();

        auto encryption_config =
            socks::SocksServerConfig(encryption_method, password, max_threads);

        socks::run_socks_server(host, port, encryption_config);
    } catch (const std::exception &e) {
        logger::elog("Error: {}", e.what());
        crypto::cleanup_crypto();
        return 1;
    }

    crypto::cleanup_crypto();

    return 0;
}
