module;

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <unistd.h>

module socks:server_impl;
import :server;

import :network;
import :socks_protocol;
import :IP;
import :executors;

import on_exit;
import logger;

import crypto;
import std.socks;
import socks.common;
import async_simple;

namespace socks {

std::atomic<int> awaiting_coros = 0;

std::atomic<int> running_coros = 0;

std::atomic<int> scheduled_pending_coros = 0;

std::atomic<int> connections = 0;

constexpr int YIELDING_INTERVAL = 10;

class SocksHandler {
  private:
    network::Socket &client_socket_;
    const SocksServerConfig &config_;
    std::unique_ptr<crypto::Cryptor> encryptor_;
    std::unique_ptr<crypto::Cryptor> decryptor_;
    socks::data pending_data_; // Saved remaining data after parsing address

    network::Server &server_;
    async_simple::Executor &executor_;

    struct SocketAwaiter : public network::EventHandler {
        using Base = network::EventHandler;

        network::Socket &socket_;
        network::Server &server_;
        async_simple::Executor &executor_;

        static constexpr bool AWAIT_NO_TRANSFORM = true;

        struct Tag {};
        inline static constexpr Tag READY_STATE_TAG_OBJ{};
        inline static constexpr Tag AWAITING_STATE_TAG_OBJ{};
        inline static constexpr Tag RUNNING_STATE_TAG_OBJ{};

        static constexpr void *READY = (void *)&READY_STATE_TAG_OBJ;
        static constexpr void *AWAITING = (void *)&AWAITING_STATE_TAG_OBJ;
        static constexpr void *RUNNING = (void *)&RUNNING_STATE_TAG_OBJ;

        static const char *get_state_name(void *state) {
            if (state == READY)
                return "READY";
            if (state == AWAITING)
                return "AWAITING";
            if (state == RUNNING)
                return "RUNNING";
            return "UNKNOWN";
        }

        // Use atomic state machine to manage coroutine and I/O event
        // synchronization State 0: RUNNING -> coroutine is running but I/O is
        // not ready State 1: READY -> I/O is ready, coroutine can execute
        // immediately without waiting State 2: AWAITING -> coroutine is waiting
        // for I/O, event loop needs to wake it up
        std::atomic<void *> reader_state_{RUNNING};
        std::coroutine_handle<> coro_handle{nullptr};

        epoll_event event_;

        SocketAwaiter(network::Socket &socket, network::Server &server,
                      async_simple::Executor &executor)
            : Base(socket.get_fd()), socket_(socket), server_(server),
              executor_(executor) {

            // Use edge trigger. Use one shot to have better control over the
            // coroutine. Use EPOLLRDHUP and EPOLLHUP to handle connection
            // close.
            event_.events =
                EPOLLIN | EPOLLET | EPOLLONESHOT | EPOLLRDHUP | EPOLLHUP;
            event_.data.ptr = this;
            server_.add_epoll_event(socket_.get_fd(), &event_);

            running_coros++;
            logger::log("Socket {}:{} coroutine created, current running "
                        "coroutines: {}",
                        socket_.get_address().host, socket_.get_address().port,
                        running_coros);
        }

        ~SocketAwaiter() {
            running_coros--;
            if (socket_.is_connected())
                server_.remove_epoll_event(socket_.get_fd());
        }

        SocketAwaiter(SocketAwaiter &&other) = delete;
        SocketAwaiter &operator=(SocketAwaiter &&other) = delete;
        SocketAwaiter(const SocketAwaiter &other) = delete;
        SocketAwaiter &operator=(const SocketAwaiter &other) = delete;

        bool await_ready() { return false; }

        bool await_suspend(std::coroutine_handle<> h) {
            running_coros--;

            coro_handle = h;

            // If originally READY, coroutine is ready to consume this
            // SocketAwaiter state, we don't need to suspend.
            void *old_state = READY;
            if (reader_state_.compare_exchange_strong(
                    old_state, RUNNING, std::memory_order_release))
                return false;
            // Otherwise, if reader_state_ value unchanged, no event occurred
            // since last check, we can suspend, otherwise event occurred, we
            // don't need to suspend. If event occurred, reader_state_ must be
            // READY. Since a coroutine cannot be await_suspend multiple times
            // simultaneously, before we set reader_state_ to AWAITING, we won't
            // schedule current coroutine.
            bool ret = reader_state_.compare_exchange_strong(
                old_state, AWAITING, std::memory_order_release);
            if (ret) {
                awaiting_coros++;
                logger::log(
                    "Socket {}:{} coroutine suspended, waiting for event, "
                    "current awaiting coroutines: {}. Current thread id {}",
                    socket_.get_address().host, socket_.get_address().port,
                    awaiting_coros, std::this_thread::get_id());
            }
            return ret;
        }

        void await_resume() {
            running_coros++;

            logger::log("Socket {}:{} coroutine resumed, current running "
                        "coroutines: {}. Current thread id {}",
                        socket_.get_address().host, socket_.get_address().port,
                        running_coros, std::this_thread::get_id());

            reader_state_ = RUNNING;

            server_.modify_epoll_event(socket_.get_fd(), &event_);
        }

        virtual void operator()(int fd, uint32_t event) override {
            logger::log("Socket {}:{} received event, state: {}",
                        socket_.get_address().host, socket_.get_address().port,
                        get_state_name(reader_state_.load()));

            // Event occurred, try to change state from AWAITING to READY
            void *old_state = AWAITING;
            if (reader_state_.compare_exchange_strong(
                    old_state, READY, std::memory_order_release)) {
                scheduled_pending_coros++;
                logger::log("Socket {}:{} received event, scheduled pending "
                            "coroutines: {}",
                            socket_.get_address().host,
                            socket_.get_address().port,
                            scheduled_pending_coros);
                // State transition successful, coroutine is indeed waiting for
                // us Wake it up
                executor_.schedule([&, this]() {
                    awaiting_coros--;
                    logger::log("Socket {}:{} coroutine resumed, current "
                                "awaiting coroutines: {}. Current thread id {}",
                                socket_.get_address().host,
                                socket_.get_address().port, awaiting_coros,
                                std::this_thread::get_id());

                    scheduled_pending_coros--;
                    logger::log("Socket {}:{} coroutine resumed, scheduled "
                                "pending coroutines: {}",
                                socket_.get_address().host,
                                socket_.get_address().port,
                                scheduled_pending_coros);
                    coro_handle.resume();
                });
            } else
                reader_state_ = READY;
        }

        auto &coAwait(async_simple::Executor *ex) { return *this; }
    };

    SocketAwaiter await_socket(network::Socket &socket) {
        return SocketAwaiter(socket, server_, executor_);
    }

  public:
    SocksHandler(network::Socket &socket, async_simple::Executor &executor,
                 network::Server &server, const SocksServerConfig &config)
        : client_socket_(socket), executor_(executor), config_(config),
          server_(server) {

        encryptor_ =
            std::make_unique<crypto::Cryptor>(config_.password, config_.method);
        decryptor_ =
            std::make_unique<crypto::Cryptor>(config_.password, config_.method);
    }

    crypto::Cryptor *getDecryptor() { return decryptor_.get(); }

    crypto::Cryptor *getEncryptor() { return encryptor_.get(); }

    // Handle shadowsocks protocol initial request
    async_simple::coro::Lazy<socks::SocksRequest> handle_shadowsocks_request() {
        try {
            logger::log("Waiting for client {}:{} to send shadowsocks data",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);

            logger::log("Client {}:{} has data to read, starting to receive",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);

            client_socket_.set_recv_timeout(5, 0);
            socks::data decrypted_data;

            // TCP may split the salt, encrypted length, payload, and address at
            // arbitrary byte boundaries. Keep receiving until the complete
            // Shadowsocks destination address is authenticated and available.
            while (true) {
                auto received_data = client_socket_.recv(32 * 1024);
                if (received_data.empty()) {
                    logger::elog("Client {}:{} sent empty data",
                                 client_socket_.get_address().host,
                                 client_socket_.get_address().port);
                    throw std::runtime_error("Incomplete shadowsocks request");
                }

                logger::log(
                    "Client {}:{} received {} bytes of shadowsocks request data",
                    client_socket_.get_address().host,
                    client_socket_.get_address().port, received_data.size());

                try {
                    auto decrypted_chunk = decryptor_->decrypt(received_data);
                    decrypted_data.insert(decrypted_data.end(),
                                          decrypted_chunk.begin(),
                                          decrypted_chunk.end());
                } catch (const std::exception &e) {
                    logger::elog("Client {}:{} decryption failed: {}",
                                 client_socket_.get_address().host,
                                 client_socket_.get_address().port, e.what());
                    throw;
                }

                if (decrypted_data.empty())
                    continue;

                size_t address_size = 0;
                auto address_type =
                    static_cast<socks::AddressType>(decrypted_data[0]);
                switch (address_type) {
                case socks::AddressType::IPV4:
                    address_size = 1 + 4 + 2;
                    break;
                case socks::AddressType::IPV6:
                    address_size = 1 + 16 + 2;
                    break;
                case socks::AddressType::DOMAIN:
                    if (decrypted_data.size() < 2)
                        continue;
                    address_size = 1 + 1 + decrypted_data[1] + 2;
                    break;
                default:
                    throw std::runtime_error("Unsupported address type");
                }

                if (decrypted_data.size() >= address_size)
                    break;
            }

            logger::log(
                "Client {}:{} decrypted successfully, got {} bytes of data",
                client_socket_.get_address().host,
                client_socket_.get_address().port, decrypted_data.size());

            co_return parse_shadowsocks_address(
                socks::data_view(decrypted_data));

        } catch (const std::exception &e) {
            logger::elog("Client {}:{} Shadowsocks request error: {}",
                         client_socket_.get_address().host,
                         client_socket_.get_address().port, e.what());
            throw;
        }
    }

    async_simple::coro::Lazy<void>
    forward_data_to_target(network::Socket &target_socket) {
        auto _ = util::on_exit([&] {
            client_socket_.shutdown();
            target_socket.shutdown();

            logger::log(
                "Client {}:{} and target server {}:{} connection shut down",
                client_socket_.get_address().host,
                client_socket_.get_address().port,
                target_socket.get_address().host,
                target_socket.get_address().port);
        });

        if (client_socket_.has_data()) {
            logger::log("Client {}:{} has data to read before await",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);
        }

        auto client_awaiter = await_socket(client_socket_);

        while (client_socket_.is_connected() && target_socket.is_connected()) {
            co_await client_awaiter;

            logger::log("Client {}:{} has data to read",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);

            unsigned int iter_count = 0;

            while (true) {

                iter_count++;
                if (iter_count >= YIELDING_INTERVAL) {
                    iter_count = 0;
                    logger::log("Client {}:{} execution too long, performing "
                                "coroutine switch",
                                client_socket_.get_address().host,
                                client_socket_.get_address().port);
                    co_await async_simple::coro::Yield{};
                }

                int recv_errno;
                auto encrypted_client_data =
                    client_socket_.recv(32 * 10240, recv_errno);

                if (recv_errno != 0) {
                    if (recv_errno == EAGAIN || recv_errno == EWOULDBLOCK) {
                        // No more data to read, exit inner loop, wait for next
                        // event
                        logger::log("Client {}:{} no more data to read "
                                    "(EAGAIN/EWOULDBLOCK)",
                                    client_socket_.get_address().host,
                                    client_socket_.get_address().port);

                        break;
                    } else {
                        logger::elog("Client {}:{} read error: {}",
                                     client_socket_.get_address().host,
                                     client_socket_.get_address().port,
                                     strerror(recv_errno));
                    }
                }

                if (!client_socket_.is_connected()) {
                    logger::log("Client {}:{} connection disconnected, "
                                "stopping forwarding to target server {}:{}",
                                client_socket_.get_address().host,
                                client_socket_.get_address().port,
                                target_socket.get_address().host,
                                target_socket.get_address().port);
                    co_return;
                }

                if (!target_socket.is_connected()) {
                    logger::log(
                        "Target server {}:{} client {}:{} connection "
                        "disconnected, stopping forwarding to target server",
                        target_socket.get_address().host,
                        target_socket.get_address().port,
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);
                    co_return;
                }

                logger::log("Client {}:{} received {} bytes of encrypted data",
                            client_socket_.get_address().host,
                            client_socket_.get_address().port,
                            encrypted_client_data.size());

                socks::data client_data =
                    decryptor_->decrypt(encrypted_client_data);
                logger::log("Client {}:{} decrypted to {} bytes of data",
                            client_socket_.get_address().host,
                            client_socket_.get_address().port,
                            client_data.size());

                if (!client_data.empty()) {
                    ssize_t send_result =
                        co_await target_socket.send(client_data);
                    if (send_result == -1) {
                        logger::log(
                            "Client {}:{} failed to send data to target "
                            "server, connection may be disconnected",
                            client_socket_.get_address().host,
                            client_socket_.get_address().port);
                        break;
                    }
                    logger::log(
                        "Client {}:{} sent {} bytes of data to target server",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port, send_result);

                } else {
                    logger::log(
                        "Client {}:{} decrypted data is empty, skipping send",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);
                }
            }
        }
    }

    async_simple::coro::Lazy<void>
    forward_data_to_client(network::Socket &target_socket) {
        auto _ = util::on_exit([&] {
            client_socket_.shutdown();
            target_socket.shutdown();

            logger::log("Client {}:{} and target server {}:{} connection",
                        client_socket_.get_address().host,
                        client_socket_.get_address().port,
                        target_socket.get_address().host,
                        target_socket.get_address().port);
        });

        if (target_socket.has_data()) {
            logger::log("Target server {}:{} has data to read",
                        target_socket.get_address().host,
                        target_socket.get_address().port);
        }

        auto target_awaiter = await_socket(target_socket);

        while (client_socket_.is_connected() && target_socket.is_connected()) {
            co_await target_awaiter;

            logger::log("Target server {}:{} has data to read, client: {}:{}",
                        target_socket.get_address().host,
                        target_socket.get_address().port,
                        client_socket_.get_address().host,
                        client_socket_.get_address().port);

            unsigned int iter_count = 0;

            while (true) {

                iter_count++;
                if (iter_count >= YIELDING_INTERVAL) {
                    iter_count = 0;
                    logger::log("Target server {}:{} execution too long, "
                                "performing coroutine switch",
                                target_socket.get_address().host,
                                target_socket.get_address().port);
                    co_await async_simple::coro::Yield{};
                }

                int recv_errno;
                auto server_data = target_socket.recv(32 * 10240, recv_errno);

                if (recv_errno != 0) {
                    if (recv_errno == EAGAIN || recv_errno == EWOULDBLOCK) {
                        // No more data to read, exit inner loop, wait for next
                        // event
                        logger::log("Target server {}:{} no more data to read "
                                    "(EAGAIN/EWOULDBLOCK), client: {}:{}",
                                    target_socket.get_address().host,
                                    target_socket.get_address().port,
                                    client_socket_.get_address().host,
                                    client_socket_.get_address().port);
                        break;
                    } else {
                        logger::elog(
                            "Target server {}:{} read error, client {}:{}: {}",
                            target_socket.get_address().host,
                            target_socket.get_address().port,
                            client_socket_.get_address().host,
                            client_socket_.get_address().port,
                            strerror(recv_errno));
                    }
                }

                if (!client_socket_.is_connected()) {
                    logger::log("Target server {}:{} client {}:{} connection "
                                "disconnected, stopping forwarding to client",
                                target_socket.get_address().host,
                                target_socket.get_address().port,
                                client_socket_.get_address().host,
                                client_socket_.get_address().port);
                    co_return;
                }

                if (!target_socket.is_connected()) {
                    logger::log("Target server {}:{} server {}:{} connection "
                                "disconnected, stopping forwarding to client",
                                target_socket.get_address().host,
                                target_socket.get_address().port,
                                client_socket_.get_address().host,
                                client_socket_.get_address().port);
                    co_return;
                }

                logger::log("Target server {}:{} received {} bytes of data, "
                            "client: {}:{}",
                            target_socket.get_address().host,
                            target_socket.get_address().port,
                            server_data.size(),
                            client_socket_.get_address().host,
                            client_socket_.get_address().port);

                auto encrypted_server_data = encryptor_->encrypt(server_data);
                logger::log("Target server {}:{} data encrypted to {} bytes, "
                            "client: {}:{}",
                            target_socket.get_address().host,
                            target_socket.get_address().port,
                            encrypted_server_data.size(),
                            client_socket_.get_address().host,
                            client_socket_.get_address().port);

                ssize_t send_result =
                    co_await client_socket_.send(encrypted_server_data);
                if (send_result == -1) {
                    logger::log("Server {}:{} failed to send encrypted data to "
                                "client {}:{}, connection may be disconnected",
                                target_socket.get_address().host,
                                target_socket.get_address().port,
                                client_socket_.get_address().host,
                                client_socket_.get_address().port);
                    break;
                }

                logger::log("Server {}:{} sent {} bytes of encrypted data to "
                            "client {}:{}",
                            target_socket.get_address().host,
                            target_socket.get_address().port, send_result,
                            client_socket_.get_address().host,
                            client_socket_.get_address().port);
            }
        }
    }

    // Core Functionality: Forward encrypted data bidirectionally
    async_simple::coro::Lazy<void>
    forward_encrypted_data(network::Socket &target_socket) {
        // Set non-blocking mode
        target_socket.set_non_blocking(true);
        client_socket_.set_non_blocking(true);

        logger::log(
            "Client {}:{} starting encrypted data forwarding to server {}:{}",
            client_socket_.get_address().host,
            client_socket_.get_address().port, target_socket.get_address().host,
            target_socket.get_address().port);

        // FIXME: Maybe collectAny is fine enough?
        co_await async_simple::coro::collectAll(
            forward_data_to_target(target_socket),
            forward_data_to_client(target_socket));

        logger::log("Client {}:{} encrypted data forwarding complete, target "
                    "server {}:{}",
                    client_socket_.get_address().host,
                    client_socket_.get_address().port,
                    target_socket.get_address().host,
                    target_socket.get_address().port);
    }

    const socks::data &get_pending_data() const { return pending_data_; }

  private:
    std::vector<socks::AuthMethod> parse_auth_methods(socks::data_view data) {
        if (data.size() < 2) {
            throw std::runtime_error("Invalid authentication request");
        }

        if (data[0] != static_cast<uint8_t>(socks::Version::SOCKS5)) {
            throw std::runtime_error("Unsupported SOCKS version");
        }

        uint8_t method_count = data[1];
        if (data.size() < 2 + method_count) {
            throw std::runtime_error("Invalid authentication request length");
        }

        std::vector<socks::AuthMethod> methods;
        methods.reserve(method_count);
        for (size_t i = 2; i < 2 + method_count; ++i) {
            methods.push_back(static_cast<socks::AuthMethod>(data[i]));
        }

        return methods;
    }

    // Parse shadowsocks format address (same as SOCKS5 address format, but no
    // version/command fields)
    socks::SocksRequest parse_shadowsocks_address(socks::data_view data) {
        if (data.empty()) {
            throw std::runtime_error("Empty shadowsocks address data");
        }

        socks::SocksRequest request;
        request.command =
            socks::Command::CONNECT; // shadowsocks defaults to CONNECT

        size_t offset = 0;
        // Use new public function to parse address and port
        auto [host, port] = parse_address_and_port(data, offset);
        request.host = host;
        request.port = port;

        // Save remaining data, the data needs to be forwarded to target server
        if (offset < data.size()) {
            pending_data_.clear();
            pending_data_.reserve(data.size() - offset);
            pending_data_.assign(data.begin() + offset, data.end());
            logger::log("Saved {} bytes of pending data", pending_data_.size());
        }

        return request;
    }
};

struct SocksServer {
    network::Server server_;
    std::atomic<bool> running_;
    SocksServerConfig config_;
    SocksExecutor _executor;

    std::unique_ptr<network::EventHandler> udp_handler_;
    std::unique_ptr<network::EventHandler> tcp_handler_;

    // Handle single client connection
    async_simple::coro::Lazy<void>
    handle_client(network::Socket client_socket) {

        connections++;
        logger::log("New client connection: {}:{}, current connections: {}",
                    client_socket.get_address().host,
                    client_socket.get_address().port, connections);

        auto _ = util::on_exit([&]() {
            connections--;
            logger::log(
                "Client connection: {}:{} handled, current connections: {}",
                client_socket.get_address().host,
                client_socket.get_address().port, connections);
        });

        SocksHandler handler(client_socket, _executor, server_, config_);

        socks::SocksRequest request;

        try {
            // Try shadowsocks protocol
            request = co_await handler.handle_shadowsocks_request();
            logger::log("Client {}:{} requested connection to target: {}:{}",
                        client_socket.get_address().host,
                        client_socket.get_address().port, request.host,
                        request.port);
        } catch (const std::exception &e) {
            logger::elog("Client {}:{} shadowsocks protocol parsing failed: {}",
                         client_socket.get_address().host,
                         client_socket.get_address().port, e.what());
            co_return;
        }

        network::SocketAddress target_addr(request.host, request.port);

        network::Socket target_socket;
        target_socket.create();
        target_socket.set_address(target_addr);

        socks::SocksResponse response;
        try {
            target_socket.connect(target_addr);

            response.reply_code = socks::ReplyCode::SUCCESS;
            response.bind_address = "0.0.0.0";
            response.bind_port = 0;

            logger::log(
                "Client {}:{} successfully connected to target server {}:{}",
                client_socket.get_address().host,
                client_socket.get_address().port, request.host, request.port);

        } catch (const network::NetworkException &e) {
            logger::elog(
                "Client {}:{} failed to connect to target server {}:{}: {}",
                client_socket.get_address().host,
                client_socket.get_address().port, request.host, request.port,
                e.what());
            response.reply_code = socks::ReplyCode::CONNECTION_REFUSED;
        }

        if (response.reply_code != socks::ReplyCode::SUCCESS)
            co_return;

        // After connection success, set non-blocking mode for data forwarding
        target_socket.set_non_blocking(true);
        logger::log(
            "Client {}:{} starting data forwarding to target server {}:{}...",
            client_socket.get_address().host, client_socket.get_address().port,
            target_socket.get_address().host, target_socket.get_address().port);
        // If there's saved remaining data, send it to target server first
        if (!handler.get_pending_data().empty()) {
            logger::log("Client {}:{} sending {} bytes of pending data to "
                        "target server {}:{}",
                        client_socket.get_address().host,
                        client_socket.get_address().port,
                        handler.get_pending_data().size(),
                        target_socket.get_address().host,
                        target_socket.get_address().port);

            ssize_t send_result =
                co_await target_socket.send(handler.get_pending_data());
            if (send_result == -1) {
                logger::log(
                    "Client {}:{} failed to send pending data, connection may "
                    "be disconnected, target server {}:{}",
                    client_socket.get_address().host,
                    client_socket.get_address().port,
                    target_socket.get_address().host,
                    target_socket.get_address().port);
            } else {
                logger::log(
                    "Client {}:{} pending data sent, target server {}:{}",
                    client_socket.get_address().host,
                    client_socket.get_address().port,
                    target_socket.get_address().host,
                    target_socket.get_address().port);
            }
        }

        co_await handler.forward_encrypted_data(target_socket);
        logger::log(
            "Client {}:{} data forwarding complete, target server {}:{}",
            client_socket.get_address().host, client_socket.get_address().port,
            target_socket.get_address().host, target_socket.get_address().port);
    }

    async_simple::coro::Lazy<void> handle_udp_request() {
        server_.get_udp_socket().set_recv_timeout(1, 500);
        auto [encrypted_data, addr] = server_.get_udp_socket().recvfrom();
        if (encrypted_data.empty())
            co_return;

        auto data = crypto::decrypt_all(config_.password, config_.method,
                                        socks::data_view(encrypted_data));

        size_t offset = 0;
        size_t host_begin = 0;
        size_t host_len = 0;
        socks::AddressType address_type = socks::AddressType::IPV4;
        auto [host, port] = parse_address_and_port(data, offset, address_type,
                                                   host_begin, host_len);

        socks::data target_send_data;
        target_send_data.reserve(data.size() - offset);
        target_send_data.assign(data.begin() + offset, data.end());

        network::Socket target_socket;
        target_socket.create_udp();
        target_socket.sendto(target_send_data,
                             network::SocketAddress(host, port));

        auto [target_recv_data, target_recv_addr] = target_socket.recvfrom();

        socks::data response_data;
        response_data.reserve(1 + host_len + 2 + target_recv_data.size());
        response_data.push_back(static_cast<uint8_t>(address_type));
        response_data.insert(response_data.end(), data.begin() + host_begin,
                             data.begin() + host_begin + host_len);
        response_data.push_back(data[offset - 2]);
        response_data.push_back(data[offset - 1]);
        response_data.insert(response_data.end(), target_recv_data.begin(),
                             target_recv_data.end());

        auto encrypted_target_data = crypto::encrypt_all(
            config_.password, config_.method, socks::data_view(response_data));
        server_.get_udp_socket().sendto(encrypted_target_data, addr);

        co_return;
    }

    void add_udp_event() {
        struct UdpEventHandler : network::EventHandler {
            SocksServer &socksServer;

            UdpEventHandler(int fd, SocksServer &socksServer)
                : network::EventHandler(fd), socksServer(socksServer) {}

            virtual void operator()(int fd, uint32_t event) {
                if (event & EPOLLIN)
                    socksServer.handle_udp_request()
                        .via(&socksServer._executor)
                        .start([](async_simple::Try<void> Result) {
                            if (!Result.hasError())
                                return;

                            try {
                                std::rethrow_exception(Result.getException());
                            } catch (const std::exception &e) {
                                logger::elog("UDP request error: {}", e.what());
                            }
                        });
            }
        };
        udp_handler_ = std::make_unique<UdpEventHandler>(
            server_.get_udp_socket_fd(), *this);
        server_.add_udp_event(udp_handler_.get());
    }

    void add_tcp_event() {
        struct TcpEventHandler : network::EventHandler {
            SocksServer &socksServer;

            TcpEventHandler(int fd, SocksServer &socksServer)
                : network::EventHandler(fd), socksServer(socksServer) {}

            virtual void operator()(int fd, uint32_t event) {
                if (event & EPOLLIN) {
                    socksServer
                        .handle_client(socksServer.server_.accept_client())
                        .via(&socksServer._executor)
                        .start([](async_simple::Try<void> Result) {
                            if (!Result.hasError())
                                return;

                            try {
                                std::rethrow_exception(Result.getException());
                            } catch (const std::exception &e) {
                                logger::elog("TCP request error: {}", e.what());
                            }
                        });
                }
            }
        };
        tcp_handler_ = std::make_unique<TcpEventHandler>(
            server_.get_tcp_socket_fd(), *this);
        server_.add_tcp_event(tcp_handler_.get());
    }

    void server_loop() {
        add_udp_event();
        add_tcp_event();

        logger::log("Encrypted SOCKS5 server started on {}:",
                    server_.get_address().host);

        const int MAX_EVENTS = 1024;
        struct epoll_event events[MAX_EVENTS];

        while (running_) {
            try {
                int nfds = server_.wait_for_events(events, MAX_EVENTS);

                if (nfds < 0) {
                    if (errno != EINTR) {
                        logger::elog("Epoll wait error: {}", strerror(errno));
                    }
                    continue;
                }

                for (int i = 0; i < nfds; i++)
                    if (events[i].data.ptr) {
                        network::EventHandler *handler =
                            static_cast<network::EventHandler *>(
                                events[i].data.ptr);
                        logger::log("Handling event for fd {}", handler->fd);
                        (*handler)(handler->fd, events[i].events);
                    }
            } catch (const network::NetworkException &e) {
                if (running_) {
                    logger::elog("Server error: {}", e.what());
                    break;
                }
            } catch (const std::exception &e) {
                if (running_) {
                    logger::elog("Server error: {}", e.what());
                    break;
                }
            }
        }
    }

  public:
    explicit SocksServer(const network::SocketAddress &address,
                         const SocksServerConfig &config = SocksServerConfig())
        : server_(address), running_(false), config_(config),
          // if the number of cores are too small in practice, set it to 32 as
          // socks server are generally IO-heavy programs.
          _executor(
              config.max_threads > 0
                  ? config.max_threads
                  : std::max(32u, (unsigned int)sysconf(_SC_NPROCESSORS_ONLN) *
                                      4)) {}

    void start() {
        // Ignore SIGPIPE signal to prevent program crash when sending data to
        // closed connection
        signal(SIGPIPE, SIG_IGN);

        running_ = true;
        server_.start();
        server_loop();
    }

    void stop() {
        running_ = false;

        server_.stop();
        logger::log("Encrypted SOCKS5 server stopped");
    }

    bool is_running() const { return running_; }
};

void run_socks_server(const std::string &host, uint16_t port,
                      const SocksServerConfig &config) {
    try {
        network::SocketAddress address(host, port);
        SocksServer server(address, config);

        logger::log("Starting encrypted SOCKS5 server...");
        server.start();
    } catch (const std::exception &e) {
        logger::elog("Server error: {}", e.what());
    }
}

} // namespace socks
