module;
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

module socks:network_impl;
import :network;
import logger;
import std.socks;
import socks.common;
import lambda_awaiter;

namespace network {

SocketAddress::SocketAddress(const std::string &h, uint16_t p)
    : host(h), port(p) {}
SocketAddress::SocketAddress() : host("0.0.0.0"), port(0) {}

Socket::Socket() : fd_(-1), connected_(false), is_udp_(false), address_() {}

Socket::Socket(int fd) : fd_(fd), connected_(true), address_() {}

Socket::~Socket() { close(); }

Socket::Socket(Socket &&other) noexcept
    : fd_(other.fd_), connected_(other.connected_), is_udp_(other.is_udp_),
      address_(other.address_) {
    other.fd_ = -1;
    other.connected_ = false;
    other.is_udp_ = false;
    other.address_ = SocketAddress();
}

Socket &Socket::operator=(Socket &&other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        connected_ = other.connected_;
        is_udp_ = other.is_udp_;
        address_ = other.address_;
        other.fd_ = -1;
        other.connected_ = false;
        other.is_udp_ = false;
        other.address_ = SocketAddress();
    }
    return *this;
}

int Socket::get_fd() const { return fd_; }

bool Socket::is_connected() const { return connected_ && fd_ != -1; }

bool Socket::get_connected() const { return connected_; }

bool Socket::is_valid() const { return fd_ != -1; }

bool Socket::is_udp() const { return is_udp_; }

const SocketAddress &Socket::get_address() const { return address_; }

void Socket::set_address(const SocketAddress &addr) { address_ = addr; }

EventHandler::EventHandler(int fd) : fd(fd) {}

void Socket::reset() {
    this->~Socket();
    fd_ = -1;
    connected_ = false;
    is_udp_ = false;
    address_ = SocketAddress();
}

void Socket::create(int domain, int type, int protocol) {
    fd_ = socket(domain, type, protocol);
    if (fd_ == -1) {
        throw NetworkException("Failed to create socket: " +
                               std::string(strerror(errno)));
    }
    is_udp_ = (type == SOCK_DGRAM);
}

void Socket::create_udp(int domain) { create(domain, SOCK_DGRAM, 0); }

void Socket::bind(const SocketAddress &addr) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    sockaddr_in sock_addr{};
    sock_addr.sin_family = AF_INET;
    sock_addr.sin_port = htons(addr.port);

    if (addr.host == "0.0.0.0" || addr.host.empty()) {
        sock_addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        if (inet_pton(AF_INET, addr.host.c_str(), &sock_addr.sin_addr) <= 0) {
            throw NetworkException("Invalid IP address: " + addr.host);
        }
    }

    if (::bind(fd_, reinterpret_cast<sockaddr *>(&sock_addr),
               sizeof(sock_addr)) == -1) {
        throw NetworkException("Failed to bind socket: " +
                               std::string(strerror(errno)));
    }
}

void Socket::listen(int backlog) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    if (::listen(fd_, backlog) == -1) {
        throw NetworkException("Failed to listen: " +
                               std::string(strerror(errno)));
    }
}

Socket Socket::accept() {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    sockaddr_in client_addr{};
    socklen_t client_len = sizeof(client_addr);

    int client_fd =
        ::accept(fd_, reinterpret_cast<sockaddr *>(&client_addr), &client_len);
    if (client_fd == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            // Return invalid socket indicating no connection request
            return Socket();
        }
        throw NetworkException("Failed to accept connection: " +
                               std::string(strerror(errno)));
    }

    Socket client_socket(client_fd);

    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &client_addr.sin_addr, ip_str, INET_ADDRSTRLEN);
    SocketAddress client_address(ip_str, ntohs(client_addr.sin_port));
    client_socket.set_address(client_address);

    return client_socket;
}

void Socket::connect(const SocketAddress &addr) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    sockaddr_in sock_addr{};
    sock_addr.sin_family = AF_INET;
    sock_addr.sin_port = htons(addr.port);

    // Try to resolve as IP address first
    if (inet_pton(AF_INET, addr.host.c_str(), &sock_addr.sin_addr) <= 0) {
        // If not a valid IP, try to resolve as domain name.
        struct addrinfo hints, *result;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;

        int ret = getaddrinfo(addr.host.c_str(), nullptr, &hints, &result);
        if (ret != 0) {
            throw NetworkException("Failed to resolve domain: " + addr.host +
                                   " (" + std::string(gai_strerror(ret)) + ")");
        }

        // Use the first IP address from the result
        struct sockaddr_in *addr_in =
            reinterpret_cast<struct sockaddr_in *>(result->ai_addr);
        sock_addr.sin_addr = addr_in->sin_addr;

        freeaddrinfo(result);
    }

    if (::connect(fd_, reinterpret_cast<sockaddr *>(&sock_addr),
                  sizeof(sock_addr)) == -1) {
        throw NetworkException("Failed to connect: " +
                               std::string(strerror(errno)));
    }

    connected_ = true;
}

// Send data - ensure complete transmission of all data
async_simple::coro::Lazy<ssize_t> Socket::send(const socks::data &data) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    size_t total_sent = 0;
    size_t data_size = data.size();
    const uint8_t *data_ptr = data.data();

    while (total_sent < data_size) {
        ssize_t result = ::send(fd_, data_ptr + total_sent,
                                data_size - total_sent, MSG_NOSIGNAL);

        if (result == -1) {
            // Check if it's a connection disconnection related error
            if (errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN) {
                connected_ = false;
                logger::log("Connection disconnected, unable to send data: {}",
                            strerror(errno));
                co_return -1; // Return -1 indicating send failure, but don't
                              // throw exception
            }
            // In non-blocking mode, if send buffer is full, retry later
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                logger::log("Socket {}:{} send buffer full, retrying later",
                            address_.host, address_.port);

                int writable_fd = epoll_create1(0);
                if (writable_fd == -1) {
                    throw NetworkException("Failed to create epoll instance: " +
                                           std::string(strerror(errno)));
                }

                epoll_event event;
                event.events = EPOLLOUT;
                event.data.fd = fd_;

                epoll_ctl(writable_fd, EPOLL_CTL_ADD, fd_, &event);

                co_await util::lambda_awaiter([&](std::coroutine_handle<> h) {
                    epoll_wait(writable_fd, &event, 1, -1);
                    h.resume();
                });

                ::close(writable_fd);
                continue;
            }
            throw NetworkException("Failed to send data: " +
                                   std::string(strerror(errno)));
        }

        if (result == 0) {
            connected_ = false;
            logger::log("Connection closed, unable to continue sending data");
            co_return total_sent > 0 ? total_sent : -1;
        }

        total_sent += result;
    }

    co_return total_sent;
}

// Send data to a specific address (UDP)
ssize_t Socket::sendto(const socks::data &data, const SocketAddress &addr) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    if (!is_udp_) {
        throw NetworkException("Socket is not UDP");
    }

    sockaddr_in dest_addr{};
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(addr.port);

    if (addr.host.empty() || addr.host == "0.0.0.0") {
        dest_addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        if (inet_pton(AF_INET, addr.host.c_str(), &dest_addr.sin_addr) <= 0) {
            throw NetworkException("Invalid IP address: " + addr.host);
        }
    }

    ssize_t result =
        ::sendto(fd_, data.data(), data.size(), 0,
                 reinterpret_cast<sockaddr *>(&dest_addr), sizeof(dest_addr));
    if (result == -1) {
        throw NetworkException("Failed to send data: " +
                               std::string(strerror(errno)));
    }

    return result;
}

socks::data Socket::recv(size_t max_size, int &error_code) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    socks::data buffer;
    buffer.reserve(max_size);
    buffer.resize(max_size);

    ssize_t result = ::recv(fd_, buffer.data(), max_size, 0);
    error_code = errno;

    if (result == -1) {
        if (error_code == ECONNRESET || error_code == ENOTCONN) {
            connected_ = false;
            logger::log("Connection reset or not connected: {}",
                        strerror(error_code));
            return {};
        } else if (error_code == EAGAIN || error_code == EWOULDBLOCK) {
            // In non-blocking mode, no data available is normal
            logger::log("Socket {}:{} No data available (EAGAIN/EWOULDBLOCK)",
                        address_.host, address_.port);
            return {};
        }
        // Other errors still throw exceptions
        throw NetworkException("Failed to receive data: " +
                               std::string(strerror(error_code)));
    }

    if (result == 0) {
        connected_ = false;
        logger::log("Connection {}:{} closed by peer (recv returned 0)",
                    address_.host, address_.port);
        error_code = 0;
        return {};
    }

    buffer.resize(result);
    error_code = 0;
    return buffer;
}

socks::data Socket::recv(size_t max_size) {
    int error_code;
    return recv(max_size, error_code);
}

// Test if we have data on this socket.
bool Socket::has_data() {
    socks::data peek_buffer(4);
    auto peek_result =
        ::recv(fd_, peek_buffer.data(), sizeof(4), MSG_PEEK | MSG_DONTWAIT);

    if (peek_result >= 0)
        // Buffer has data, coroutine doesn't need to suspend, or peer closed
        // connection, we consider this state as having data.
        return true;

    if (errno == EAGAIN || errno == EWOULDBLOCK)
        // Buffer is empty, consider no data.
        return false;

    // Real error occurred, consider having data, user needs to handle.
    return true;
}

// Receive data from a specific address (UDP)
std::pair<socks::data, SocketAddress> Socket::recvfrom(size_t max_size) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    if (!is_udp_) {
        throw NetworkException("Socket is not UDP");
    }

    socks::data buffer;
    buffer.reserve(max_size);
    buffer.resize(max_size);

    sockaddr_in src_addr{};
    socklen_t addr_len = sizeof(src_addr);

    ssize_t result =
        ::recvfrom(fd_, buffer.data(), max_size, 0,
                   reinterpret_cast<sockaddr *>(&src_addr), &addr_len);

    if (result == -1) {
        throw NetworkException("Failed to receive data: " +
                               std::string(strerror(errno)));
    }

    buffer.resize(result);

    // Convert sockaddr_in to SocketAddress
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &src_addr.sin_addr, ip_str, INET_ADDRSTRLEN);
    SocketAddress sender_addr(ip_str, ntohs(src_addr.sin_port));

    return std::make_pair(std::move(buffer), sender_addr);
}

void Socket::set_non_blocking(bool non_blocking) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    int flags = fcntl(fd_, F_GETFL, 0);
    if (flags == -1) {
        throw NetworkException("Failed to get socket flags: " +
                               std::string(strerror(errno)));
    }

    if (non_blocking) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }

    if (fcntl(fd_, F_SETFL, flags) == -1) {
        throw NetworkException("Failed to set socket flags: " +
                               std::string(strerror(errno)));
    }
}

void Socket::set_recv_timeout(int seconds, int microseconds) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    struct timeval timeout;
    timeout.tv_sec = seconds;
    timeout.tv_usec = microseconds;

    if (setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ==
        -1) {
        throw NetworkException("Failed to set receive timeout: " +
                               std::string(strerror(errno)));
    }
}

void Socket::set_send_timeout(int seconds, int microseconds) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    struct timeval timeout;
    timeout.tv_sec = seconds;
    timeout.tv_usec = microseconds;

    if (setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ==
        -1) {
        throw NetworkException("Failed to set send timeout: " +
                               std::string(strerror(errno)));
    }
}

void Socket::set_reuse_addr(bool reuse) {
    if (fd_ == -1) {
        throw NetworkException("Socket not created");
    }

    int optval = reuse ? 1 : 0;
    if (setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval)) ==
        -1) {
        throw NetworkException("Failed to set SO_REUSEADDR: " +
                               std::string(strerror(errno)));
    }
}

void Socket::close() {
    if (fd_ != -1) {
        logger::log("Closing socket fd: {}, address: {}:{}", fd_, address_.host,
                    address_.port);
        ::close(fd_);
        fd_ = -1;
        connected_ = false;
    }
}

int Socket::shutdown(int how) {
    if (fd_ != -1)
        return ::shutdown(fd_, how);

    return 0;
}

void Server::start() {
    socket_.create();
    socket_.set_reuse_addr();
    socket_.bind(address_);
    socket_.listen();

    udp_socket.create_udp();
    udp_socket.set_reuse_addr();
    udp_socket.bind(address_);

    epoll_fd_ = epoll_create1(0);
    if (epoll_fd_ == -1) {
        throw NetworkException("Failed to create epoll instance: " +
                               std::string(strerror(errno)));
    }

    socket_.set_non_blocking(true);
    udp_socket.set_non_blocking(true);

    running_ = true;

    logger::log("Server started on {}:{}", address_.host, address_.port);
}

void Server::stop() {
    running_ = false;
    if (epoll_fd_ != -1) {
        close(epoll_fd_);
        epoll_fd_ = -1;
    }
    socket_.close();
}

void Server::add_epoll_event(int fd, epoll_event *event) {
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, event) == -1) {
        throw NetworkException(
            "Failed to add epoll callback: " + std::to_string(fd) +
            std::string(strerror(errno)));
    }
}

void Server::remove_epoll_event(int fd) {
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr) == -1) {
        throw NetworkException(
            "Failed to remove epoll callback for: " + std::to_string(fd) +
            std::string(strerror(errno)));
    }
}

void Server::modify_epoll_event(int fd, epoll_event *event) {
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, event) == -1) {
        throw NetworkException(
            "Failed to modify epoll callback: " + std::to_string(fd) +
            std::string(strerror(errno)));
    }
}

void Server::add_tcp_event(EventHandler *handler) {
    tcp_event_.events = EPOLLIN;
    tcp_event_.data.ptr = handler;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, socket_.get_fd(), &tcp_event_) ==
        -1) {
        throw NetworkException("Failed to add TCP socket to epoll: " +
                               std::string(strerror(errno)));
    }
}

void Server::add_udp_event(EventHandler *handler) {
    udp_event_.events = EPOLLIN;
    udp_event_.data.ptr = handler;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, udp_socket.get_fd(), &udp_event_) ==
        -1) {
        throw NetworkException("Failed to add UDP socket to epoll: " +
                               std::string(strerror(errno)));
    }
}

Socket Server::accept_client() {
    if (!running_) {
        throw NetworkException("Server not running");
    }

    return socket_.accept();
}

int Server::wait_for_events(struct epoll_event *events, int max_events,
                            int timeout_ms) {
    if (epoll_fd_ == -1) {
        throw NetworkException("Epoll not initialized");
    }

    return epoll_wait(epoll_fd_, events, max_events, timeout_ms);
}

Server::Server(const SocketAddress &addr)
    : address_(addr), running_(false), epoll_fd_(-1) {}

Socket &Server::get_udp_socket() { return udp_socket; }

bool Server::is_running() const { return running_; }

const SocketAddress &Server::get_address() const { return address_; }

int Server::get_epoll_fd() const { return epoll_fd_; }

int Server::get_tcp_socket_fd() const { return socket_.get_fd(); }

int Server::get_udp_socket_fd() const { return udp_socket.get_fd(); }

Socket &Server::get_tcp_socket() { return socket_; }

} // namespace network
