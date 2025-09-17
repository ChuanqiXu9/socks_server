module;

#include <arpa/inet.h>
#include <sys/epoll.h>

export module socks:network;
import std.socks;
import socks.common;
import async_simple;

namespace network {

export class NetworkException : public std::runtime_error {
  public:
    explicit NetworkException(const std::string &message)
        : std::runtime_error(message) {}
};

export struct SocketAddress {
    std::string host;
    uint16_t port;

    SocketAddress(const std::string &h, uint16_t p);
    SocketAddress();
};

export class Socket {
  private:
    int fd_;
    bool connected_;
    bool is_udp_;
    SocketAddress address_;

  public:
    Socket();

    explicit Socket(int fd);

    ~Socket();

    void reset();

    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;

    Socket(Socket &&other) noexcept;
    Socket &operator=(Socket &&other) noexcept;

    void create(int domain = AF_INET, int type = SOCK_STREAM, int protocol = 0);
    void create_udp(int domain = AF_INET);

    void bind(const SocketAddress &addr);

    void listen(int backlog = 5);

    Socket accept();

    void connect(const SocketAddress &addr);

    // Send data. We wrap in Lazy since it may not be able to send all data in
    // one go.
    async_simple::coro::Lazy<ssize_t> send(const socks::data &data);

    ssize_t sendto(const socks::data &data, const SocketAddress &addr);

    socks::data recv(size_t max_size = 4096);

    socks::data recv(size_t max_size, int &error_code);

    // Test if we have data to read on this socket.
    bool has_data();

    // Receive data from a specific address (UDP)
    std::pair<socks::data, SocketAddress> recvfrom(size_t max_size = 4096);

    void set_non_blocking(bool non_blocking = true);

    void set_recv_timeout(int seconds, int microseconds = 0);

    void set_send_timeout(int seconds, int microseconds = 0);

    void set_reuse_addr(bool reuse = true);

    void close();

    int shutdown(int how = SHUT_RDWR);

    int get_fd() const;

    bool is_connected() const;
    bool get_connected() const;

    bool is_valid() const;

    bool is_udp() const;

    const SocketAddress &get_address() const;

    void set_address(const SocketAddress &addr);
};

export struct EventHandler {
    int fd;
    EventHandler(int fd);
    virtual ~EventHandler() = default;
    virtual void operator()(int fd, uint32_t event) = 0;
};

export class Server {
  private:
    Socket socket_;
    Socket udp_socket;
    SocketAddress address_;
    bool running_;
    int epoll_fd_;
    struct epoll_event tcp_event_;
    struct epoll_event udp_event_;

  public:
    explicit Server(const SocketAddress &addr);

    void start();

    void stop();

    // TODO: due to environment limitation, we can only use epoll to mimic
    // asynchronous I/O. Try to use IOUring in the future to have the real
    // asynchronous I/O.
    void add_epoll_event(int fd, epoll_event *event);
    void remove_epoll_event(int fd);
    void modify_epoll_event(int fd, epoll_event *event);
    void add_tcp_event(EventHandler *handler);
    void add_udp_event(EventHandler *handler);

    Socket accept_client();

    Socket &get_udp_socket();

    bool is_running() const;

    const SocketAddress &get_address() const;

    int wait_for_events(struct epoll_event *events, int max_events,
                        int timeout_ms = -1);

    int get_epoll_fd() const;

    int get_tcp_socket_fd() const;
    int get_udp_socket_fd() const;

    Socket &get_tcp_socket();
};

} // namespace network
