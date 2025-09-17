export module socks:socks_protocol;
import std.socks;

export namespace socks {

// SOCKS version
enum class Version : uint8_t { SOCKS5 = 0x05 };

// SOCKS5 authentication methods
enum class AuthMethod : uint8_t {
    NO_AUTH = 0x00,
    GSSAPI = 0x01,
    USERNAME_PASSWORD = 0x02,
    NO_ACCEPTABLE = 0xFF
};

// SOCKS5 commands
enum class Command : uint8_t {
    CONNECT = 0x01,
    BIND = 0x02,
    UDP_ASSOCIATE = 0x03
};

// SOCKS5 address types
enum class AddressType : uint8_t { IPV4 = 0x01, DOMAIN = 0x03, IPV6 = 0x04 };

// SOCKS5 reply codes
enum class ReplyCode : uint8_t {
    SUCCESS = 0x00,
    GENERAL_FAILURE = 0x01,
    CONNECTION_NOT_ALLOWED = 0x02,
    NETWORK_UNREACHABLE = 0x03,
    HOST_UNREACHABLE = 0x04,
    CONNECTION_REFUSED = 0x05,
    TTL_EXPIRED = 0x06,
    COMMAND_NOT_SUPPORTED = 0x07,
    ADDRESS_TYPE_NOT_SUPPORTED = 0x08
};

// SOCKS request structure
struct SocksRequest {
    Version version;
    Command command;
    AddressType address_type;
    std::string host;
    uint16_t port;

    SocksRequest()
        : version(Version::SOCKS5), command(Command::CONNECT),
          address_type(AddressType::IPV4), port(0) {}
};

// SOCKS response structure
struct SocksResponse {
    Version version;
    ReplyCode reply_code;
    AddressType address_type;
    std::string bind_address;
    uint16_t bind_port;

    SocksResponse()
        : version(Version::SOCKS5), reply_code(ReplyCode::SUCCESS),
          address_type(AddressType::IPV4), bind_port(0) {}
};

} // namespace socks
