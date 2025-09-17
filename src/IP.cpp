module;

#include <arpa/inet.h>
#include <netinet/in.h>

module socks:IP_impl;
import :IP;
import socks.common;

namespace socks {
std::pair<std::string, uint16_t>
parse_address_and_port(socks::data_view data, size_t &offset,
                       socks::AddressType &address_type, size_t &host_begin,
                       size_t &host_len) {
    if (data.size() < offset + 1) {
        throw std::runtime_error("Invalid data length for address type");
    }

    address_type = static_cast<socks::AddressType>(data[offset++]);
    std::string host;
    uint16_t port;

    switch (address_type) {
    case socks::AddressType::IPV4: {
        if (data.size() < offset + 4 + 2) {
            throw std::runtime_error("Invalid IPv4 address length");
        }

        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &data[offset], ip_str, INET_ADDRSTRLEN);
        host = ip_str;
        host_begin = offset;
        host_len = 4;
        offset += 4;
        break;
    }
    case socks::AddressType::DOMAIN: {
        if (data.size() < offset + 1) {
            throw std::runtime_error("Invalid domain length");
        }

        uint8_t domain_len = data[offset++];
        if (data.size() < offset + domain_len + 2) {
            throw std::runtime_error("Invalid domain address length");
        }

        host = std::string(data.begin() + offset,
                           data.begin() + offset + domain_len);
        host_begin = offset;
        host_len = domain_len;
        offset += domain_len;
        break;
    }
    case socks::AddressType::IPV6: {
        if (data.size() < offset + 16 + 2) {
            throw std::runtime_error("Invalid IPv6 address length");
        }

        char ip_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &data[offset], ip_str, INET6_ADDRSTRLEN);
        host = ip_str;
        host_begin = offset;
        host_len = 16;
        offset += 16;
        break;
    }
    default:
        throw std::runtime_error(
            "Unsupported address type for parsing address");
    }

    if (data.size() < offset + 2) {
        throw std::runtime_error("Invalid port length");
    }

    port = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
    offset += 2;

    return std::make_pair(host, port);
}

std::pair<std::string, uint16_t> parse_address_and_port(socks::data_view data,
                                                        size_t &offset) {
    size_t host_begin = 0;
    size_t host_len = 0;
    socks::AddressType address_type = socks::AddressType::IPV4;
    return parse_address_and_port(data, offset, address_type, host_begin,
                                  host_len);
}

socks::SocksRequest parse_connect_request(const socks::data &data) {
    if (data.size() < 4) {
        throw std::runtime_error("Invalid connect request");
    }

    socks::SocksRequest request;

    if (data[0] != static_cast<uint8_t>(socks::Version::SOCKS5)) {
        throw std::runtime_error("Unsupported SOCKS version");
    }

    request.command = static_cast<socks::Command>(data[1]);
    if (request.command != socks::Command::CONNECT) {
        throw std::runtime_error("Only CONNECT command is supported");
    }

    if (data[2] != 0x00) {
        throw std::runtime_error("Invalid reserved field");
    }

    size_t offset = 3;
    auto [host, port] = parse_address_and_port(data, offset);
    request.host = host;
    request.port = port;

    return request;
}
} // namespace socks