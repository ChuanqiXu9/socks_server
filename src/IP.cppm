export module socks:IP;
import std.socks;
import socks.common;
import :socks_protocol;

namespace socks {
export std::pair<std::string, uint16_t>
parse_address_and_port(socks::data_view data, size_t &offset,
                       socks::AddressType &address_type, size_t &host_begin,
                       size_t &host_len);

export std::pair<std::string, uint16_t>
parse_address_and_port(socks::data_view data, size_t &offset);

export socks::SocksRequest parse_connect_request(const socks::data &data);
} // namespace socks
