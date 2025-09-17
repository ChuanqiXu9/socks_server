export module socks.common;
import std.socks;
namespace socks {

export using data = std::vector<uint8_t>;
export using data_view = std::span<const uint8_t>;

} // namespace socks
