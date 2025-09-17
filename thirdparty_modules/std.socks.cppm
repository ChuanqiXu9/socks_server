// FIXME: This is a workaround implementation for std module
// to ease the use of modules. Please replace this with the official std module
// when that is available.
module;
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <ostream>
#include <queue>
#include <random>
#include <ratio>
#include <regex>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wreserved-module-identifier"
#endif

export module std.socks;

#if defined(__clang__)
#pragma clang diagnostic pop
#endif

export using ::uint8_t;
export using ::size_t;

export using ::exit;
export using ::tolower;

export namespace std {
using std::size_t;

using std::ofstream;
using std::vector;

namespace filesystem {
using std::filesystem::create_directories;
using std::filesystem::path;
using std::filesystem::remove;
using std::filesystem::rename;
} // namespace filesystem

namespace chrono {
using std::chrono::duration_cast;
using std::chrono::milliseconds;
using std::chrono::seconds;
using std::chrono::system_clock;
using std::chrono::operator%;
using std::chrono::operator-;
using std::chrono::steady_clock;
} // namespace chrono

using std::ios;
using std::localtime;
using std::lock_guard;
using std::put_time;
using std::streampos;

using std::queue;

using std::scoped_lock;
using std::try_to_lock;

using std::rand;

using std::stod;
using std::stof;
using std::stoi;
using std::stold;
using std::stoll;
using std::stoul;
using std::stoull;

using std::transform;

using std::exception;
using std::rethrow_exception;
using std::runtime_error;
using std::strerror;
using std::string;
using std::to_string;

using std::move;

using std::forward;

using std::make_shared;
using std::make_unique;
using std::shared_ptr;
using std::unique_ptr;

using std::remove_if;

using std::copy;

using std::max;
using std::min;

using std::make_pair;
using std::pair;

using std::ostringstream;

using std::isprint;

using std::make_tuple;
using std::tie;
using std::tuple;

using std::dec;
using std::setfill;
using std::setw;

using std::atoi;
using std::atomic;
using std::cerr;
using std::condition_variable;
using std::cout;
using std::endl;
using std::function;
using std::future;
using std::hex;
using std::memory_order_acq_rel;
using std::memory_order_acquire;
using std::memory_order_relaxed;
using std::memory_order_release;
using std::mutex;
using std::promise;
using std::unique_lock;
using std::unordered_map;

using std::map;

using std::operator+;
using std::flush;

using std::array;

using std::error_code;

using std::mt19937;
using std::random_device;
using std::uniform_int_distribution;

using std::regex;
using std::regex_match;

using std::memcpy;
using std::memset;

using std::span;

using std::coroutine_handle;
using std::coroutine_traits;
using std::noop_coroutine;
using std::noop_coroutine_handle;
using std::noop_coroutine_promise;
using std::suspend_always;
using std::suspend_never;
} // namespace std

export using ::memcpy;
export using ::memset;
export using ::close;

export using ::strerror;
export using ::uint16_t;
export using ::uint32_t;
export using ::int32_t;
export using ::int64_t;

export namespace std {

using std::swap;
using std::thread;
namespace this_thread {
using std::this_thread::get_id;
using std::this_thread::sleep_for;
using std::this_thread::sleep_until;
using std::this_thread::yield;
} // namespace this_thread
using std::operator==;
using std::operator!=;
using std::operator<;
using std::operator>;
using std::operator<=;
using std::operator>=;

using std::operator<<;
using std::hash;
} // namespace std

export namespace std {
using std::countr_zero;
using std::popcount;
using std::promise;
using std::unordered_map;
} // namespace std

#if defined(__GLIBCXX__) || defined(__GLIBCPP__)
export namespace __gnu_cxx {
using __gnu_cxx::operator==;
using __gnu_cxx::operator-;
} // namespace __gnu_cxx

export namespace std {
namespace __detail {
using std::__detail::_Node_const_iterator;
#if __GLIBCXX__ < 20220506
using std::__detail::operator==;
#endif
} // namespace __detail
} // namespace std
#endif
