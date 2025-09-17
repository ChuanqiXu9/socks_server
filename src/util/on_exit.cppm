export module on_exit;
import std.socks;

namespace util {

template <class Callback> class OnExit {
  private:
    Callback callback_;

  public:
    OnExit(Callback &&callback) : callback_(std::move(callback)) {}
    ~OnExit() { callback_(); }
};

export template <class Callback>
[[nodiscard]] auto on_exit(Callback &&callback) {
    return OnExit<Callback>(std::forward<Callback>(callback));
}

} // namespace util
