export module lambda_awaiter;
import async_simple;
import std.socks;

namespace util {

template <class Lambda> struct LambdaAwaiter {
    Lambda lambda_;
    async_simple::Executor *executor_ = nullptr;

    LambdaAwaiter(Lambda &&lambda) : lambda_(std::forward<Lambda>(lambda)) {}

    bool await_ready() { return false; }

    void await_suspend(std::coroutine_handle<> h) {
        executor_->schedule([this, h]() { this->lambda_(h); });
    }

    void await_resume() { return; }

    auto &&coAwait(async_simple::Executor *executor) {
        executor_ = executor;
        return *this;
    }
};

export template <class Lambda> auto lambda_awaiter(Lambda &&lambda) {
    return LambdaAwaiter<Lambda>(std::forward<Lambda>(lambda));
}

} // namespace util
