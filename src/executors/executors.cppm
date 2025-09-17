export module socks:executors;
import async_simple;
import :threadpool;
import std.socks;

namespace socks {

static constexpr int64_t kContextMask = 0x40000000;

class SocksExecutor : public async_simple::Executor {

  public:
    using Func = Executor::Func;
    using Context = Executor::Context;

  public:
    explicit SocksExecutor(size_t threadNum) : _pool(threadNum) {}
    ~SocksExecutor() {}

  public:
    bool schedule(Func func) override {
        return _pool.schedule(std::move(func)) == ThreadPool::ERROR_NONE;
    }
    bool currentThreadInExecutor() const override {
        return _pool.getCurrentId() != -1;
    }
    async_simple::ExecutorStat stat() const override {
        return async_simple::ExecutorStat();
    }

    size_t currentContextId() const override { return _pool.getCurrentId(); }

    Context checkout() override {
        // avoid CurrentId equal to NULLCTX
        return reinterpret_cast<Context>(_pool.getCurrentId() | kContextMask);
    }

    bool checkin(Func func, Context ctx,
                 async_simple::ScheduleOptions opts) override {
        int64_t id = reinterpret_cast<int64_t>(ctx);
        auto prompt =
            _pool.getCurrentId() == (id & (~kContextMask)) && opts.prompt;
        if (prompt) {
            func();
            return true;
        }
        return _pool.schedule(std::move(func)) == ThreadPool::ERROR_NONE;
    }

    async_simple::IOExecutor *getIOExecutor() override { return nullptr; }

  private:
    ThreadPool _pool;
};

} // namespace socks
