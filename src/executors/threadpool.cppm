export module socks:threadpool;
import std.socks;
import :queue;

namespace socks {
class ThreadPool {
  public:
    struct WorkItem {
        std::function<void()> fn = nullptr;
    };

    enum ERROR_TYPE {
        ERROR_NONE = 0,
        ERROR_POOL_HAS_STOP,
        ERROR_POOL_ITEM_IS_NULL,
    };

    explicit ThreadPool(size_t threadNum);
    ~ThreadPool();

    ThreadPool::ERROR_TYPE schedule(std::function<void()> fn);
    int32_t getCurrentId() const;
    size_t getItemCount() const;
    int32_t getThreadNum() const { return _threadNum; }

  private:
    std::pair<size_t, ThreadPool *> *getCurrent() const;
    int32_t _threadNum;

    Queue<WorkItem> _queue;
    std::vector<std::thread> _threads;

    std::atomic<bool> _stop;
};

ThreadPool::ThreadPool(size_t threadNum) : _threadNum(threadNum), _stop(false) {
    auto worker = [this](size_t id) {
        auto current = getCurrent();
        current->first = id;
        current->second = this;
        while (true) {
            WorkItem workerItem = {};

            if (!_queue.pop(workerItem)) {
                if (_stop)
                    break;
                else
                    continue;
            }

            if (workerItem.fn)
                workerItem.fn();
        }
    };

    _threads.reserve(_threadNum);

    for (auto i = 0; i < _threadNum; ++i) {
        _threads.emplace_back(worker, i);
    }
}

ThreadPool::~ThreadPool() {
    _stop = true;
    _queue.stop();
    for (auto &thread : _threads)
        thread.join();
}

ThreadPool::ERROR_TYPE ThreadPool::schedule(std::function<void()> fn) {
    if (nullptr == fn) {
        return ERROR_POOL_ITEM_IS_NULL;
    }

    if (_stop) {
        return ERROR_POOL_HAS_STOP;
    }

    _queue.push(WorkItem{std::move(fn)});
    return ERROR_NONE;
}

std::pair<size_t, ThreadPool *> *ThreadPool::getCurrent() const {
    static thread_local std::pair<size_t, ThreadPool *> current(-1, nullptr);
    return &current;
}

int32_t ThreadPool::getCurrentId() const {
    auto current = getCurrent();
    if (this == current->second) {
        return current->first;
    }
    return -1;
}

size_t ThreadPool::getItemCount() const { return _queue.size(); }
} // namespace socks
