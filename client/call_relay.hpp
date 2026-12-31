#pragma once
#include "connection.hpp"

namespace nl::win {
// 只承载已加密的当前远控会话。收发线程均不访问界面和用户凭据。
class CallRelay {
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<string> outgoing, incoming;
    size_t queued{}, received{};
    bool closed{};

public:
    void run(const Endpoint& endpoint, const string& ticket);
    void stop();
    bool enqueue(string packet);
    size_t buffered();
    bool read(std::deque<string>& batch);
};
} // namespace nl::win
