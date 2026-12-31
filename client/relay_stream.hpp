#pragma once
#include "connection.hpp"

namespace nl::win {
// A relay is a dedicated, ordered WebSocket. It cannot enqueue traffic on
// the signaling connection. The worker owns the socket, never the UI.
class RelayStream {
public:
    using Receiver = std::function<void(const RelayStream&, string)>;
    RelayStream(const Identity& local, const string& peer_key, const string& context, const string& me,
                const string& peer, bool mesh, Receiver receive);
    void run(const Endpoint& endpoint, const string& ticket);
    void stop();
    void activate();
    bool enqueue(string_view data, size_t limit);
    bool closed() const { return stopped; }
    int latency() const { return rtt; }
    int variation() const { return jitter; }
    bool delayed() const {
        const auto since = waiting.load();
        return since != Clock::time_point{} && Clock::now() - since > 2500ms;
    }

private:
    Cipher cipher;
    const size_t max_message;
    Receiver consume;
    std::atomic<bool> stopped{};
    std::atomic<int> rtt{-1}, jitter{-1};
    std::mutex mutex;
    std::condition_variable changed;
    bool active{};
    std::deque<string> queue;
    size_t bytes{};
    string pending, reply;
    std::atomic<Clock::time_point> waiting{};
    Clock::time_point sent{}, next{}, heard{};
    void writer(Wire&);
    void reader(Wire&);
};
} // namespace nl::win
