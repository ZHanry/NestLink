#pragma once
#include "connection.hpp"

namespace nl::win {
bool reachable(const Target& target);
string local_status(const Target& target, const string& protocol);
string public_address(const Json& route, const string& domain);

// At most one unused WebSocket per signed-in publisher. No visitor data,
// route, local connection or stream ticket is ever returned to this slot.
struct PendingWebStream {
    std::unique_ptr<Wire> wire;
    Clock::time_point expires{};
};

class WebStandby {
    struct Slot;
    std::shared_ptr<Slot> slot;

public:
    ~WebStandby() { cancel(); }

    void cancel();
    PendingWebStream take(Tasks& tasks, const Endpoint& ep, const string& protocol);
};

class Tunnel {
    std::mutex mutex;
    SOCKET local = INVALID_SOCKET;
    std::atomic<bool> stopped{};

public:
    const string id;

    explicit Tunnel(string id)
        : id(std::move(id)) {}

    Tunnel(const Tunnel&) = delete;
    Tunnel& operator=(const Tunnel&) = delete;
    ~Tunnel();
    void stop();
    bool run(const Endpoint& endpoint, const string& ticket, const Target& target,
             const string& protocol = "https", PendingWebStream pending = {});
};
} // namespace nl::win
