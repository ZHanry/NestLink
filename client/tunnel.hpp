#pragma once
#include "connection.hpp"

namespace nl::win {
bool reachable(const Target& target);
string local_status(const Target& target, const string& protocol);
string public_address(const Json& route, const string& domain);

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
             const string& protocol = "https");
};
} // namespace nl::win
