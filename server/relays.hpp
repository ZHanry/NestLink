#pragma once
#include "store.hpp"
#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <optional>

namespace nl {
// Matches one-time tickets for dedicated relay sockets. The hub decides who may ask and when a session
// stops being authorized. This class knows nothing about sockets or traffic.
class Relays {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;

    struct Seat {
        string id;
        size_t side{};
        bool mesh{};
    };

    static constexpr std::chrono::seconds wait{10};
    static constexpr size_t max_total = 256, max_device = 64;

    // Called after a pair is forgotten. It may safely call drop() for the same pair.
    std::function<void(const string& id)> stopped;

    // Empty when refused. Only call this for two currently authorized devices.
    string issue(const string& sid, const string& tag, const string& device, const string& other, bool mesh,
                 Time t = Clock::now());
    std::optional<Seat> redeem(const string& ticket, Time t = Clock::now());
    void stop(const string& sid);
    void stop_all();
    void drop(string id);
    void expire(Time t = Clock::now());

private:
    struct End {
        string device, ticket;
        bool joined{};
    };

    struct Pair {
        std::array<End, 2> ends; // The first one opened the pair and is charged for it.
        Time expires{};
        bool mesh{};
    };

    std::map<string, Pair> pairs; // Session ID followed by the attempt's tag.
};
} // namespace nl
