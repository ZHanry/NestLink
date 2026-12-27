#pragma once
#include "sequence_rule.hpp"
#include "socket.hpp"

namespace nl::win::paired_udp::sequence {
using Time = Clock::time_point;

// A batch holds all four bindings until its caller moves out the verified path.
struct Survey {
    const Interface& card;
    Endpoint primary, secondary;
    std::array<Time, 2>& next;
    std::set<uint16_t>& used;
    std::function<void(std::chrono::milliseconds)> poll;
    std::function<bool()> current;
    std::stop_token cancel;
    bool retry_missing{};

    // Windows can recycle a recently closed ephemeral port before its NAT
    // mapping has expired. Keep the seed distinct from all control sockets.
    bool open_fresh(Socket& socket) {
        for (int trial = 0; trial < 4; ++trial) {
            if (socket.open_local(card, 0) && used.insert(socket.port).second)
                return true;
            socket.reset();
        }
        return false;
    }
};

struct Sample {
    Socket socket;
    std::array<Reply, 2> replies{};
    std::array<int, 2> repeats{};
    Time last{};
};

struct Burst {
    std::array<Sample, slots> binds;
    std::array<int, slots> order{};
    Labels r{}, s{};
    Row row;
    Time first{};
    bool submitted{};

    Sample& at(int i) { return binds[order[i]]; }

    void run(Survey&, int block, Endpoint& exit, const string& marker_data = {}, Endpoint peer = {},
             std::span<const Row> controls = {});
};
} // namespace nl::win::paired_udp::sequence
