#pragma once
#include "secure.hpp"

namespace nl::win {
// Relay and direct delivery use the same cipher and replay window. The signalling
// server sees routing identifiers but never receives SDP, ICE addresses or content.
class Channel {
public:
    using Relay = std::function<bool(string)>;
    using Receiver = std::function<void(string)>;
    struct Inbox;

    Channel(const Identity& local, const string& remote, const string& context, const string& me,
            const string& peer, Relay relay, Receiver consume);
    ~Channel();
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    void begin(bool offerer, const string& stun);
    void tick();
    bool send(string_view data, bool via_relay = false);

    bool tell(const Json& event, bool via_relay = false) { return send("J" + event.dump(), via_relay); }

    void receive(string_view envelope);
    bool direct() const;
    void fallback();
    void stop();

private:
    Relay relay;
    std::shared_ptr<Inbox> inbox;
    std::mutex writer;
    int pc{-1}, dc{-1};
    bool offer{}, sent_sdp{}, remote_set{};
    std::atomic<bool> stopped{}, connected{};
    Clock::time_point gathering{}, heartbeat{};
    bool transmit(string_view envelope);
};
} // namespace nl::win
