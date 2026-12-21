#pragma once
#include "ice.hpp"
#include "secure.hpp"

namespace nl::win {
// Relay, trickled ICE, and direct delivery share one cipher and replay window.
// Only the offerer starts rounds. Replacing ICE never replaces the session.
class Channel {
public:
    using Relay = std::function<bool(string)>;
    using Receiver = std::function<void(string)>;
    struct Inbox;
    struct Route;

    Channel(const Identity& local, const string& remote, const string& context, const string& me,
            const string& peer, Relay relay, Receiver consume);
    ~Channel();
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    void begin(bool offerer, const IceOptions& options);
    void configure(const IceOptions& options, bool restart);
    void tick();
    bool send(string_view data, bool via_relay = false);

    bool tell(const Json& event, bool via_relay = false) { return send("J" + event.dump(), via_relay); }

    void receive(string_view envelope);
    bool direct() const;
    void fallback();
    void stop();
    Json diagnostics() const;
    void viewer_stats(int fps, int kbps, bool hardware);

    const Json& peer_info() const { return peer_report; }

    const string& phase() const { return stage; }

    int transport_rtt() const { return measured_rtt.load(); }

    void frame_time(int ms, bool dxgi);

private:
    Relay relay;
    std::shared_ptr<Inbox> inbox;
    std::mutex writer;
    std::atomic<int> selected{-1};
    std::atomic<bool> stopped{}, stalled{};
    std::atomic<int> frame_ms{-1}, measured_rtt{-1};
    std::atomic<bool> desktop_changes{};
    IceOptions options;
    std::array<std::shared_ptr<Route>, 3> routes;
    bool started{}, offer{}, reporting{}, peer_disabled{};
    int generation{}, tries{}, peer_count{1};
    string stage{"waiting"}, reason, last_stage;
    Json previous, peer_report, probed;
    int viewer_fps{}, viewer_kbps{};
    bool hardware_video{}, viewer_video{};
    Clock::time_point began{}, last_candidate{}, next{}, choose{}, announce{}, last_request{}, healthy{};
    void retire(int keep = -1);
    void retry(const string& why, bool immediate = false);
    void start_round();
    void signal(Json event);
    void accept(const Json& event);
    void create(int slot, const IcePath& path);
    void poll_routes(Clock::time_point now);
    bool transmit(int channel, string_view envelope);
};
} // namespace nl::win
