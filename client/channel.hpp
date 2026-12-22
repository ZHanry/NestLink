#pragma once
#include "ice.hpp"
#include "secure.hpp"

namespace nl::win {
// Signaling and the direct data channel share one cipher and replay window.
// Only the offerer starts rounds. Replacing ICE never replaces the session.
class Channel {
public:
    using Signaler = std::function<bool(string)>;
    using Receiver = std::function<void(string)>;
    struct Inbox;
    struct Route;

    Channel(const Identity& local, const string& remote, const string& context, const string& me,
            const string& peer, Signaler forward, Receiver consume);
    ~Channel();
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    void begin(bool offerer, const IceOptions& options);
    void configure(const IceOptions& options, IceChange change);
    void tick();
    unsigned poll_ms() const;
    bool send(string_view data);

    bool tell(const Json& event) { return send("J" + event.dump()); }

    void receive(string_view envelope);
    bool direct() const;
    void interrupt();

    bool authenticated() const { return peer_ready; }

    void stop();
    Json diagnostics() const;
    void viewer_stats(int fps, int kbps, bool hardware);

    const Json& peer_info() const { return peer_report; }

    const string& phase() const { return stage; }

    int transport_rtt() const { return measured_rtt.load(); }

    void frame_time(int ms, bool dxgi);

private:
    Signaler forward;
    std::shared_ptr<Inbox> inbox;
    std::mutex writer;
    std::atomic<int> selected{-1};
    std::atomic<bool> stopped{}, stalled{};
    std::atomic<int> frame_ms{-1}, measured_rtt{-1};
    std::atomic<bool> desktop_changes{};
    IceOptions options;
    std::vector<Interface> original_interfaces;
    unsigned original_route{}; // only meaningful while original_interfaces is not empty
    std::array<std::shared_ptr<Route>, 3> routes;
    bool started{}, offer{}, reporting{}, peer_disabled{}, peer_ready{};
    int generation{}, tries{}, peer_count{1}, peer_family{}, peer_alternate{};
    string stage{"waiting"}, reason, last_stage;
    Json previous, peer_report, probed;
    int viewer_fps{}, viewer_kbps{};
    bool hardware_video{}, viewer_video{};
    Clock::time_point began{}, last_candidate{}, next{}, choose{}, announce{}, last_request{}, healthy{};
    void retire(int keep = -1);
    bool new_source() const;
    void retry(string why, bool immediate = false);
    void start_round();
    bool signal(Json event);
    void accept(const Json& event);
    void add_candidates(Route& r, Clock::time_point now);
    void release(Route& r, bool synced, Clock::time_point now);
    void create(int slot, const IcePath& path);
    void poll_routes(Clock::time_point now);
    bool transmit(int channel, string_view envelope);
};
} // namespace nl::win
