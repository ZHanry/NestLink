#pragma once
#include "ice.hpp"
#include "relay_stream.hpp"
#include "direct/retry.hpp"

namespace nl::win {
enum class CaptureMethod { gdi, tracked, duplication };
#ifdef NL_DIRECT_LOOPBACK
// Fault injection for synthetic video only. The production build has no hook.
inline std::function<bool(string_view&)> synthetic_wire;
inline std::function<bool()> synthetic_video_busy;
inline std::function<bool(string_view)> synthetic_metadata_busy;
inline std::function<void(string_view)> synthetic_sealed;
#endif

// Signaling and the direct data channel share one cipher and replay window.
// Only the offerer starts rounds. Replacing ICE never replaces the session.
class Channel {
public:
    using Signaler = std::function<bool(string)>;
    using Receiver = std::function<void(string)>;
    struct Inbox;
    struct Route;

    Channel(const Identity& local, const string& remote, const string& context, const string& me,
            const string& peer, Signaler forward, Receiver consume, Signaler report = {});
    ~Channel();
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    void begin(bool offerer, const IceOptions& options);
    // The runtime supplies only the ticket request for this authorized SID.
    // Stream creation stays off the UI thread and uses a fresh key context.
    void set_relay(Signaler request) { request_ticket = std::move(request); }
    void relay_ticket(const Json&, const Identity&, const string& address, Tasks&);
    void set_route(const string& mode, bool allowed);
    void retry_route();
    bool connected() const { return live_round != 0 && !stopped && !stalled; }
    bool relayed() const { return connected() && selected < 0; }
    bool awaiting_relay() const { return relay_grace != Clock::time_point{}; }
    void paired_retry(std::unique_ptr<paired_udp::Retry> retry);

    bool pairing() const { return pairing_udp; }

    bool enhanced() const { return direct() && held_round(); }

    void configure(const IceOptions& options, IceChange change);
    void tick();
    unsigned poll_ms() const;

    enum class Delivery { sent, busy, lost };

    bool send(string_view data) { return write(data, true) == Delivery::sent; }

    // A media worker can outlive its selected ICE round while a driver is busy.
    int active_round() const { return live_round; }

    Delivery send_video(string_view data, int round) { return write(data, true, round); }

    // Clipboard synchronization has its own cancellation path. A busy
    // clipboard must never turn a healthy remote session into a reconnect.
    bool try_send(string_view data, int round = 0) { return write(data, false, round) == Delivery::sent; }

    // Optional statistics may be skipped when the direct send queue is full.
    bool send_stats(string_view data, int round) { return write(data, false, round) == Delivery::sent; }

    void delivery_progress(Clock::time_point transmitted, Clock::time_point& progress, bool& arrived) const;

    bool tell(const Json& event, int round = 0) {
        return write("J" + event.dump(), true, round) == Delivery::sent;
    }

    void receive(string_view envelope);
    bool direct() const;
    void interrupt(int round = 0);

    bool authenticated() const { return peer_ready; }

    void stop();
    // Display only. These addresses must stay out of diagnostics and path reports.
    std::pair<string, string> selected_ips() const;
    Json diagnostics() const;
    void viewer_stats(int fps, int kbps, bool hardware, int width, int height, int requested, int mbps);

    const Json& peer_info() const { return peer_report; }

    const string& phase() const { return stage; }

    int transport_rtt() const { return measured_rtt.load(); }

    void frame_time(int ms, CaptureMethod method);
    void link_weak(bool value, int round) {
        if (round == live_round)
            weak_round = value ? round : 0;
    }
    bool weak_link() const;

private:
    Signaler forward, forward_report;
    std::shared_ptr<Inbox> inbox;
    std::mutex writer;
    std::atomic<int> selected{-1}, live_round{};
    std::atomic<bool> stopped{};
    std::atomic<const char*> stalled{};
    std::atomic<int> frame_ms{-1}, measured_rtt{-1}, weak_round{};
    std::atomic<CaptureMethod> capture_method{};
    IceOptions options;
    std::vector<Interface> original_interfaces;
    unsigned original_route{}; // only meaningful while original_interfaces is not empty
    std::array<std::shared_ptr<Route>, 3> routes;
    std::unique_ptr<paired_udp::Retry> paired;
    bool pairing_udp{}, first_mapped{}, renewable{};
    const string peer_device, peer_key, relay_context, local_id, remote_id;
    Signaler request_ticket;
    std::shared_ptr<RelayStream> relay;
    string relay_tag, peer_mode{"direct"};
    Clock::time_point relay_due{}, relay_timeout{}, relay_grace{};
    unsigned relay_failures{};
    string route_mode() const;
    void reset_paths();
    void choose_mode(bool retry = false);
    void start_relay(string tag, int round);
    void fail_relay();
    bool poll_relay(Clock::time_point now);
    bool accept_route(const Json&, const string& op, int round);
    string smart_status{"off"};
    bool smart_peer{}, smart_tried{}, preferred_udp{}, restoring_ordinary{};
    int pairing_id{}, last_pairing_id{};
    Clock::time_point next_survey{};
    bool started{}, offer{}, reporting{}, peer_disabled{}, peer_ready{}, peer_system{}, reported_weak{};
    int generation{}, tries{}, peer_count{1}, peer_family{}, peer_alternate{};
    string stage{"waiting"}, reason, last_stage, interruption;
    Json previous, peer_report, probed;
    int viewer_fps{}, viewer_kbps{}, video_width{}, video_height{}, target_fps{}, target_mbps{};
    bool hardware_video{}, viewer_video{};
    Clock::time_point began{}, last_candidate{}, next{}, choose{}, announce{}, last_request{}, healthy{};
    void retire(int keep = -1);
    bool new_source() const;
    void retry(string why, bool immediate = false);
    void start_round();
    void send_ready(const IceOptions&);
    void send_paths(size_t count);
    void try_smart(Clock::time_point now, int progress);
    bool send_pairing(Json item);
    void end_pairing(const string& why, bool notify = true);
    void remember_first_mapping();
    void poll_pairing();
    void cancel_pairing(bool forget);
    bool held_round() const;
    bool signal(Json event);
    void accept(const Json& event);
    void add_candidates(Route& r, Clock::time_point now);
    void release(Route& r, bool synced, Clock::time_point now);
    void create(int slot, const IcePath& path, std::shared_ptr<paired_udp::VerifiedSocket> held = {});
    void poll_routes(Clock::time_point now);
    Delivery write(string_view data, bool required, int round = 0);
    bool transmit(int channel, string_view envelope);
};
} // namespace nl::win
