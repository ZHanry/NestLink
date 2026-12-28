#pragma once
#include "ice.hpp"
#include "secure.hpp"
#include "direct/retry.hpp"

namespace nl::win {
enum class CaptureMethod { gdi, tracked, duplication };
#ifdef NL_DIRECT_LOOPBACK
// Fault injection for synthetic video only. The production build has no hook.
inline std::function<bool(string_view&)> synthetic_wire;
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
    void paired_retry(std::unique_ptr<paired_udp::Retry> retry);

    bool pairing() const { return pairing_udp; }

    bool enhanced() const { return direct() && held_round(); }

    void configure(const IceOptions& options, IceChange change);
    void tick();
    unsigned poll_ms() const;

    bool send(string_view data) { return write(data, true); }

    // Clipboard synchronization has its own cancellation path. A busy
    // clipboard must never turn a healthy remote session into a reconnect.
    bool try_send(string_view data) { return write(data, false); }

    // Optional statistics may be skipped when the direct send queue is full.
    void send_stats(string_view data) { write(data, false); }

    bool tell(const Json& event) { return send("J" + event.dump()); }

    void receive(string_view envelope);
    bool direct() const;
    void interrupt();

    bool authenticated() const { return peer_ready; }

    void stop();
    // Display only. These addresses must stay out of diagnostics and path reports.
    std::pair<string, string> selected_ips() const;
    Json diagnostics() const;
    void viewer_stats(int fps, int kbps, bool hardware, bool hevc, int width, int height, int requested, int mbps);

    const Json& peer_info() const { return peer_report; }

    const string& phase() const { return stage; }

    int transport_rtt() const { return measured_rtt.load(); }

    void frame_time(int ms, CaptureMethod method);

private:
    Signaler forward, forward_report;
    std::shared_ptr<Inbox> inbox;
    std::mutex writer;
    std::atomic<int> selected{-1};
    std::atomic<bool> stopped{}, stalled{};
    std::atomic<int> frame_ms{-1}, measured_rtt{-1};
    std::atomic<CaptureMethod> capture_method{};
    IceOptions options;
    std::vector<Interface> original_interfaces;
    unsigned original_route{}; // only meaningful while original_interfaces is not empty
    std::array<std::shared_ptr<Route>, 3> routes;
    std::unique_ptr<paired_udp::Retry> paired;
    bool pairing_udp{}, first_mapped{};
    const string peer_device;
    string smart_status{"off"};
    bool smart_peer{}, smart_tried{}, preferred_udp{}, restoring_ordinary{};
    int pairing_id{}, last_pairing_id{};
    Clock::time_point next_survey{};
    bool started{}, offer{}, reporting{}, peer_disabled{}, peer_ready{};
    int generation{}, tries{}, peer_count{1}, peer_family{}, peer_alternate{};
    string stage{"waiting"}, reason, last_stage;
    Json previous, peer_report, probed;
    int viewer_fps{}, viewer_kbps{}, video_width{}, video_height{}, target_fps{}, target_mbps{};
    bool hardware_video{}, hevc_video{}, viewer_video{};
    Clock::time_point began{}, last_candidate{}, next{}, choose{}, announce{}, last_request{}, healthy{};
    void retire(int keep = -1);
    bool new_source() const;
    void retry(string why, bool immediate = false);
    void start_round();
    void send_ready(const IceOptions&);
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
    bool write(string_view data, bool required);
    bool transmit(int channel, string_view envelope, size_t limit);
};
} // namespace nl::win
