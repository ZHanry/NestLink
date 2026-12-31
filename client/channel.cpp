#include "channel.hpp"
#include <rtc/rtc.h>
#include <map>
#include <set>

namespace nl::win {
namespace {
// Callbacks can arrive after a round ends. Keep the per-socket state alive, never
// the Channel, its window, or an unrelated round's reassembly buffer.
std::mutex registry_lock;
std::map<int, std::weak_ptr<Channel::Route>> registry;

std::shared_ptr<Channel::Route> lookup(int id) {
    std::lock_guard lock(registry_lock);
    auto it = registry.find(id);
    return it == registry.end() ? nullptr : it->second.lock();
}

constexpr size_t piece = 16 * 1024 - 1;
constexpr size_t candidate_limit = 48;
constexpr auto round_limit = 14s;
// One outstanding ping per reliable, ordered stream. Leave room for a late
// echo, the next 500 ms tick and propagation before the listener times out.
constexpr auto echo_timeout = 6s;
constexpr auto ping_silence = echo_timeout + 1500ms;
constexpr auto stable_period = 20s;
constexpr int attempt_limit = 3;
constexpr auto max_round = 24s;
// Leave the library's whole 7.5 s check schedule within round_limit.
// Slow STUN discovery must not consume the wait for the coordination message.
constexpr auto hold_limit = 2500ms;
constexpr auto hold_deadline = 5s;
constexpr auto lead_limit = 250ms;

struct Probe {
    Clock::time_point sent{}, last{}, next{}, progress{};
    string pending;
    int rtt{-1}, jitter{-1}, serial{};

    string ping(Clock::time_point now, std::chrono::seconds interval) {
        if (now < next || !pending.empty())
            return {};
        sent = now;
        next = now + interval;
        pending = std::to_string(++serial);
        return pending;
    }

    bool pong(string_view token) {
        if (pending.empty() || token != pending)
            return false;
        last = Clock::now();
        pending.clear();
        int ms =
            std::max(1, int(std::chrono::duration_cast<std::chrono::milliseconds>(last - sent).count()));
        if (rtt >= 0)
            jitter = jitter < 0 ? std::abs(rtt - ms) : (3 * jitter + std::abs(rtt - ms) + 2) / 4;
        rtt = ms;
        return true;
    }

    // Progress proves liveness, but must never suppress receipts in the
    // opposite direction. Only a real ping or pong changes last.
    Clock::time_point activity() const { return std::max(last, progress); }

    bool expired(Clock::time_point now, bool selected) {
        if (pending.empty() || now - std::max(sent, progress) < (selected ? echo_timeout : 3500ms))
            return false;
        pending.clear();
        return true;
    }

    void report(Json& j) const {
        j["rtt"] = rtt;
        j["jitter"] = jitter;
    }
};

string candidate_type(string_view line) {
    for (auto type : {"host", "srflx", "prflx"}) {
        auto mark = string(" typ ") + type;
        auto at = line.find(mark);
        if (at != string_view::npos && (at + mark.size() == line.size() || line[at + mark.size()] == ' '))
            return type;
    }
    return {};
}

string candidate_field(string_view line, int index) {
    for (int i = 0; i < index; ++i) {
        auto space = line.find(' ');
        if (space == string_view::npos)
            return {};
        line.remove_prefix(space + 1);
    }
    return string(line.substr(0, line.find(' ')));
}

string candidate_address(string_view line) {
    return candidate_field(line, 4);
}

bool mapped_ipv4(string_view line) {
    return candidate_type(line) == "srflx" && ip_family(candidate_address(line)) == 4;
}

bool valid_candidate(string_view candidate, string_view mid) {
    return candidate.starts_with("candidate:") && candidate.size() <= 1024 &&
           candidate.find_first_of("\r\n\0", 0, 3) == string_view::npos &&
           !candidate_type(candidate).empty() && !fake_ip(candidate_address(candidate)) &&
           mid.size() <= 32 && mid.find_first_of("\r\n\0", 0, 3) == string_view::npos;
}

bool valid_sdp(const string& sdp) {
    return sdp.starts_with("v=0") && sdp.size() <= 24576 && sdp.find('\0') == string::npos &&
           sdp.find("\nm=application ") != string::npos;
}

string known_reason(const string& reason) {
    for (auto name :
         {"ice", "sdp", "candidate", "channel", "heartbeat", "quality", "stalled", "queue", "send", "ack",
          "network", "unsupported", "pair", "interface", "family", "timeout", "signaling"})
        if (reason == name)
            return reason;
    return "ice";
}
} // namespace

struct Channel::Inbox {
    Cipher cipher;
    std::mutex lock;
    Receiver consume;
    const RelayStream* current_relay{};
    std::deque<string> signals;
    size_t bytes{};
    // Preserve the last 30 heartbeat results across ICE restarts.
    std::bitset<30> timeouts;
    int samples{};
    std::atomic<Clock::time_point> progress{}, answered{}, heard{};

    void heartbeat(bool missed) {
        timeouts <<= 1;
        timeouts.set(0, missed);
        samples = std::min(30, samples + 1);
    }

    Inbox(const Identity& local, const string& remote, const string& context, const string& me,
          const string& peer, Receiver callback)
        : cipher(local, remote, context, me, peer)
        , consume(std::move(callback)) {}

    void deliver(string_view message, bool direct) {
        if (!consume)
            return;
        auto plain = cipher.open(message);
        if (!plain || plain->empty())
            return;
        if (plain->front() == 'S') {
            if (plain->size() <= 32768 && signals.size() < 192 && bytes + plain->size() <= 256 * 1024) {
                bytes += plain->size();
                signals.push_back(plain->substr(1));
            }
        } else if (direct) {
            // Even an authenticated envelope injected over WSS cannot deliver
            // a frame, grant, keystroke, file block or IP packet.
            consume(std::move(*plain));
        }
    }
};

struct Channel::Route {
    std::shared_ptr<Inbox> inbox;
    std::shared_ptr<paired_udp::VerifiedSocket> held_socket;
    IcePath path;
    int pc{-1}, dc{-1};
    bool initiator{}, local_set{}, remote_set{}, gathered{}, confirmed{}, retired{}, failure_sent{};
    rtcIceState ice{RTC_ICE_NEW};
    string description, failure, partial;
    Probe probe;
    int receipts{}, reported{};
    size_t unreported{};
    Clock::time_point partial_since{}, last_report{};
    Clock::time_point created = Clock::now();
    int mapped_ms{-1}, mapped_at_peer_check{-1};
    bool binding_seen{}, nominated{}, opened{}, nearby{}, physical_pair{}, system_pair{};
    unsigned local_port{};
    bool ipv4_pair{};
    std::deque<std::pair<string, string>> outgoing, incoming;
    std::set<string> local, remote;
    size_t received{}, generated{}, added{};
    unsigned local4{}, local6{}, remote4{}, remote6{}, skipped{}, global6{};
    // While staged, the peer's mapped IPv4 candidates wait in `held` until `due`
    // or its "go". Used by the ticking thread only, like `incoming`.
    std::deque<std::pair<string, string>> held;
    bool staged{}, mapped_sent{}, synced{}, aligned{};
    Clock::time_point due{}, sdp_sent{};
    Clock::duration one_way{};

    void progressed(Clock::time_point now) {
        probe.progress = now;
        if (initiator)
            inbox->progress = now;
    }

    // Bulk data can queue a ping or its echo, even if each message fits
    // in a single fragment. Do not treat occasional status updates as bulk.
    void report_progress(size_t bytes, bool fragmented) {
        const auto now = Clock::now();
        unreported = std::min(piece, unreported + bytes);
        const bool slow = fragmented && now - partial_since >= 500ms;
        if (now - last_report < 500ms || reported == INT_MAX ||
            (!slow && (unreported < piece || now - probe.last < 2s)))
            return;
        last_report = now;
        unreported = 0;
        const auto receipt = "p" + std::to_string(++reported);
        if (rtcSendMessage(dc, receipt.data(), int(receipt.size())) >= 0)
            progressed(now);
    }

    // Only a round-trip on this exact negotiated stream can promote a route.
    // 'u' is ordered ahead of the first application fragment on the winner.
    void fragment(string_view part) {
        if (part.empty() || part.size() > piece + 1)
            return;
        std::lock_guard guard(inbox->lock);
        if (retired || !inbox->consume)
            return;
        if (confirmed)
            inbox->heard = Clock::now();
        const char kind = part.front();
        part.remove_prefix(1);
        if (kind == 'h' && (!initiator || confirmed) && !part.empty() && part.size() <= 10) {
            unreported = 0;
            auto response = "a" + string(part);
            if (rtcSendMessage(dc, response.data(), static_cast<int>(response.size())) >= 0 && !initiator) {
                probe.last = Clock::now();
                probe.pending.clear();
            }
            return;
        }
        if (kind == 'a' && (initiator || confirmed)) {
            if (probe.pong(part) && confirmed && initiator) {
                unreported = 0;
                inbox->answered = probe.sent;
                inbox->heartbeat(false);
            }
            return;
        }
        if (kind == 'p' && confirmed && part.size() <= 10) {
            // The peer is still receiving a large message ahead of our ping.
            // Progress never confirms a new path, acknowledges a frame, or
            // supplies an RTT sample. Only this round's ordered stream counts.
            const int n = decimal(part);
            if (n > receipts) {
                receipts = n;
                progressed(Clock::now());
            }
            return;
        }
        if (kind == 'u' && !initiator && part.empty() && probe.last != Clock::time_point{}) {
            confirmed = true;
            return;
        }
        if (!confirmed || part.empty())
            return;
        if (kind == 's') {
            partial.clear();
            report_progress(part.size(), false);
            inbox->deliver(part, true);
            return;
        }
        if (kind == 'b') {
            partial.clear();
            partial_since = Clock::now();
        } else if ((kind != 'c' && kind != 'e') || partial.empty())
            return;
        if (partial.size() + part.size() > max_frame) {
            partial.clear();
            return;
        }
        partial.append(part);
        report_progress(part.size(), true);
        if (kind == 'e') {
            inbox->deliver(partial, true);
            partial.clear();
        }
    }
};

Channel::Channel(const Identity& local, const string& remote, const string& context, const string& me,
                 const string& peer, Signaler signaler, Receiver callback, Signaler status)
    : forward(std::move(signaler))
    , forward_report(std::move(status))
    , inbox(std::make_shared<Inbox>(local, remote, context, me, peer, std::move(callback)))
    , peer_device(peer + "/" + remote)
    , peer_key(remote)
    , relay_context(context + "/relay/")
    , local_id(me)
    , remote_id(peer)
    , reporting(context.starts_with("call/")) {}

Channel::~Channel() {
    stop();
}

void Channel::retire(int keep) {
    // Stop new writers and drain any in-flight send before deleting a handle.
    if (keep < 0) {
        // Freeze this decision when the route ends. A delayed pause from the
        // peer must not turn a short-lived path into an established one.
        if (healthy != Clock::time_point{})
            renewable = held_round() && Clock::now() - healthy >= stable_period;
        frame_ms = -1;
        viewer_video = false;
        if (smart_status == "selected")
            smart_status = "previous";
        {
            std::lock_guard lock(writer);
            live_round = 0;
            selected = -1;
            stalled = nullptr;
            if (relay)
                relay->stop();
        }
        if (relay) {
            std::lock_guard guard(inbox->lock);
            inbox->current_relay = nullptr;
            relay.reset();
        }
        relay_tag.clear();
    }
    for (auto& r : routes) {
        if (!r)
            continue;
        if (r->dc == keep && keep >= 0)
            continue;
        {
            std::lock_guard lock(registry_lock);
            registry.erase(r->pc);
            registry.erase(r->dc);
        }
        {
            std::lock_guard guard(inbox->lock);
            r->retired = true;
        }
        if (r->dc >= 0)
            rtcDeleteDataChannel(r->dc);
        if (r->pc >= 0)
            rtcDeletePeerConnection(r->pc);
        r.reset();
    }
    if (keep < 0) {
        inbox->progress = Clock::time_point{};
        inbox->answered = Clock::time_point{};
        inbox->heard = Clock::time_point{};
    }
}

void Channel::stop() {
    if (stopped.exchange(true))
        return;
    {
        std::lock_guard guard(inbox->lock);
        inbox->consume = {};
        inbox->signals.clear();
    }
    cancel_pairing(false);
    retire();
}

bool Channel::signal(Json event) {
    event["g"] = generation;
#ifdef NL_DIRECT_LOOPBACK
    // Avoid a same-host shortcut on the first attempt. Subsequent ordinary
    // rounds may use loopback to demonstrate fallback after a failed upgrade.
    if (str(event, "op") == "candidate") {
        const auto line = str(event, "candidate");
        if (!candidate_address(line).starts_with("127.") ||
            ((generation == 1 || GetEnvironmentVariableA("NESTLINK_FIXTURE_WAN", nullptr, 0)) &&
             candidate_type(line) == "host" &&
             !GetEnvironmentVariableA("NESTLINK_FIXTURE_LAN", nullptr, 0)))
            return false;
    }
#endif
    auto plain = "S" + event.dump();
    if (plain.size() > 32768 || stopped)
        return false;
    // Once connected, periodic diagnostic summaries stay on the direct link.
    const bool summary = str(event, "op") == "status";
    if (direct() && summary)
        return write(plain, false) == Delivery::sent;
    std::lock_guard lock(writer);
    auto& dispatch = summary && forward_report ? forward_report : forward;
    return !stopped && dispatch("S2" + inbox->cipher.seal(plain));
}

void Channel::paired_retry(std::unique_ptr<paired_udp::Retry> retry) {
    if (pairing_udp)
        end_pairing("off");
    cancel_pairing(true);
    paired = std::move(retry);
    smart_status = paired ? "waiting" : "off";
}

void Channel::send_ready(const IceOptions& settings) {
    Json ready{{"op", "ready"}, {"family", settings.single_family()}};
    if (request_ticket)
        ready["route"] = settings.route;
    if (paired) {
        ready["pairedUdp"] = int(paired->mode(settings));
        ready["smart"] = paired_udp::wire_version;
    }
    signal(std::move(ready));
}

void Channel::begin(bool initiator, const IceOptions& settings) {
    if (stopped || started)
        return;
    started = true;
    offer = initiator;
    peer_ready = !reporting && !request_ticket;
    // The answerer proves it has the session keys before any offers are sent.
    // This also keeps offers from racing asynchronous Web Crypto setup.
    if (!peer_ready && !offer)
        send_ready(settings);
    configure(settings, IceChange::restart);
}

void Channel::configure(const IceOptions& updated, IceChange change) {
    auto settings = updated;
    if (started && peer_ready && request_ticket) {
        // Route preferences have a separate lifetime from adapter discovery.
        // Re-enumerating a NIC must not tear down a working WSS stream.
        settings.route = options.route;
        settings.relay_allowed = options.relay_allowed;
        // A deliberate retry or network change starts a new route search
        // at both ends. The peer may already have exhausted its relay grace
        // period, in which case it ignores ordinary ICE offers.
        if (relay_tag.empty() && change != IceChange::discovery &&
            (stage == "relay_failed" || (stage == "failed" && route_mode() == "auto"))) {
            options = std::move(settings);
            retry_route();
            return;
        }
        if (!relay_tag.empty() || stage == "relay_failed" || stage == "relay_off" ||
            stage == "conflict") {
            options = std::move(settings);
            return;
        }
    }
    preferred_udp = false;
    if (settings.recent) {
        try {
            preferred_udp = settings.recent->prefer(peer_device, settings);
        } catch (const std::exception&) {
            // Failure to read a local preference never disables ICE.
        }
    }
    bool restart = change != IceChange::discovery;
    bool keep_socket = change == IceChange::network && pairing_udp && paired->keeps_binding(settings);
    const bool same = change == IceChange::network && options.same_networks(settings);
    if (change == IceChange::network && !stopped && began != Clock::time_point{}) {
        // A VPN route or temporary IPv6 address can change during a good
        // physical IPv4 attempt. Keep that socket until this round ends.
        std::lock_guard lock(inbox->lock);
        for (const auto& route : routes) {
            if (!route || !route->failure.empty() || (direct() && selected != route->dc))
                continue;
            const auto& path = route->path;
            if (!path.index) {
                // IPv6 privacy address rotation does not affect an established
                // system IPv4 pair. The existing heartbeat still guards liveness.
                if (same && direct() && path.bind.empty() && route->ipv4_pair && route->confirmed &&
                    route->nominated &&
                    (route->ice == RTC_ICE_CONNECTED || route->ice == RTC_ICE_COMPLETED) &&
                    Clock::now() - route->probe.activity() < ping_silence) {
                    keep_socket = true;
                    break;
                }
                continue;
            }
            for (const auto& card : settings.interfaces) {
                bool allowed = settings.policy == "auto" ? card.physical() : card.id == settings.policy;
                bool v6 = path.family() == 6;
                if (allowed && path.index == (v6 ? card.index6 : card.index) &&
                    same_address(path.bind, v6 ? card.ipv6 : card.address)) {
                    keep_socket = true;
                    break;
                }
            }
            if (keep_socket)
                break;
        }
    }
    // DNS may complete after the initial probes have started. Replace
    // stale physical probes only if their destination actually changed.
    if (!restart && started && !stopped && !direct() && generation && !pairing_udp && !held_round()) {
        auto old = options.paths();
        auto fresh = settings.paths();
        restart = old.size() == fresh.size() &&
                  !std::equal(old.begin(), old.end(), fresh.begin(),
                              [](const auto& a, const auto& b) { return a.stun == b.stun; });
    }
    // Keep a working bind on family changes, but tell the offerer which
    // families and how many paths the next round can use. Signal outside
    // the inbox lock, and ignore mere address churn on other adapters.
    if (keep_socket) {
        restart =
            !offer && (options.single_family() != settings.single_family() ||
                       options.paths().size() != settings.paths().size() ||
                       options.alternate_ipv4().advertised() != settings.alternate_ipv4().advertised() ||
                       options.spare_system() != settings.spare_system());
        // Keep the original sources until we need a new round. A network
        // that appeared and disappeared in the meantime earns no attempts.
        if (!same && original_interfaces.empty()) {
            original_interfaces = std::move(options.interfaces);
            original_route = options.system_route;
        }
    }
    if (pairing_udp && restart && !keep_socket) {
        end_pairing("network");
    }
    options = std::move(settings);
    if (!started || stopped || !restart)
        return;
    auto count = options.paths().size();
    auto why = "interface";
    if ((!reporting || peer_ready || !offer) &&
        (generation || !count || stage == "disabled" || (!offer && count > 1)))
        send_paths(count);
    if (keep_socket)
        return;
    if (!count) {
        if (healthy != Clock::time_point{})
            interruption = why;
        retire();
        began = healthy = choose = {};
        previous = {};
        reason = why;
        stage = "disabled";
        announce = {};
        next = Clock::time_point::max();
    } else if (generation && !peer_disabled) {
        retry("network", true);
    } else if (!peer_disabled) {
        stage = "waiting";
        reason.clear();
        next = {};
    }
}

void Channel::send_paths(size_t count) {
    signal({{"op", "paths"},
            {"count", count},
            {"family", options.single_family()},
            {"alternate4", offer ? 0 : options.alternate_ipv4().advertised()},
            {"systemPair", !offer && options.spare_system()},
            {"reason", count ? "" : "interface"}});
}

// The controller chooses how to reach a desktop or a file session. Hosting
// settings are irrelevant. A mesh edge has no controller, so respect explicit
// route restrictions at both ends. Only the administrator can enable relay.
string Channel::route_mode() const {
    if (!request_ticket)
        return "direct";
    string mode = offer ? peer_mode : options.route;
    if (!reporting) {
        const bool forced = options.route == "relay" || peer_mode == "relay";
        const bool local_only = options.route == "direct" || peer_mode == "direct";
        if (forced && local_only)
            return "conflict";
        mode = forced ? "relay" : local_only ? "direct" : "auto";
    }
    if (!options.relay_allowed)
        return mode == "relay" ? "relay_off" : "direct";
    return mode;
}

void Channel::reset_paths() {
    cancel_pairing(false);
    retire();
    healthy = began = choose = announce = {};
    relay_due = relay_grace = {};
    next = Clock::time_point::max();
    measured_rtt = -1;
    probed = peer_report = previous = {};
    original_interfaces.clear();
    tries = 0;
    last_stage.clear();
    reason.clear();
}

void Channel::choose_mode(bool retrying) {
    if (!peer_ready || !request_ticket || stopped)
        return;
    const auto mode = route_mode();
    if (mode == "conflict" || mode == "relay_off") {
        reset_paths();
        stage = mode;
        return;
    }
    if (mode == "relay") {
        if (!relay_tag.empty())
            return;
        if (offer) {
            if (generation < INT_MAX)
                start_relay(utf8(random_name()).substr(0, 16), generation + 1);
        } else {
            reset_paths();
            stage = "relaying";
        }
        return;
    }
    if (mode == "auto" && !relay_tag.empty() && !retrying)
        return;
    const bool restart = retrying || !relay_tag.empty() || stage == "relay_off" ||
                         stage == "conflict" || stage == "relay_failed" || stage == "relaying";
    if (restart) {
        reset_paths();
        const auto count = options.paths().size();
        stage = count ? "waiting" : "disabled";
        if (offer) {
            signal({{"op", "direct"}});
            // Adapter availability may have changed during a WSS session.
            // Exchange fresh counts after the ordered reset, on both ends.
            send_paths(count);
            if (count)
                next = {};
        }
    }
    if (mode == "auto" && offer && !connected())
        relay_due = Clock::now() + 8s;
    else
        relay_due = {};
}

void Channel::set_route(const string& mode, bool allowed) {
    if (stopped || !request_ticket || !route_choice(mode))
        return;
    const auto before = route_mode();
    const auto changed = options.route != mode;
    options.route = mode;
    options.relay_allowed = allowed;
    // The answerer's ready message was already queued by begin(). Its
    // preference may change before the offerer's ready reply arrives.
    if (changed && started && (!offer || (!reporting && peer_ready)))
        signal({{"op", "route"}, {"route", mode}});
    if (!peer_ready)
        return;
    if (before != route_mode()) {
        relay_failures = 0;
        choose_mode();
    }
}

void Channel::retry_route() {
    if (stopped || !peer_ready)
        return;
    relay_failures = 0;
    if (!offer)
        signal({{"op", "route"}, {"route", options.route}, {"restart", true}});
    choose_mode(true);
}

void Channel::start_relay(string tag, int round) {
    reset_paths();
    generation = round;
    relay_tag = std::move(tag);
    stage = "relaying";
    relay_timeout = Clock::now() + 16s;
    if ((offer && !signal({{"op", "relay"}, {"tag", relay_tag}})) || !request_ticket(relay_tag))
        fail_relay();
}

void Channel::relay_ticket(const Json& event, const Identity& local, const string& address, Tasks& tasks) {
    if (stopped || !peer_ready || relay || relay_tag.empty() || !options.relay_allowed ||
        str(event, "tag") != relay_tag)
        return;
    const auto ticket = str(event, "ticket");
    try {
        check(hex_id(ticket, 32), "relay");
        const auto endpoint = Endpoint::from(address);
        auto stream = std::make_shared<RelayStream>(
            local, peer_key, relay_context + relay_tag + "/" + std::to_string(generation), local_id, remote_id, !reporting,
            [box = inbox](const RelayStream& source, string plain) {
                std::lock_guard guard(box->lock);
                if (box->current_relay == &source && box->consume && !source.closed())
                    box->consume(std::move(plain));
            });
        relay = stream;
        tasks.start([stream, endpoint, ticket] {
            Com com;
            stream->run(endpoint, ticket);
        });
    } catch (const std::exception&) {
        fail_relay();
    }
}

void Channel::fail_relay() {
    if (relay_tag.empty())
        return;
    const bool established = healthy != Clock::time_point{} && Clock::now() - healthy >= stable_period;
    reset_paths();
    if (established)
        relay_failures = 0;
    ++relay_failures;
    reason = "relay";
    if (!offer) {
        signal({{"op", "relay_lost"}});
        stage = "retry";
        return;
    }
    if (route_mode() == "auto" && !peer_disabled && !options.paths().empty()) {
        // A broken relay must not suppress the remaining direct attempts.
        // Avoid alternating indefinitely when both routes are unavailable.
        choose_mode(true);
        if (relay_failures >= 2)
            relay_due = Clock::time_point::max();
    } else if ((route_mode() == "relay" && relay_failures < 3) ||
               (route_mode() == "auto" && relay_failures < 2)) {
        stage = "relaying";
        relay_due = Clock::now() + 1s * relay_failures;
    } else {
        stage = "relay_failed";
        signal({{"op", "relay_failed"}});
    }
}

bool Channel::poll_relay(Clock::time_point now) {
    if (!request_ticket)
        return false;
    if (!relay_tag.empty()) {
        if (stalled || (relay && relay->closed()) || (!connected() && now >= relay_timeout)) {
            fail_relay();
            return true;
        }
        if (relay && relay->latency() > 0) {
            measured_rtt = relay->latency();
            if (!connected()) {
                {
                    std::lock_guard lock(inbox->lock);
                    inbox->current_relay = relay.get();
                }
                {
                    std::lock_guard lock(writer);
                    live_round = generation;
                }
                healthy = now;
                stage = "relay";
                announce = {};
                relay->activate();
            }
        }
        return true;
    }
    if (stage == "relay_failed" || stage == "relay_off" || stage == "conflict")
        return true;
    const auto mode = route_mode();
    if (!offer) {
        // An unavailable local adapter is final for ICE, but in automatic
        // mode the offerer's authenticated relay announcement may follow.
        if (mode == "auto" && (stage == "disabled" || stage == "failed")) {
            if (relay_grace == Clock::time_point{})
                relay_grace = now + 16s;
            if (now >= relay_grace) {
                relay_grace = {};
                stage = "relay_failed";
                reason = "relay";
            }
            return true;
        }
        relay_grace = {};
        return stage == "relaying";
    }
    // If the last adapter disappears after two failed relay attempts,
    // keep an explicit retry available on both sides.
    if (mode == "auto" && stage == "disabled" && relay_failures >= 2) {
        stage = "relay_failed";
        reason = "relay";
        signal({{"op", "relay_failed"}});
        return true;
    }
    if ((mode == "relay" || stage == "relaying") && now < relay_due)
        return true;
    if (mode == "auto" && !direct() && relay_due == Clock::time_point{})
        relay_due = now + 5s;
    if (mode == "relay" ||
        (mode == "auto" && !direct() && relay_failures < 2 &&
         (now >= relay_due || stage == "disabled" || stage == "failed"))) {
        if (generation < INT_MAX)
            start_relay(utf8(random_name()).substr(0, 16), generation + 1);
        return true;
    }
    return false;
}

bool Channel::accept_route(const Json& event, const string& op, int round) {
    if (!request_ticket || !peer_ready)
        return false;
    if (op == "route" && (offer || !reporting)) {
        const auto mode = str(event, "route");
        if (route_choice(mode) && round >= 0 && round <= generation) {
            const auto before = route_mode();
            peer_mode = mode;
            if (before != route_mode() || flag(event, "restart")) {
                relay_failures = 0;
                choose_mode(flag(event, "restart"));
            }
        }
        return true;
    }
    if (op == "relay" && !offer && round > generation && hex_id(str(event, "tag"))) {
        const auto mode = route_mode();
        if (mode == "auto" || mode == "relay")
            start_relay(str(event, "tag"), round);
        return true;
    }
    if (op == "relay_lost" && offer && round == generation) {
        fail_relay();
        return true;
    }
    if (op == "relay_failed" && !offer && round == generation) {
        reset_paths();
        stage = "relay_failed";
        reason = "relay";
        return true;
    }
    if (op == "direct" && !offer && round >= generation) {
        if (route_mode() == "auto" || route_mode() == "direct") {
            reset_paths();
            generation = round;
            const auto count = options.paths().size();
            stage = count ? "waiting" : "disabled";
            send_paths(count);
        }
        return true;
    }
    // Late candidates and controls cannot mutate an already selected relay.
    // Status remains on the independently budgeted signaling socket.
    return op != "status" && (!relay_tag.empty() || stage == "relaying" || stage == "relay_failed" ||
                              stage == "relay_off" || stage == "conflict");
}

void Channel::create(int slot, const IcePath& path, std::shared_ptr<paired_udp::VerifiedSocket> held) {
    auto r = routes[slot] = std::make_shared<Route>();
    r->inbox = inbox;
    r->path = path;
    r->held_socket = std::move(held);
    r->initiator = offer;
    // The final attempt tries to send the first public check from both ends at
    // about the same time. Host and IPv6 candidates never wait for this.
    r->staged = tries == attempt_limit && !path.stun.empty() && path.accepts(4);
    r->due = began + hold_deadline;
    rtcConfiguration config{};
    config.disableAutoNegotiation = true;
    config.maxMessageSize = static_cast<int>(piece + 1);
    const char* server = path.stun.c_str();
    if (!path.stun.empty()) {
        config.iceServers = &server;
        config.iceServersCount = 1;
    }
    config.bindAddress = path.bind.empty() ? nullptr : path.bind.c_str();
    config.bindInterface = path.index;
#ifdef NL_DIRECT_LOOPBACK
    // Keep even the automatic system slot inside the simulated network.
    if (!config.bindAddress && !options.interfaces.empty()) {
        config.bindAddress = options.interfaces.front().address.c_str();
        config.bindInterface = 1;
    }
#endif
    if (auto& socket = r->held_socket) {
        config.portRangeBegin = config.portRangeEnd = socket->port;
        r->pc = rtcCreatePeerConnectionOnSocket(&config, socket.get());
    } else
        r->pc = rtcCreatePeerConnection(&config);
    if (r->pc < 0) {
        r->failure = "ice";
        return;
    }
    rtcDataChannelInit init{};
    init.negotiated = true;
    init.manualStream = true;
    init.stream = 0;
    r->dc = rtcCreateDataChannelEx(r->pc, "nestlink", &init);
    if (r->dc < 0) {
        r->failure = "channel";
        return;
    }
    {
        std::lock_guard lock(registry_lock);
        registry[r->pc] = registry[r->dc] = r;
    }
    rtcSetLocalDescriptionCallback(r->pc, [](int id, const char* sdp, const char*, void*) {
        if (auto r = lookup(id); r && sdp) {
            std::lock_guard lock(r->inbox->lock);
            if (!r->retired)
                r->description = sdp;
        }
    });
    rtcSetLocalCandidateCallback(r->pc, [](int id, const char* line, const char* mid, void*) {
        if (auto r = lookup(id); r && line) {
#ifdef NL_DIRECT_LOOPBACK
            if (r->held_socket && GetEnvironmentVariableA("NESTLINK_FIXTURE_QUIET", nullptr, 0))
                return;
#endif
            string_view candidate(line);
            if (candidate.starts_with("a="))
                candidate.remove_prefix(2);
            string media = mid ? mid : "0";
            std::lock_guard lock(r->inbox->lock);
            if (r->retired || r->generated >= candidate_limit || !valid_candidate(candidate, media))
                return;
            auto kind = candidate_type(candidate);
            auto address = candidate_address(candidate);
            int family = ip_family(address);
            if (!r->path.accepts(family))
                return;
            if (kind == "host" && !r->path.bind.empty()) {
                if (!same_address(address, r->path.bind))
                    return;
                r->binding_seen = true;
            }
            if (kind == "host")
                r->local_port = decimal(candidate_field(candidate, 5));
            ++r->generated;
            r->local4 += family == 4;
            r->local6 += family == 6;
            r->global6 += global_ipv6(address);
            if (kind == "srflx" && r->mapped_ms < 0)
                r->mapped_ms =
                    int(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - r->created)
                            .count());
            r->local.insert(kind);
            r->outgoing.emplace_back(candidate, media);
        }
    });
    rtcSetGatheringStateChangeCallback(r->pc, [](int id, rtcGatheringState state, void*) {
        if (state == RTC_GATHERING_COMPLETE)
            if (auto r = lookup(id)) {
                std::lock_guard lock(r->inbox->lock);
                r->gathered = true;
            }
    });
    rtcSetIceStateChangeCallback(r->pc, [](int id, rtcIceState state, void*) {
        if (auto r = lookup(id)) {
            std::lock_guard lock(r->inbox->lock);
            r->ice = state;
        }
    });
    rtcSetClosedCallback(r->dc, [](int id, void*) {
        if (auto r = lookup(id)) {
            std::lock_guard lock(r->inbox->lock);
            r->failure = "channel";
        }
    });
    rtcSetMessageCallback(r->dc, [](int id, const char* data, int size, void*) {
        try {
            if (data && size > 0)
                if (auto r = lookup(id))
                    r->fragment({data, static_cast<size_t>(size)});
        } catch (const std::exception&) {
        }
    });
    if (offer && rtcSetLocalDescription(r->pc, "offer") < 0) {
        std::lock_guard lock(inbox->lock);
        r->failure = path.index && !r->binding_seen ? "interface" : "sdp";
    }
}

void Channel::start_round() {
    // A concurrent survey can outlive the final ordinary ICE checks.
    // Let it finish, but do not create a fourth round when it fails.
    if (tries >= attempt_limit) {
        retry(reason);
        return;
    }
    auto paths = options.paths(2 * tries, peer_family);
    if (paths.empty() && peer_family)
        paths = options.paths(2 * tries); // report an incompatible peer explicitly
    if (peer_disabled || paths.empty())
        return;
    retire();
    ++generation;
    peer_report = {};
    if (++tries == 1) {
        original_interfaces.clear();
        first_mapped = false;
        smart_tried = false;
        next_survey = {};
    }
    measured_rtt = -1;
    probed = {};
    stage = "gathering";
    last_candidate = began = Clock::now();
    choose = announce = {};
    next = Clock::time_point::max();
    // One connection in system mode. A locally authorised race may also include
    // two hardware interfaces. Each offer/answer has independent ICE credentials.
    int count = std::max(int(paths.size()), peer_count);
    // Only trade a duplicate IPv6 pair for an additional physical IPv4
    // pair, or to restore an otherwise missing coordinated IPv4 check.
    int alternate = -1, system = -1;
    if (tries == attempt_limit && (peer_alternate || peer_system) && paths.size() == 3) {
        auto extra = options.alternate_ipv4();
        if (extra.use_with(peer_alternate)) {
            alternate = extra.slot;
            paths[alternate] = std::move(extra.path);
        } else if (peer_system && options.spare_system()) {
            // Both sides have one dual-stack physical card. The normal
            // rotation would repeat the same IPv6 pair while matching the
            // system socket only with IPv6. Preserve all other combinations
            // and coordinate both system mappings on the spare slot.
            system = 1;
            paths[system] = paths.back();
        }
    }
    for (int slot = 0; slot < count; ++slot) {
        create(slot, paths[slot % paths.size()]);
        routes[slot]->physical_pair = slot == alternate;
        routes[slot]->system_pair = slot == system;
    }
    // With two IPv4 choices the second round normally tries only the two
    // crossed pairs. Keep both. Use the spare slot for hardware-to-hardware
    // if our physical socket mapped, even when the system route is silent.
    if (tries == 2 && options.policy == "auto" && paths.size() == 2 && peer_count == 2 &&
        peer_family == 4 && paths.front().family() == 4 && paths.front().index &&
        !paths.front().stun.empty() && first_mapped) {
        create(2, paths.front());
        routes[2]->physical_pair = true;
    }
}

bool Channel::new_source() const {
    return !original_interfaces.empty() &&
           (options.gained_source(original_interfaces, peer_family) ||
            options.gained_route(original_interfaces, original_route, peer_family));
}

bool Channel::held_round() const {
    return routes.front() && routes.front()->held_socket;
}

void Channel::cancel_pairing(bool forget) {
    if (paired) {
        if (forget)
            paired->forget();
        else
            paired->cancel();
    }
    pairing_udp = false;
    pairing_id = 0;
}

bool Channel::send_pairing(Json item) {
    item["op"] = "pairedUdp";
    if (pairing_id)
        item["n"] = pairing_id;
    return signal(std::move(item));
}

void Channel::end_pairing(const string& why, bool notify) {
    smart_status = why;
    bool deferred = false;
    if (pairing_udp && notify)
        send_pairing({{"verified", false}, {"why", why}});
    if (pairing_udp && paired) {
        const bool early = paired->can_defer();
        const bool busy = early && why == "busy";
        const bool quiet = pairing_id && tries < attempt_limit &&
                           (early ? paired_udp::mapping_failure(why) || why == "stun" || why == "interface"
                                  : (why == "live" || why == "unstable") && paired->can_resurvey());
        if (renewable && why == "proof" && paired->renew()) {
            renewable = false;
            smart_tried = false;
            next_survey = {};
        } else if (busy || quiet) {
            // Contention can postpone the first survey until round two.
            // Only a parallel survey has a pairing_id. A disturbed control or
            // live recheck can get one quiet survey before final binding,
            // never a chain of rechecks. Keep the normal ICE attempt limit.
            paired->restart();
            smart_tried = false;
            deferred = !busy && offer && began == Clock::time_point{} && stage == "checking";
            next_survey = busy ? Clock::now() + 750ms + std::chrono::milliseconds(GetTickCount64() % 350)
                               : Clock::time_point::max();
        }
    }
    cancel_pairing(false);
    // The ordinary agents may already have retired while the first survey
    // finished. Enter the same single quiet retry as an earlier failure.
    if (deferred)
        retry(reason);
}

void Channel::remember_first_mapping() {
    if (!offer || tries != 1 || first_mapped || healthy != Clock::time_point{} || held_round())
        return;
    std::lock_guard lock(inbox->lock);
    first_mapped = std::any_of(routes.begin(), routes.end(), [](const auto& r) {
        return r && r->path.index && r->path.family() == 4 && r->local.contains("srflx");
    });
}

// The ordinary agents keep checking while the extra worker measures. Allow
// their initial mappings and first destination checks to settle before the
// short ordered bursts. Start once the remote SDP confirms the other
// side entered this round. A fast LAN or IPv6 winner needs no extra STUN.
void Channel::try_smart(Clock::time_point now, int progress) {
    if (!offer || !paired || !smart_peer || smart_tried || pairing_udp ||
        (tries != 1 && !restoring_ordinary && smart_status != "busy") || held_round() || direct() ||
        progress != 2 || now < next_survey)
        return;
    if (now - began < (preferred_udp ? 750ms : 1500ms) ||
        (now - last_candidate < 300ms && now - began < 3s))
        return;
    if (paired->mode(options) != paired_udp::Retry::measure) {
        smart_status = "unavailable";
        return;
    }
    const int id = last_pairing_id + 1;
    if (!paired->start(paired_udp::Retry::measure, options, true, generation, id)) {
        smart_status = paired->reason();
        smart_tried = smart_status != "busy";
        next_survey = now + 500ms;
        return;
    }
    smart_tried = pairing_udp = true;
    pairing_id = last_pairing_id = id;
    smart_status = "measuring";
    if (!send_pairing({{"request", true}}))
        end_pairing("signaling");
}

// Both peers finish the authenticated socket exchange before either adds
// the measured endpoint to ICE. A failed upgrade resumes the scheduled
// ordinary retry, without spending a round or delaying it a second time.
void Channel::poll_pairing() {
    if (!pairing_udp || !paired)
        return;
    auto status = paired->poll([&](Json item) { return send_pairing(std::move(item)); });
    if (status == paired_udp::Retry::failed) {
        end_pairing(paired->reason());
    } else if (status == paired_udp::Retry::ready && offer) {
        auto path = paired->result();
        cancel_pairing(false);
        remember_first_mapping();
        retire();
        smart_status = "verified";
        ++generation;
        peer_report = {};
        measured_rtt = -1;
        probed = {};
        stage = "gathering";
        last_candidate = began = Clock::now();
        next = Clock::time_point::max();
        choose = announce = {};
        create(0, path->local, path);
    }
}

void Channel::retry(string why, bool immediate) {
    // Only an established path can have an interruption. Subsequent ICE
    // rounds can fail for different reasons, or a new source can take over.
    if (healthy != Clock::time_point{})
        interruption = why;
    if (!immediate && new_source()) {
        why = "network";
        immediate = true;
    }
    if (stage != "retry" && stage != "failed")
        last_stage = stage;
    if (began != Clock::time_point{} || !previous.is_object())
        previous = diagnostics();
    reason = why;
    auto now = Clock::now();
    remember_first_mapping();
    if (pairing_id && !immediate && !direct()) {
        // All ordinary paths expired while a first-round measurement is
        // still running. Do not cancel it or allocate another set of ports.
        retire();
        began = choose = announce = {};
        stage = "checking";
        if (offer)
            next = now;
        return;
    }
    if (pairing_udp)
        end_pairing("network");
    else if (held_round() && healthy == Clock::time_point{}) {
        smart_status = "ice";
        cancel_pairing(!immediate);
    }
    // A recently working LAN or ordinary ICE route did not fail discovery.
    // Retry ICE first. If it stalls, try_smart can still join this round.
    restoring_ordinary = smart_peer && healthy != Clock::time_point{} && !held_round();
    const bool established = healthy != Clock::time_point{} && now - healthy >= stable_period;
    const bool reset = immediate || established;
    if (paired && reset)
        paired->restart();
    retire();
    if (reset) {
        tries = 0;
        // Recovery of a working direct route gets its own relay budget.
        if (route_mode() == "auto") {
            relay_failures = 0;
            relay_due = {};
        }
        original_interfaces.clear();
    }
    healthy = began = choose = announce = {};
    stage = tries >= attempt_limit ? "failed" : "retry";
    // A working path gets a prompt first recovery. Keep the normal backoff
    // and attempt cap for repeated failures or a flapping connection.
    auto delay = immediate ? 0ms : established ? 500ms : tries <= 1 ? 2s : 5s;
    if (!offer) {
        signal({{"op", "retry"}, {"reason", why}});
    } else {
        next = stage == "failed" ? Clock::time_point::max() : now + delay;
        Json pause{{"op", "pause"},
                   {"reason", why},
                   {"family", options.single_family()},
                   {"final", stage == "failed"}};
        if (paired && smart_peer && stage == "retry" && !peer_disabled) {
            auto mode = paired->mode(options);
            // A deferred survey is held until the ordinary agents retire.
            const bool deferred = next_survey == Clock::time_point::max();
            const bool measure_now = mode == paired_udp::Retry::measure && !immediate &&
                                     !restoring_ordinary && (tries == 1 || deferred) && !smart_tried;
            if (mode == paired_udp::Retry::reuse || measure_now) {
                if (paired->start(mode, options, offer, generation)) {
                    pairing_udp = true;
                    // Consume the recheck now. If the peer fails first, its
                    // cancellation will not mark our worker as attempted.
                    if (measure_now) {
                        smart_tried = true;
                        next_survey = {};
                    }
                    smart_status = mode == paired_udp::Retry::reuse ? "recovering" : "measuring";
                    pause["pairedUdp"] = int(mode);
                } else if (paired->reason() == "busy") {
                    smart_status = "busy";
                    next_survey = now + 500ms;
                }
            }
        }
        if (!signal(std::move(pause)) && pairing_udp)
            cancel_pairing(false);
    }
}

void Channel::accept(const Json& event) {
    auto op = str(event, "op");
    auto id = number(event, "g"), slot = number(event, "k");
    auto now = Clock::now();
    auto offered_family = number(event, "family", 0);
    if (offered_family != 4 && offered_family != 6)
        offered_family = 0;
    if (op == "ready" && !peer_ready && id == 0) {
        if (request_ticket && route_choice(str(event, "route")))
            peer_mode = str(event, "route");
        peer_ready = true;
        peer_family = offered_family;
        const int mode = number(event, "pairedUdp");
        smart_peer = paired && number(event, "smart") == paired_udp::wire_version;
        if (paired)
            smart_status = smart_peer ? "available" : "peer";
        if (offer) {
            send_ready(options);
            if (request_ticket && route_mode() != "direct" && route_mode() != "auto") {
                choose_mode();
                return;
            }
            if (options.paths().empty())
                signal({{"op", "paths"}, {"count", 0}, {"reason", "interface"}});
            else if (smart_peer && mode == paired_udp::Retry::reuse &&
                     paired->mode(options) == paired_udp::Retry::reuse)
                // The same authorized call resumed with fresh session keys.
                // Try its known socket before repeating general discovery.
                retry("network", true);
        }
        if (request_ticket)
            choose_mode();
        return;
    }
    if (accept_route(event, op, id))
        return;
    if (op == "pairedUdp") {
        if (id != generation)
            return;
        const int n = number(event, "n", 0);
        if (flag(event, "request")) {
            if (offer || direct() || n <= last_pairing_id || n <= 0 || pairing_udp)
                return;
            last_pairing_id = n;
            bool can_start = paired && smart_peer && !peer_disabled && began != Clock::time_point{} &&
                             !held_round() && !smart_tried;
            if (!can_start || !paired->start(paired_udp::Retry::measure, options, false, generation, n)) {
                const auto why = can_start ? paired->reason() : paired ? "unavailable" : "off";
                signal({{"op", "pairedUdp"}, {"n", n}, {"verified", false}, {"why", why}});
                return;
            }
            pairing_id = n;
            smart_tried = pairing_udp = true;
            smart_status = "measuring";
            return;
        }
        if (pairing_udp && paired && n == pairing_id) {
            if (event.contains("verified") && !flag(event, "verified")) {
                const auto why = str(event, "why");
                const bool known = why == "busy" || why == "stun" || paired_udp::mapping_failure(why) ||
                                   why == "proof" || why == "interface" || why == "timeout" ||
                                   why == "ordinary" || why == "network" || why == "unavailable";
                end_pairing(known ? why : "peer", false);
                return;
            }
            paired->input(event);
            // The subsequent offer may be in the same ordered signal batch.
            if (event.contains("verified"))
                poll_pairing();
        }
        return;
    }
    if (op == "paths") {
        int count = number(event, "count");
        if (count < 0 || count > 3 || id < 0 || id > int64_t(generation) + 1)
            return;
        peer_count = std::max(1, count);
        peer_family = offered_family;
        int choices = number(event, "alternate4");
        peer_alternate = count == 3 && !peer_family && (choices == 1 || choices == 2) ? choices : 0;
        peer_system = count == 3 && !peer_family && flag(event, "systemPair");
        if (!count) {
            peer_disabled = true;
            const bool was_direct = healthy != Clock::time_point{};
            cancel_pairing(false);
            retire();
            began = healthy = choose = announce = {};
            previous = {};
            stage = "disabled";
            if (!options.paths().empty())
                reason = str(event, "reason") == "interface"     ? "interface"
                         : str(event, "reason") == "unsupported" ? "unsupported"
                                                                 : "policy";
            if (was_direct)
                interruption = reason;
            next = Clock::time_point::max();
        } else if (std::exchange(peer_disabled, false)) {
            if (!options.paths().empty()) {
                stage = "waiting";
                reason.clear();
                next = announce = {};
                tries = 0;
            }
        } else if (offer && count > 1 && began != Clock::time_point{} && !direct() && !held_round()) {
            auto paths = options.paths(2 * std::max(0, tries - 1), peer_family);
            for (int i = 1; i < count && !paths.empty(); ++i)
                if (!routes[i])
                    create(i, paths[i % paths.size()]);
        }
        return;
    }
    if (op == "status" && reporting && (id == generation || stage == "disabled") &&
        event.contains("info") && event.at("info").is_object()) {
        peer_report = event.at("info");
        peer_report["round"] = id;
        // Count only checks to advertised mappings. Local host checks in the
        // same round may precede public checks by several seconds. This
        // establishes ordering without comparing the machines' clocks.
        if (auto paths = peer_report.find("paths"); !direct() && paths != peer_report.end() &&
                                                    paths->is_array() && paths->size() <= routes.size()) {
            for (const auto& peer : *paths) {
                int k = number(peer, "slot");
                if (k < 0 || k >= int(routes.size()) || number(peer, "toMapped") <= 0)
                    continue;
                auto& r = routes[k];
                nl_ice_report snapshot{};
                if (r && flag(peer, "checkFromStun"))
                    r->mapped_at_peer_check = -1;
                else if (r && r->pc >= 0 && r->mapped_at_peer_check < 0 &&
                         rtcGetIceReport(r->pc, &snapshot) == 0)
                    r->mapped_at_peer_check = snapshot.to_mapped;
            }
        }
        return;
    }
    if (peer_disabled || stage == "disabled")
        return;
    if (op == "retry" && offer && id == generation) {
        auto why = known_reason(str(event, "reason"));
        if (why == "network") {
            if (now - last_request >= 5s) {
                last_request = now;
                retry(why, true);
            }
        } else if (direct() || began != Clock::time_point{})
            retry(why);
        return;
    }
    if (!offer && op == "pause" && id >= generation) {
        // Often the offerer ends the round first. Report the new source
        // before retiring the old sockets, including after a final pause.
        peer_family = offered_family;
        if (id == generation && new_source()) {
            retry("network", true);
            return;
        }
        if (began != Clock::time_point{}) {
            last_stage = stage;
            previous = diagnostics();
        }
        const auto cause = known_reason(str(event, "reason"));
        // A stream-close callback can arrive just before the offerer's
        // explicit pause for the same path. Prefer that more specific cause.
        if (healthy != Clock::time_point{} ||
            (id == generation && stage == "retry" && last_stage == "direct" &&
             (interruption == "channel" || interruption == "ice")))
            interruption = cause;
        const bool restart = cause == "network";
        if (pairing_udp || (held_round() && healthy == Clock::time_point{}))
            cancel_pairing(!restart && !pairing_udp);
        if (paired && restart)
            paired->restart();
        retire();
        began = healthy = choose = announce = {};
        generation = id;
        stage = flag(event, "final") ? "failed" : "retry";
        reason = cause;
        const auto mode = number(event, "pairedUdp");
        if (mode == paired_udp::Retry::measure || mode == paired_udp::Retry::reuse) {
            pairing_udp = paired && smart_peer && stage == "retry" &&
                          paired->start(paired_udp::Retry::Mode(mode), options, offer, generation);
            if (!pairing_udp) {
                auto why = paired ? paired->reason() : "off";
                signal({{"op", "pairedUdp"}, {"verified", false}, {"why", why}});
            } else {
                if (mode == paired_udp::Retry::measure)
                    smart_tried = true;
                smart_status = mode == paired_udp::Retry::reuse ? "recovering" : "measuring";
            }
        }
        return;
    }
    if (slot < 0 || slot >= int(routes.size()) || id <= 0)
        return;
    string sdp = str(event, "sdp");
    if (!offer && op == "offer" && valid_sdp(sdp) && id >= generation) {
        std::shared_ptr<paired_udp::VerifiedSocket> held;
        if (flag(event, "pairedUdp")) {
            if (!pairing_udp || !paired || slot || id != int64_t(generation) + 1 ||
                !(held = paired->result()))
                return;
            cancel_pairing(false);
            smart_status = "verified";
        } else if (pairing_udp && id != generation)
            cancel_pairing(true);
        if (id != generation) {
            retire();
            generation = id;
            peer_report = {};
            probed = {};
            tries = std::clamp(number(event, "try"), 1, 9999);
            if (tries == 1) {
                original_interfaces.clear();
                smart_tried = bool(held);
            }
            last_candidate = began = now;
            choose = announce = {};
            stage = "gathering";
        }
        if (routes[slot] || direct() || began == Clock::time_point{} || held_round())
            return;
        if (held)
            create(0, held->local, held);
        else {
            auto paths = options.paths(2 * (tries - 1));
            if (paths.empty())
                return;
            auto path = answer_path(paths, slot, tries - 1, number(event, "family", 0));
            if (slot == 1 && tries == attempt_limit && flag(event, "systemPair") && !offered_family &&
                options.spare_system())
                path = paths.back();
            if (slot == 2 && tries == 2 && offered_family == 4 && flag(event, "physical") &&
                options.policy == "auto" && paths.front().family() == 4 && paths.front().index)
                path = paths.front();
            if (slot < 2 && tries == attempt_limit && offered_family == 4) {
                // A peer with only IPv4 would otherwise use the system route
                // three times. Restore its primary check and leave the rest alone.
                const bool primary = slot == 0 && peer_family == 4;
                const bool requested = flag(event, "physical");
                if (primary || requested) {
                    auto extra = options.alternate_ipv4();
                    if ((requested && extra.advertised()) || (primary && extra.missing_ipv4()))
                        path = std::move(extra.path);
                }
            }
            if (!path) {
                signal({{"op", "failed"}, {"k", slot}, {"reason", "family"}});
                return;
            }
            create(slot, *path);
        }
    }
    auto& r = routes[slot];
    if (id != generation || !r || r->pc < 0 || r->dc < 0)
        return;
    if (op == "candidate") {
        if (r->held_socket)
            return; // the proof, not signaling, supplies this sole target
        auto line = str(event, "candidate"), mid = str(event, "mid");
        if (r->received >= candidate_limit || !valid_candidate(line, mid))
            return;
        ++r->received;
        auto address = candidate_address(line);
        int family = ip_family(address);
        r->remote4 += family == 4;
        r->remote6 += family == 6;
        if (!r->path.accepts(family)) {
            ++r->skipped;
            return;
        }
        if (r->staged && mapped_ipv4(line)) {
            if (r->held.empty())
                r->due = std::min(r->due, now + hold_limit);
            r->held.emplace_back(std::move(line), std::move(mid));
        } else
            r->incoming.emplace_back(std::move(line), std::move(mid));
    } else if (op == "go" && !offer) {
        // Also ends staging if it is early: later candidates are not held.
        release(*r, now < r->due, now);
    } else if (op == "failed") {
        std::lock_guard lock(inbox->lock);
        r->failure = known_reason(str(event, "reason"));
    } else if (op == (offer ? "answer" : "offer") && valid_sdp(sdp) && !r->remote_set) {
        if (r->held_socket) {
            auto lower = sdp;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return char(std::tolower(c)); });
            if (!flag(event, "pairedUdp") || lower.find("candidate:") != string::npos)
                return;
        }
        bool accepted = rtcSetRemoteDescription(r->pc, sdp.c_str(), offer ? "answer" : "offer") >= 0;
        if (!accepted || (!offer && rtcSetLocalDescription(r->pc, "answer") < 0)) {
            std::lock_guard lock(inbox->lock);
            r->failure = accepted && r->path.index && !r->binding_seen ? "interface" : "sdp";
            return;
        }
        r->remote_set = true;
        // Mesh has no call-ready handshake. Advertise this optional feature
        // inside the authenticated offer and answer instead.
        if (!reporting && paired && number(event, "smart") == paired_udp::wire_version)
            smart_peer = true;
        if (auto& path = r->held_socket) {
            r->incoming.emplace_back("candidate:nlp 1 UDP 1686052607 " + path->remote + " " +
                                         std::to_string(path->peer_port) +
                                         " typ srflx raddr 0.0.0.0 rport 0",
                                     "0");
            ++r->received;
            ++r->remote4;
        }
        if (offer) {
            // A busy browser's SDP work is not part of the one-way network delay.
            const auto processing =
                std::chrono::milliseconds(std::clamp(number(event, "processingMs", 0), 0, 5000));
            r->one_way = std::clamp<Clock::duration>((now - r->sdp_sent - processing) / 2, 0ms, lead_limit);
        }
    }
    add_candidates(*r, now);
}

void Channel::add_candidates(Route& r, Clock::time_point now) {
    while (r.remote_set && !r.incoming.empty()) {
        const auto& [line, mid] = r.incoming.front();
        // A browser may hide an address behind mDNS. Do not discard all other
        // routes if one candidate is unsupported by the local ICE library.
        if (rtcAddRemoteCandidate(r.pc, line.c_str(), mid.c_str()) >= 0) {
            ++r.added;
            r.remote.insert(candidate_type(line));
            if (candidate_type(line) == "host") {
                auto remote_address = candidate_address(line);
                if (!r.path.bind.empty())
                    r.nearby |= options.on_lan(r.path.bind, remote_address);
                else
                    for (const auto& card : options.interfaces)
                        r.nearby |= options.on_lan(
                            ip_family(remote_address) == 6 ? card.ipv6 : card.address, remote_address);
            }
            last_candidate = now;
        }
        r.incoming.pop_front();
    }
}

// Ends staging once, for any reason. Held candidates join the ordinary queue,
// and later ones are no longer held. `aligned` describes scheduling only.
void Channel::release(Route& r, bool synced, Clock::time_point now) {
    if (!std::exchange(r.staged, false))
        return;
    r.aligned = synced && !r.held.empty();
    for (auto& candidate : r.held)
        r.incoming.push_back(std::move(candidate));
    r.held.clear();
    add_candidates(r, now);
}

void Channel::poll_routes(Clock::time_point now) {
    int winner = -1, best = INT_MAX, pending = 0, progress = 0;
    bool has_candidates = false;
    string failed;
    for (int i = 0; i < int(routes.size()); ++i) {
        auto& r = routes[i];
        if (!r)
            continue;
        string sdp, heartbeat;
        std::deque<std::pair<string, string>> outgoing;
        bool open = r->dc >= 0 && rtcIsOpen(r->dc);
        bool connected, completed;
        {
            std::lock_guard lock(inbox->lock);
            completed = r->ice == RTC_ICE_COMPLETED;
            connected = r->ice == RTC_ICE_CONNECTED || completed;
        }
        // libjuice can expose a provisional pair in CONNECTED. Only COMPLETED
        // confirms nomination. SCTP opening alone does not establish a route.
        if (completed && !r->nominated) {
            char from[2048]{}, to[2048]{};
            if (rtcGetSelectedCandidatePair(r->pc, from, sizeof(from), to, sizeof(to)) >= 0) {
                const auto local = candidate_type(from);
                const auto address = candidate_address(from), remote = candidate_address(to);
                r->nominated =
                    !local.empty() && !candidate_type(to).empty() && !fake_ip(address) && !fake_ip(remote);
                if (auto& path = r->held_socket)
                    r->nominated &= same_address(path->remote, remote) &&
                                    decimal(candidate_field(to, 5)) == path->peer_port;
                r->ipv4_pair = r->nominated && ip_family(remote) == 4;
                std::lock_guard lock(inbox->lock);
                if (r->held_socket && r->nominated && !r->binding_seen) {
                    // This agent can only use the handle checked by nl_ice_pin.
                    // Its host-candidate notification may arrive after nomination.
                    r->local_port = r->held_socket->port;
                    r->binding_seen = true;
                }
                if (!r->path.bind.empty() &&
                    (!r->binding_seen || (local == "host" && !same_address(address, r->path.bind)) ||
                     (r->held_socket &&
                      (r->local_port != r->held_socket->port ||
                       (local == "host" && decimal(candidate_field(from, 5)) != r->held_socket->port))))) {
                    r->nominated = false;
                    if (r->gathered || open)
                        r->failure = "interface";
                } else if (!r->nominated && open)
                    r->failure = "pair";
            }
        }
        {
            std::unique_lock lock(inbox->lock);
            bool candidates = !r->local.empty() && !r->remote.empty();
            has_candidates = has_candidates || candidates;
            if (r->ice == RTC_ICE_FAILED || r->ice == RTC_ICE_CLOSED)
                r->failure = candidates ? "ice" : "candidate";
            // A transient DISCONNECTED state is recoverable. Only a closed
            // stream, terminal ICE state or failed round trip retires it.
            if (r->confirmed && r->opened && !open)
                r->failure = "channel";
            r->opened = open;
            if (offer && r->probe.expired(now, r->confirmed)) {
                if (r->confirmed)
                    inbox->heartbeat(true);
                r->failure = "heartbeat";
            }
            if (!offer && r->confirmed && now - r->probe.activity() >= ping_silence)
                r->failure = "heartbeat";
            if (!r->failure.empty()) {
                failed = r->failure;
                if (!offer && !direct() && !std::exchange(r->failure_sent, true)) {
                    lock.unlock();
                    signal({{"op", "failed"}, {"k", i}, {"reason", failed}});
                }
                continue;
            }
            ++pending;
            if (!r->local_set && !r->description.empty()) {
                sdp = std::exchange(r->description, {});
                r->local_set = valid_sdp(sdp);
                if (!r->local_set) {
                    r->failure = "sdp";
                    continue;
                }
            }
            if (r->local_set)
                outgoing.swap(r->outgoing);
            progress = std::max(progress, open            ? 4
                                          : connected     ? 3
                                          : r->remote_set ? 2
                                          : r->local_set  ? 1
                                                          : 0);
            if (offer && r->confirmed && r->probe.rtt >= 0)
                measured_rtt = r->probe.rtt;
            // The host UI drives the usual ping. During a long UI operation
            // its callback can still echo on this exact, confirmed stream.
            // A matched reply proves transport liveness, never frame delivery.
            if (open && r->nominated && (offer || (r->confirmed && now - r->probe.activity() >= 3s))) {
                auto ping = r->probe.ping(now, 1s);
                if (!ping.empty())
                    heartbeat = "h" + ping;
            }
            if (open && r->nominated && (offer ? r->probe.rtt >= 0 : r->confirmed)) {
                // Give already-open alternatives a short measurement window.
                // Ties keep the first explicitly authorised interface.
                if (choose == Clock::time_point{})
                    choose = now + 300ms;
                if (r->probe.rtt < best) {
                    best = r->probe.rtt;
                    winner = i;
                }
            }
        }
        if (!sdp.empty()) {
            r->sdp_sent = Clock::now();
            Json description{{"op", offer ? "offer" : "answer"},
                             {"k", i},
                             {"try", tries},
                             {"family", r->path.available()},
                             {"sdp", sdp}};
            if (r->physical_pair)
                description["physical"] = true;
            if (r->system_pair)
                description["systemPair"] = true;
            if (!reporting && paired)
                description["smart"] = paired_udp::wire_version;
            if (r->held_socket)
                description["pairedUdp"] = true;
            signal(std::move(description));
        }
        if (r->held_socket)
            outgoing.clear();
        for (auto& [line, mid] : outgoing)
            if (signal({{"op", "candidate"}, {"k", i}, {"candidate", line}, {"mid", mid}}))
                r->mapped_sent |= mapped_ipv4(line);
        if (r->staged) {
            // Signaling is ordered, so the peer has our mapped address before
            // this "go". Wait about as long as it takes to arrive.
            if (offer && !r->synced && !connected && now < r->due && r->mapped_sent && r->remote_set &&
                !r->held.empty()) {
                r->synced = signal({{"op", "go"}, {"k", i}});
                r->due = r->synced ? std::min(began + hold_deadline, Clock::now() + r->one_way) : now;
            }
            // A pair that already works (LAN, IPv6 or peer-reflexive) ends the wait.
            if (connected || now >= r->due)
                release(*r, r->synced && !connected, now);
        }
        if (!heartbeat.empty() && rtcSendMessage(r->dc, heartbeat.data(), int(heartbeat.size())) < 0) {
            std::lock_guard lock(inbox->lock);
            r->failure = "channel";
        }
    }
    // An answerer does not know whether all offers have arrived yet. Let
    // the initiator end the round if every independent path has failed.
    if (!pending && !stalled && !offer && !direct() && now - began < round_limit)
        return;
    if (!pending || stalled) {
        const auto fault = stalled.load();
        retry(fault ? fault : failed.empty() ? "ice" : failed);
        return;
    }
    if (direct())
        return;
    static constexpr const char* stages[] = {"gathering", "signaling", "checking", "channel", "heartbeat"};
    stage = stages[progress];
    if (winner >= 0 && (!offer || pending == 1 || now >= choose)) {
        auto& r = routes[winner];
        {
            // A fast viewer can return its one-shot hello immediately after
            // 'u'. Serialize the send and confirmation with fragment().
            std::lock_guard lock(inbox->lock);
            if (offer && rtcSendMessage(r->dc, "u", 1) < 0) {
                // Other nominated alternatives may still succeed this round.
                r->failure = "channel";
                return;
            }
            r->confirmed = true;
            if (offer) {
                inbox->heartbeat(false);
                measured_rtt = r->probe.rtt;
            }
        }
        {
            std::lock_guard lock(writer);
            live_round = generation;
            selected = r->dc;
        }
        healthy = now;
        relay_due = {};
        relay_failures = 0;
        stage = "direct";
        // An ordinary ICE failure during the parallel survey did not end
        // this connection. Never carry its cause into the next outage.
        reason.clear();
        last_stage.clear();
        previous = {};
        if (pairing_udp)
            end_pairing("ordinary");
        if (r->held_socket) {
            smart_status = "selected";
            if (paired)
                paired->selected();
        } else if (smart_status == "available" || smart_status == "waiting")
            smart_status = "ordinary";
        if (options.recent) {
            try {
                options.recent->record(peer_device, options, r->path, bool(r->held_socket));
            } catch (const std::exception&) {
                // Hints are independent of the confirmed link.
            }
        }
        announce = {};
        // Retire the losing sockets immediately but keep their coarse probe
        // results for diagnostics until the next ICE generation.
        if (reporting)
            probed = diagnostics()["paths"];
        retire(r->dc);
    }
    if (!direct())
        try_smart(now, progress);
    // The field runner owns a bounded deadline starting at candidate release.
    // Normal calls retain their existing round limits.
    if (!direct() && (now - began >= max_round ||
                      (now - began >= round_limit + std::chrono::milliseconds(
                                                        std::clamp(measured_rtt.load(), 0, 2500) * 4) &&
                       now - last_candidate >= 5s))) {
        retry(progress == 4   ? "heartbeat"
              : progress == 3 ? "channel"
              : progress == 2 ? (has_candidates ? "ice" : "candidate")
                              : "signaling");
    }
}

void Channel::tick() {
    if (stopped || !started)
        return;
    std::deque<string> incoming;
    {
        std::lock_guard guard(inbox->lock);
        incoming.swap(inbox->signals);
        inbox->bytes = 0;
    }
    for (auto& line : incoming)
        accept(parse(line, 32768));
    auto now = Clock::now();
    if (!peer_ready)
        return;
    if (!poll_relay(now)) {
        if (!pairing_udp && offer && now >= next && !peer_disabled)
            start_round();
        if (began != Clock::time_point{} && stage != "disabled")
            poll_routes(now);
        if (pairing_udp)
            poll_pairing();
        if (stage == "failed" || stage == "disabled")
            poll_relay(now);
    }
    // Propagate changes on the next runtime tick, without waiting for
    // the periodic quality report or sending updates on every frame.
    const bool weak_changed = reporting && offer && connected() && weak_link() != reported_weak;
    if (reporting && (now >= announce || weak_changed)) {
        announce = stage == "failed" || stage == "disabled"
                       ? Clock::time_point::max()
                       : now + (direct() || stage == "retry" ? 2s : 1s);
        auto info = diagnostics();
        const bool weak = flag(info, "weak");
        if (signal({{"op", "status"}, {"info", std::move(info)}}))
            reported_weak = weak;
    }
}

unsigned Channel::poll_ms() const {
    if (stage == "relaying")
        return 30;
    if (pairing_udp)
        return 15;
    if (stopped || !peer_ready || connected() || stage == "retry" || stage == "failed" || stage == "disabled")
        return 500;
    // Keep a single UI timer. Only the last round's short coordination
    // window needs sub-ICE-check timing, including for a mesh peer.
    for (const auto& r : routes)
        if (r && r->staged && Clock::now() < r->due)
            return 15;
    return reporting ? 90 : 500;
}

bool Channel::direct() const {
    return selected >= 0 && !stopped && !stalled;
}

void Channel::interrupt(int round) {
    std::lock_guard lock(writer);
    if (connected() && (!round || round == live_round))
        stalled = round ? "ack" : "stalled";
}

void Channel::delivery_progress(Clock::time_point transmitted, Clock::time_point& progress,
                                bool& arrived) const {
    if (!arrived) {
        progress = std::max(transmitted, inbox->progress.load());
        // A pong to a later ping proves the entire frame has arrived on
        // the ordered stream. Unrelated transfers cannot mask a stuck decoder.
        arrived = inbox->answered.load() >= transmitted;
    }
}

bool Channel::weak_link() const {
    if (!connected())
        return false;
    const auto heard = inbox->heard.load();
    const bool quiet = direct() && heard != Clock::time_point{} && Clock::now() - heard >= 3000ms;
    if (relayed() && relay && relay->delayed())
        return true;
    if (offer)
        return quiet || weak_round == live_round || transport_rtt() >= 400;
    // Frame round trips also include codec startup and local rendering.
    // The host reports sustained pressure separately from those delays.
    return quiet || flag(peer_report, "weak") || number(peer_report, "rtt") >= 400;
}

void Channel::frame_time(int ms, CaptureMethod method) {
    capture_method = method;
    frame_ms = ms;
}

void Channel::viewer_stats(int fps, int kbps, bool hardware, int width, int height, int requested,
                           int mbps) {
    viewer_fps = fps;
    viewer_kbps = kbps;
    hardware_video = hardware;
    video_width = width;
    video_height = height;
    target_fps = requested;
    target_mbps = mbps;
    viewer_video = viewer_video || fps > 0;
}

std::pair<string, string> Channel::selected_ips() const {
    if (!direct())
        return {};
    for (const auto& r : routes) {
        if (!r || !r->nominated || r->pc < 0 || selected != r->dc)
            continue;
        char local[2048]{}, peer[2048]{};
        if (rtcGetSelectedCandidatePair(r->pc, local, sizeof(local), peer, sizeof(peer)) >= 0)
            return {display_ip(candidate_address(local)), display_ip(candidate_address(peer))};
    }
    return {};
}

Json Channel::diagnostics() const {
    Json stats{{"stage", stage},
               {"reason", reason},
               {"lastStage", last_stage},
               {"interruption", interruption},
               {"round", generation},
               {"attempt", tries},
               {"direct", direct()},
               {"relay", relayed()},
               {"enhanced", held_round()},
               {"smart", smart_status},
               {"comparison", paired ? paired->comparison() : ""},
               {"preferred", preferred_udp},
               {"dns", options.dns},
               {"lan", false},
               {"interface", "system"},
               {"stun", options.server.empty() || stage == "disabled" ? "off" : "pending"},
               {"frameMs", frame_ms.load()},
               {"capture", frame_ms < 0                                   ? ""
                           : capture_method == CaptureMethod::duplication ? "duplication"
                           : capture_method == CaptureMethod::tracked     ? "dxgi"
                                                                          : "gdi"}};
    if (relay) {
        stats["rtt"] = relay->latency();
        stats["jitter"] = relay->variation();
        stats["stun"] = "off";
        stats["interface"] = "relay";
    }
    if (offer)
        stats["weak"] = weak_link();
    if (!offer && viewer_video)
        stats.update({{"fps", viewer_fps},
                      {"kbps", viewer_kbps},
                      {"hardware", hardware_video},
                      {"width", video_width},
                      {"height", video_height},
                      {"targetFps", target_fps},
                      {"mbps", target_mbps}});
    if ((stage == "retry" || stage == "failed") && previous.is_object()) {
        if (flag(previous, "enhanced") && str(previous, "stage") == "direct")
            stats["wasEnhanced"] = true;
        for (auto key : {"local", "remote", "interface", "stun", "paths"})
            if (previous.contains(key))
                stats[key] = previous[key];
        if (auto it = stats.find("paths"); it != stats.end()) {
            for (auto& path : *it) {
                path["wasSelected"] = flag(path, "selected") || flag(path, "wasSelected");
                path["selected"] = false;
            }
        }
    }
    std::set<string> local, remote;
    Json paths = Json::array();
    bool gathered = true, probing = false;
    for (size_t slot = 0; slot < routes.size(); ++slot) {
        const auto& r = routes[slot];
        if (!r)
            continue;
        bool chosen = direct() && selected == r->dc;
        // The library's poll thread can be in a callback taking inbox->lock.
        // Snapshot its counters first, never under that lock.
        nl_ice_report report{};
        const bool observed = reporting && r->pc >= 0 && rtcGetIceReport(r->pc, &report) == 0;
        {
            std::lock_guard lock(inbox->lock);
            local.insert(r->local.begin(), r->local.end());
            remote.insert(r->remote.begin(), r->remote.end());
            gathered = gathered && r->gathered;
            probing = probing || !r->path.stun.empty();
            paths.push_back(
                {{"slot", slot},
                 {"interface", r->path.kind},
                 {"bound", r->binding_seen},
                 {"family", r->path.family()},
                 {"local4", r->local4},
                 {"local6", r->local6},
                 {"global6", r->global6},
                 {"remote4", r->remote4},
                 {"remote6", r->remote6},
                 {"skipped", r->skipped},
                 {"numeric", r->path.stun.starts_with("stun:") &&
                                 source_address(r->path.stun.substr(5, r->path.stun.rfind(':') - 5))},
                 {"ice", int(r->ice)},
                 {"nominated", r->nominated},
                 {"open", r->opened},
                 {"generated", r->generated},
                 {"selected", chosen},
                 {"stun", !r->path.stun.empty()},
                 {"mapping", r->mapped_ms},
                 {"received", r->received},
                 {"added", r->added},
                 {"aligned", r->aligned},
                 {"failure", r->failure},
                 {"local", r->local},
                 {"gathered", r->gathered},
                 {"rtt", r->probe.rtt}});
            if (observed) {
                auto& path = paths.back();
                path.update({{"checks", report.checks},
                             {"sent", report.sent},
                             {"toMapped", report.to_mapped},
                             {"checkFromStun", report.check_from_stun != 0},
                             {"denied", report.denied},
                             {"unreachable", report.unreachable},
                             {"datagrams", report.datagrams},
                             {"unknown", report.unknown},
                             {"otherPort", report.other_port},
                             {"rejected", report.rejected},
                             {"requests", report.requests},
                             {"responses", report.responses},
                             {"succeeded", report.succeeded},
                             {"sameExit", report.same_exit},
                             {"nearby", r->nearby},
                             {"pinned", report.pinned != 0}});
                if (r->mapped_at_peer_check >= 0 && !report.check_from_stun)
                    path["afterPeer"] = int(report.to_mapped > r->mapped_at_peer_check);
                if (r->local_port)
                    path["socketMatch"] = int(r->local_port == unsigned(report.port));
                if (report.checks) {
                    path["firstMs"] = report.first_ms;
                    path["lastMs"] = report.last_ms;
                }
            }
            if (chosen)
                r->probe.report(stats);
        }
        if (chosen || paths.size() == 1)
            stats["interface"] = r->path.kind;
        if (chosen) {
            char a[2048]{}, b[2048]{};
            if (rtcGetSelectedCandidatePair(r->pc, a, sizeof(a), b, sizeof(b)) >= 0) {
                auto from = candidate_address(a), to = candidate_address(b);
                stats["family"] = ip_family(to);
                stats["pairLocal"] = candidate_type(a);
                stats["pairRemote"] = candidate_type(b);
                if (r->path.bind.empty())
                    stats["interface"] = options.interface_kind(from);
                stats["lan"] = candidate_type(a) == "host" &&
                               (candidate_type(b) == "host" || candidate_type(b) == "prflx") &&
                               options.on_lan(from, to);
            }
        }
    }
    if (!paths.empty()) {
        stats["local"] = local;
        stats["remote"] = remote;
        if (direct() && probed.is_array() && probed.size() > paths.size()) {
            stats["paths"] = probed;
            for (auto& path : stats["paths"])
                if (flag(path, "selected"))
                    path = paths.front();
        } else
            stats["paths"] = std::move(paths);
        if (probing)
            stats["stun"] = local.contains("srflx") ? "mapped" : gathered ? "none" : "pending";
        else
            stats["stun"] = "off";
    }
    if (offer) {
        std::lock_guard lock(inbox->lock);
        stats["loss"] = inbox->samples ? int(inbox->timeouts.count()) * 1000 / inbox->samples : -1;
    }
    return stats;
}

bool Channel::transmit(int channel, string_view envelope) {
    bool first = true;
    while (!envelope.empty()) {
        bool last = envelope.size() <= piece;
        char mark = first ? (last ? 's' : 'b') : (last ? 'e' : 'c');
        auto part = mark + string(envelope.substr(0, piece));
        if (rtcSendMessage(channel, part.data(), static_cast<int>(part.size())) < 0)
            return false;
        envelope.remove_prefix(part.size() - 1);
        first = false;
    }
    return true;
}

Channel::Delivery Channel::write(string_view data, bool required, int round) {
    if (!connected() || data.empty())
        return Delivery::lost;
    std::lock_guard lock(writer);
    if (!connected() || (round && round != live_round))
        return Delivery::lost;
    const auto dc = selected.load();
    const bool video = data.front() == 'V' && round;
    if (data.size() > max_frame - 24) {
        if (video)
            stalled = "send";
        return Delivery::lost;
    }
    // Check the complete message before consuming a cipher sequence number
    // or handing any fragment to SCTP. Never retry a partial transmission.
    constexpr size_t media_limit = link_queue_bytes - link_queue_bytes / 8;
    static_assert(max_frame <= media_limit);
    const auto limit = !required && (data.front() == 'C' || data.front() == 'F') ? link_queue_bytes / 8
                       : video || !required                                      ? media_limit
                                                                                 : link_queue_bytes;
    if (dc < 0) {
        if (!relay || relay->closed()) {
            stalled = "send";
            return Delivery::lost;
        }
        static_assert(relay_limit(false) >= max_frame);
        const auto ceiling = reporting ? limit : std::min<size_t>(limit, 256 * 1024);
        if (relay->enqueue(data, ceiling))
            return Delivery::sent;
        if (required && !video && reporting)
            stalled = "queue";
        return Delivery::busy;
    }
    auto backlog = rtcGetBufferedAmount(dc);
#ifdef NL_DIRECT_LOOPBACK
    if (GetEnvironmentVariableA("NESTLINK_FIXTURE_QUIET", nullptr, 0))
        backlog = -1;
    if ((video && synthetic_video_busy && synthetic_video_busy()) ||
        (data.starts_with('J') && synthetic_metadata_busy && synthetic_metadata_busy(data.substr(1))))
        backlog = int(link_queue_bytes);
#endif
    if (size_t(std::max(backlog, 0)) + data.size() + 24 > limit) {
        if (required && !video)
            stalled = "queue";
        return Delivery::busy;
    }
    try {
#ifdef NL_DIRECT_LOOPBACK
        if (synthetic_wire && !synthetic_wire(data))
            return Delivery::sent;
#endif
        auto envelope = inbox->cipher.seal(data);
#ifdef NL_DIRECT_LOOPBACK
        if (synthetic_sealed)
            synthetic_sealed(data);
#endif
        if (transmit(dc, envelope))
            return Delivery::sent;
    } catch (const std::exception&) {
    }
    // The cipher or the ordered stream may have advanced. Only the
    // capacity check above is allowed to defer a message on this path.
    stalled = "send";
    return Delivery::lost;
}

void Channel::receive(string_view envelope) {
    if (!envelope.starts_with("S2") || envelope.size() <= 2 + 24 || envelope.size() > 2 + 24 + 32768)
        return;
    std::lock_guard guard(inbox->lock);
    inbox->deliver(envelope.substr(2), false);
}
} // namespace nl::win
