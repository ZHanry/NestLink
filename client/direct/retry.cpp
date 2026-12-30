#include "retry.hpp"
#include "burst.hpp"
#include "connection.hpp"
#include "path_proof.hpp"
#include "sequence_message.hpp"

namespace nl::win::paired_udp {
VerifiedSocket::~VerifiedSocket() {
    closesocket(handle);
}

std::shared_ptr<VerifiedSocket> VerifiedSocket::own(SOCKET fd, const Interface& card, uint16_t port,
                                                    const IP& address, uint16_t target, bool anchor) {
    // The final release is always inside the allocating module. No registry
    // of process-wide "next sockets" or unowned handles crosses the DLL.
    auto close = [](nl_ice_socket* base) {
        auto* p = static_cast<VerifiedSocket*>(base);
        if (--p->owners == 0)
            delete p;
    };
    auto* raw = new VerifiedSocket;
    raw->handle = fd;
    raw->release = close;
    raw->acquire = [](nl_ice_socket* base) -> int {
        int idle = 1;
        return static_cast<VerifiedSocket*>(base)->owners.compare_exchange_strong(idle, 2);
    };
    std::shared_ptr<VerifiedSocket> result(raw, close);
    raw->port = port;
    raw->local = {card.address, card.kind, "", card.index};
    raw->remote = format_ip(address);
    raw->peer_port = target;
    raw->anchor = anchor;
    std::memcpy(&raw->peer_ipv4, address.data(), sizeof(raw->peer_ipv4));
    return result;
}

// Keep the measured order only, in memory. No address, mapped port, ICE
// credentials or session secret can be carried into a subsequent call.
struct Calibration {
    string fingerprint;
    Clock::time_point until;
    std::vector<sequence::Row> rows;
};

namespace {
using Time = Clock::time_point;
using namespace std::chrono_literals;
using namespace std::chrono;
namespace seq = sequence;

struct Keys {
    Identity local;
    string key, context, me, peer;

    Cipher derive(string_view label) const {
        return Cipher(local, key, context + "/" + string(label), me, peer);
    }

    // A user or interface restart can interrupt an attempt before ICE
    // advances its generation. Reuse the existing plan/return exchange.
    void refresh(const string& mine, const Json& theirs, bool offerer) {
        check(theirs.is_string() && hex_id(theirs.get_ref<const string&>(), 32), "protocol");
        const auto& other = theirs.get_ref<const string&>();
        context += "/" + (offerer ? mine + other : other + mine);
    }
};

// Worker-to-channel mailbox. Only the existing encrypted, ordered S2 stream
// can carry these messages. Closing a call never joins a DNS worker on the UI.
struct Work {
    std::mutex mutex;
    std::condition_variable_any changed;
    std::stop_source cancel;
    std::shared_ptr<RouteHistory::Survey> survey;
    string fingerprint;
    std::shared_ptr<const Calibration> prior, calibrated;
    Interface card;
    std::atomic<bool> peer_verified{};
    bool offerer{}, quiet{};
    std::deque<Json> inbox, outbox;
    std::shared_ptr<VerifiedSocket> path;
    bool proven{}, done{};
    string reason;
    Time until;

    void stop() { cancel.request_stop(); }

    void check_time(Time now = Clock::now()) const {
        check(!cancel.stop_requested() && now < until, "cancel");
    }

    void begin_controls() {
        // A slow second-site lookup on either end can consume the other
        // end's live recheck. Reserve 20 s after comparison, at most once
        // per survey. The usual 24 s limit grows by no more than 8 s.
        std::lock_guard lock(mutex);
        const auto now = Clock::now();
        check_time(now);
        until = std::clamp(now + 20s, until, until + 8s);
    }

    void poll(milliseconds wait) {
        if (wait.count() > 0) {
            std::unique_lock lock(mutex);
            changed.wait_for(lock, cancel.get_token(), wait, [] { return false; });
        }
        check_time();
    }

    Json meet(const char* step, Json value) {
        check_time();
        std::unique_lock lock(mutex);
        outbox.push_back({{"step", step}, {"value", std::move(value)}});
        changed.wait_until(lock, cancel.get_token(), until, [&] { return !inbox.empty(); });
        check_time();
        check(!inbox.empty() && str(inbox.front(), "step") == step && inbox.front().contains("value"),
              "protocol");
        auto answer = std::move(inbox.front()["value"]);
        inbox.pop_front();
        return answer;
    }
};

const Interface* binding(const IceOptions& options, unsigned index, const string& address) {
    for (const auto& card : options.interfaces)
        if (card.index == index && card.address == address && card.physical() &&
            (options.policy == "auto" || options.policy == card.id))
            return &card;
    return nullptr;
}

const Interface* adapter(const IceOptions& options, const std::shared_ptr<VerifiedSocket>& held) {
    // A new preferred route need not displace a working original socket.
    if (held)
        return binding(options, held->local.index, held->local.bind);
    // Respect the user's existing path policy and the existing IPv4 priority.
    for (const auto& path : options.paths(0, 4)) {
        if (!path.index || path.family() != 4)
            continue;
        if (auto card = binding(options, path.index, path.bind))
            return card;
    }
    return nullptr;
}

string primary_address(const IceOptions& options) {
    for (const auto& p : options.paths(0, 4))
        if (p.index && p.stun.starts_with("stun:"))
            return p.stun.substr(5);
    return {};
}

#ifdef NL_DIRECT_LOOPBACK
// Compiled only into the loopback executable that links synthetic input and video.
string loopback_secondary() {
    char port[8]{};
    const auto n = GetEnvironmentVariableA("NESTLINK_FIXTURE_SECONDARY", port, sizeof(port));
    check(n && n < sizeof(port) && nl::port(decimal(port)), "stun");
    return "127.0.0.1:" + string(port);
}
#endif

Endpoint second_site() {
#ifdef NL_DIRECT_LOOPBACK
    return service(loopback_secondary());
#else
    FieldResolution resolution;
    auto host = field_behavior_v4(resolution);
    return host.empty() ? Endpoint{} : service(host + ":3478");
#endif
}

bool different(Endpoint local, Endpoint peer, Endpoint primary, Endpoint secondary) {
    if (!allowed(local) || !allowed(peer) || local == peer)
        return false;
#ifdef NL_DIRECT_LOOPBACK
    return peer != primary && local != primary && peer != secondary && local != secondary;
#else
    return peer.ip != local.ip && peer.ip != primary.ip && peer.ip != secondary.ip &&
           local.ip != primary.ip && local.ip != secondary.ip;
#endif
}

Endpoint parse_endpoint(const Json& data) {
    check(data.is_array() && data.size() == 2 && data[0].is_string() && data[1].is_number_integer() &&
              data[1] >= 1024 && data[1] <= 65535,
          "protocol");
    const auto& ip = data[0].get_ref<const string&>();
    check(ip.size() <= 15 && ip.find_first_not_of("0123456789.") == string::npos, "protocol");
    return service(ip + ":" + std::to_string(data[1].get<int>()));
}

Json encode_endpoint(Endpoint e) {
    return Json::array({format_ip(e.ip), e.port});
}

// An independent fresh transaction on this same socket. A delayed reply for
// another transaction cannot change the peer address or provide a peer port.
Endpoint mapped(Work& work, SOCKET fd, Endpoint server, Time& next) {
    const auto to = to_addr(server);
    for (int attempt = 0; attempt < 2; ++attempt) {
        while (Clock::now() < next)
            work.poll(8ms);
        work.check_time();
        std::array<uint8_t, 20> query{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
        check(BCryptGenRandom(nullptr, query.data() + 8, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
              "crypto");
        check(sendto(fd, reinterpret_cast<const char*>(query.data()), int(query.size()), 0,
                     reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == int(query.size()),
              "stun");
        next = Clock::now() + 120ms;
        const auto deadline = Clock::now() + 1450ms;
        while (Clock::now() < deadline) {
            work.poll(7ms);
            for (int n = 0; n < 12; ++n) {
                std::array<uint8_t, 1024> packet;
                sockaddr_in from{};
                int length = sizeof(from);
                auto bytes = recvfrom(fd, reinterpret_cast<char*>(packet.data()), int(packet.size()), 0,
                                      reinterpret_cast<sockaddr*>(&from), &length);
                if (bytes == SOCKET_ERROR) {
                    const auto error = WSAGetLastError();
                    check(error == WSAEWOULDBLOCK || transient_datagram(error), "stun");
                    break;
                }
                if (bytes < 20 || length != sizeof(from) || from.sin_family != AF_INET ||
                    from_addr(from) != server || std::memcmp(packet.data() + 4, query.data() + 4, 16))
                    continue;
                auto decoded = decode({packet.data(), size_t(bytes)});
                check(decoded && allowed(decoded->mapping) &&
                          (!decoded->origin.port || decoded->origin == server),
                      "stun");
                return decoded->mapping;
            }
        }
    }
    throw Failure("stun");
}

std::optional<uint16_t> first_source(Work& work, SOCKET fd, Endpoint paired, Cipher& cipher, int attempt) {
    const auto deadline = Clock::now() + 450ms;
    for (int n = 0; n < 48 && Clock::now() < deadline;) {
        work.check_time();
        std::array<char, 256> wire;
        sockaddr_in from{};
        int length = sizeof(from);
        auto bytes =
            recvfrom(fd, wire.data(), int(wire.size()), 0, reinterpret_cast<sockaddr*>(&from), &length);
        if (bytes == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            work.poll(8ms);
            continue;
        }
        ++n;
        if (bytes != 64 || length != sizeof(from) || from.sin_family != AF_INET ||
            std::memcmp(wire.data(), "NLP3", 4))
            continue;
        auto source = from_addr(from);
        if (source.ip != paired.ip || source.port < seq::min_label)
            continue;
        auto plain = cipher.open(string_view(wire.data() + 4, 60));
        auto msg = plain ? proof::decode(*plain) : std::nullopt;
        if (msg && msg->kind == proof::Kind::ask && msg->from == proof::Side::wide &&
            msg->slot == seq::marker(seq::max_controls) && msg->sequence == attempt)
            return source.port;
    }
    return {};
}

// Run the same challenge, echo and receipt state machine as the verified
// desktop. Before authentication only three small questions to one target
// are possible. A real authenticated source on that exit takes precedence.
uint16_t prove(Work& work, SOCKET fd, Endpoint peer, bool anchor, bool exact, Cipher& cipher) {
    proof::PathProof state(anchor ? proof::Side::narrow : proof::Side::wide, 0, {peer.port});
    constexpr std::array schedule{0ms, 320ms, 1100ms, 1550ms, 2000ms, 2500ms};
    const auto start = Clock::now();
    int sent = 0;
    bool received = false;
    size_t tick = 0;
    auto emit = [&](const proof::Probe& message, uint16_t port) {
        work.check_time();
        if (sent >= 14 || (exact && peer.port != port) ||
            (!received && sent >= 3 && message.kind == proof::Kind::ask))
            return false;
        const auto to = to_addr({peer.ip, port});
        auto wire = "NLP3" + cipher.seal(proof::encode(message));
        ++sent;
        return sendto(fd, wire.data(), int(wire.size()), 0, reinterpret_cast<const sockaddr*>(&to),
                      sizeof(to)) == int(wire.size());
    };
    while (Clock::now() - start < 3100ms) {
        work.check_time();
        for (int n = 0; n < 12; ++n) {
            std::array<char, 256> wire;
            sockaddr_in from{};
            int length = sizeof(from);
            auto bytes =
                recvfrom(fd, wire.data(), int(wire.size()), 0, reinterpret_cast<sockaddr*>(&from), &length);
            if (bytes == SOCKET_ERROR) {
                auto error = WSAGetLastError();
                check(error == WSAEWOULDBLOCK || transient_datagram(error), "udp");
                break;
            }
            if (bytes != 64 || length != sizeof(from) || from.sin_family != AF_INET ||
                std::memcmp(wire.data(), "NLP3", 4))
                continue;
            const auto source = from_addr(from);
            if (source.ip != peer.ip || source.port < seq::min_label || (exact && source.port != peer.port))
                continue;
            const auto plain = cipher.open(string_view(wire.data() + 4, 60));
            const auto msg = plain ? proof::decode(*plain) : std::nullopt;
            if (msg && state.receive(*msg, source.port, emit))
                received = true;
        }
        if (tick < schedule.size() && Clock::now() - start >= schedule[tick]) {
            if (tick < 3 || received)
                state.tick(emit);
            ++tick;
        }
        // The offerer reports its proof as soon as both UDP challenges
        // complete. Keep repeating receipts until the other side confirms.
        // The answerer reports only once its socket is free for the offer.
        if (state.ready_port()) {
            if (work.offerer) {
                std::lock_guard lock(work.mutex);
                work.proven = true;
            }
            if (work.peer_verified)
                break;
        }
        work.poll(8ms);
    }
    return state.ready_port().value_or(0);
}

seq::Row control_block(seq::Survey& survey, int k, Endpoint& base, int& repeats) {
    auto validate = [](seq::Fault fault) {
        check(fault != seq::Fault::changed && fault != seq::Fault::exit, "unstable");
        check(fault != seq::Fault::bind && fault != seq::Fault::card, "interface");
        check(fault == seq::Fault::none || fault == seq::Fault::order, "stun");
    };
    seq::Burst run;
    run.run(survey, k, base);
    validate(run.row.fault);
    const auto step = seq::interrupted_step(run.r, run.s, k);
    if (!step || repeats == 2)
        return run.row;

    // Recheck the same rotation while the first sockets are still held.
    // A conflicting direction, stride, or missing reply cannot be ignored.
    ++repeats;
    seq::Burst fresh;
    fresh.run(survey, k, base);
    validate(fresh.row.fault);
    const int sign = step > 0 ? 1 : -1;
    if (fresh.row.fault == seq::Fault::none && fresh.row.complete(false) && !fresh.row.late() &&
        fresh.row.direction == sign && !fresh.row.same &&
        !(fresh.row.contradicted & (step == sign ? 1 : 2)))
        return fresh.row;
    // The interrupted block still identifies a varying mapping, but its
    // contradicted order cannot be used to infer a port.
    return run.row;
}

using Controls = std::vector<seq::Row>;

// Both peers run block zero concurrently. Only a confirmed difference
// between the two destinations takes priority over a stable mapping.
string compare_sites(seq::Survey& survey, Endpoint& base, seq::Row& first, int& repeats) {
#ifdef NL_DIRECT_LOOPBACK
    // Only the simulated Wi-Fi peer has a slow, unsuccessful DNS lookup.
    char delay[8]{};
    const auto n = GetEnvironmentVariableA("NESTLINK_FIXTURE_WLAN_DNS", delay, sizeof(delay));
    if (survey.card.kind == "wifi" && n && n < sizeof(delay)) {
        survey.poll(milliseconds(std::clamp(decimal(delay), 0, 11000)));
        return "unavailable";
    }
#endif
    survey.secondary = second_site();
    if (!survey.secondary.port || survey.primary == survey.secondary)
        return "unavailable";
#ifndef NL_DIRECT_LOOPBACK
    if (survey.primary.ip == survey.secondary.ip)
        return "unavailable";
#endif
    first = control_block(survey, 0, base, repeats);
    const auto compared = first.primary & first.service;
    if (compared != first.same)
        return "varying";
    return compared && first.fault == seq::Fault::none ? "stable" : "incomplete";
}

Controls sample_controls(Work& work, seq::Survey& survey, Endpoint& base, const seq::Row& first,
                         int repeats) {
    Controls controls;
    for (int k = 0; k < seq::max_controls; ++k) {
        const auto row = k ? control_block(survey, k, base, repeats) : first;
        controls.push_back(row);
        const auto score = seq::score(controls);
        if (score.faults ||
            (score.compared != score.repeated && score.conflicts && seq::score(controls, true).conflicts)) {
            // Let ordinary ICE retire before repeating a disturbed survey.
            // If even that fails, try the actual mappings without predicting.
            check(work.quiet, "pattern");
            return {};
        }
        // Recent success still needs a complete fresh control. A changed
        // model falls through to all six blocks before any peer contact.
        if (!k && work.prior && Clock::now() < work.prior->until && row.complete(false) && !row.late()) {
            auto rechecked = work.prior->rows;
            rechecked.front() = row;
            const auto model = seq::classify(rechecked);
            if (model != seq::Model::none && model == seq::classify(work.prior->rows)) {
                work.calibrated = work.prior;
                return rechecked;
            }
        }
    }
    // Missing confirmations can also leave all six controls inconclusive.
    // Once the quiet retry is spent, use only the verified seed mappings.
    if (work.quiet && seq::classify(controls) == seq::Model::none)
        return {};
    return controls;
}

std::shared_ptr<VerifiedSocket> measure_path(Work& work, const Interface& card, const string& server,
                                             bool offerer, Keys& keys) {
    const auto numeric = resolve_stun_v4(server);
    const auto primary = service(numeric);
    const auto tag = sha256(keys.context + "/primary/" + numeric);
    const auto nonce = utf8(random_name());
    const auto config = work.meet("plan", Json::array({tag, nonce}));
    check(config.is_array() && config.size() == 2 && config[0] == tag, "protocol");
    keys.refresh(nonce, config[1], offerer);
    Endpoint base{};
    std::array<Time, 2> next{};
    std::set<uint16_t> used;
    // A missing adapter inventory snapshot is not a failed binding. Each
    // socket must still be pinned to this address and interface in Winsock.
    seq::Survey survey{card,
                       primary,
                       {},
                       next,
                       used,
                       [&](auto wait) { work.poll(wait); },
                       [] { return true; },
                       work.cancel.get_token(),
                       true};
    seq::Row first;
    int repeats = 0;
    const auto comparison = compare_sites(survey, base, first, repeats);
    const auto peer = work.meet("comparison", comparison);
    check(peer == "stable" || peer == "varying" || peer == "incomplete" || peer == "unavailable",
          "protocol");
    const bool varying = comparison == "varying";
    const bool peer_varies = peer == "varying";
    const bool anchor = varying == peer_varies ? !offerer : peer_varies;
    Controls controls;
    if (varying != peer_varies) {
        work.begin_controls();
        Json mine = Json::array();
        if (varying) {
            controls = sample_controls(work, survey, base, first, repeats);
            for (const auto& row : controls)
                mine.push_back(seq::encode(row));
        }
        auto rows = work.meet("controls", std::move(mine));
        check(
            rows.is_array() &&
                (varying ? rows.empty() : rows.size() == seq::max_controls || (work.quiet && rows.empty())),
            "protocol");
        if (peer_varies)
            for (int k = 0; k < int(rows.size()); ++k)
                controls.push_back(seq::read(rows[k], k));
    }
    const auto model = seq::classify(controls);
    if (!controls.empty()) {
        check(model == seq::Model::unit || model == seq::Model::even, "stun");
        if (varying && !work.calibrated && !work.fingerprint.empty())
            work.calibrated =
                std::make_shared<Calibration>(Calibration{work.fingerprint, Clock::now() + 5min, controls});
    }

    const auto secondary = survey.secondary;
    Socket seed;
    check(survey.open_fresh(seed), "interface");
    const auto local = mapped(work, seed.fd, primary, next[0]);
    check((!base.port || local.ip == base.ip) && mapped(work, seed.fd, primary, next[0]) == local,
          "unstable");
    const auto remote =
        parse_endpoint(work.meet(controls.empty() ? "binding" : "endpoints", encode_endpoint(local)));
#ifndef NL_DIRECT_LOOPBACK
    check(local.ip != remote.ip, "same_exit");
#endif
    check(different(local, remote, primary, secondary), "mapping");

    auto verify = [&](Socket& socket, Endpoint target, bool exact, const char* reason) {
        auto cipher = keys.derive("proof");
        const auto port = prove(work, socket.fd, target, anchor, exact, cipher);
        check(port, reason);
        check(socket.matches(card), "interface");
        return VerifiedSocket::own(std::exchange(socket.fd, INVALID_SOCKET), card, socket.port, target.ip,
                                   port, anchor);
    };
    if (controls.empty()) {
        // No one-sided prediction applies. Try only the exchanged mappings.
        // A different source on that IP must authenticate before we reply.
        const char* reason = varying && peer_varies   ? "both_vary"
                             : varying || peer_varies ? "pattern"
                                                      : "proof";
        return verify(seed, remote, false, reason);
    }

    auto marker = keys.derive("marker");
    constexpr int slot = seq::marker(seq::max_controls);
    const int direction = seq::score(controls, model == seq::Model::even).direction;
    std::array<seq::Burst, 2> bursts;
    std::optional<uint16_t> actual;
    bool seen = false;
    size_t attempt = 0;
    for (;;) {
        auto& burst = bursts[attempt];
        auto message = Json::array();
        if (!anchor) {
            const proof::Probe opener{proof::Side::wide, proof::Kind::ask, slot, uint8_t(attempt),
                                      utf8(random_name())};
            burst.run(survey, seq::max_controls, base, "NLP3" + marker.seal(proof::encode(opener)), remote,
                      controls);
            check(burst.submitted, "stun");
            message = seq::encode(burst.row);
        }
        auto answer = work.meet("live", std::move(message));
        auto row = anchor ? seq::read(answer, seq::max_controls) : burst.row;
        if (anchor)
            actual = first_source(work, seed.fd, remote, marker, int(attempt));
        const auto observed = work.meet("observed", bool(actual));
        check(observed.is_boolean() && (!anchor || observed == false), "protocol");
        seen = anchor ? bool(actual) : observed == true;
        if (seen || seq::matches(model, direction, row))
            break;
        // No inferred port has been contacted. One fresh group may retry
        // the same seed, with the old sockets held and a distinct marker.
        check(attempt + 1 < bursts.size() && row.fault == seq::Fault::none &&
                  Clock::now() + 5s < work.until,
              "live");
        ++attempt;
    }

    auto& sample = bursts[attempt].at(slot);
    auto& live = anchor ? seed : sample.socket;
    check(live.matches(card), "interface");
    const auto current = mapped(work, live.fd, primary, next[0]);
    const auto before = anchor ? local : sample.replies[0].mapping;
    check(current.ip == local.ip && (before.port ? before == current : seen), "unstable");
    auto target = parse_endpoint(work.meet("binding", encode_endpoint(current)));
    check(target.ip == remote.ip && (anchor || target == remote) &&
              different(current, target, primary, secondary),
          "unstable");
    if (anchor && actual)
        target.port = *actual;
    else if (anchor) {
        const int step = direction * (model == seq::Model::even ? 2 : 1);
        const int end = int(target.port) + 2 * step;
        check(end >= seq::min_label && end <= 65535, "mapping");
        target.port = uint16_t(int(target.port) + step);
    }
    check(different(current, target, primary, secondary), "mapping");
    return verify(live, target, !anchor || seen, "proof");
}

std::shared_ptr<VerifiedSocket> recover(Work& work, const Interface& card, Keys& keys,
                                        const std::shared_ptr<VerifiedSocket>& path) {
    // A cancelled worker or RTC teardown may still own the previous borrow.
    while (!path->acquire(path.get()))
        work.poll(10ms);
    std::unique_ptr<nl_ice_socket, decltype(path->release)> borrow(path.get(), path->release);
    check(Socket::matches(path->handle, path->port, card), "interface");
    auto target = service(path->remote + ":" + std::to_string(path->peer_port));
    const auto nonce = utf8(random_name());
    keys.refresh(nonce, work.meet("return", nonce), work.offerer);
    auto cipher = keys.derive("recover");
    check(prove(work, path->handle, target, path->anchor, true, cipher) == target.port, "proof");
    return path;
}

class NativeRetry final : public Retry {
    Tasks& tasks;
    std::shared_ptr<DirectSession> session;
    Keys keys;
    std::shared_ptr<Work> work;
    bool sent{}, attempted{}, returned{}, approved{};
    string failure_reason, local_comparison;
    std::weak_ptr<RouteHistory> history;
    std::shared_ptr<const Calibration> calibrated;

    State failure() {
        // WSS can remain half-open for longer than the socket-return wait.
        // Missing peer signaling says nothing about the old UDP binding.
        // Leave it available to a fresh authenticated session for this call.
        attempted = true;
        if (work) {
            std::lock_guard lock(work->mutex);
            failure_reason = work->reason.empty() ? "timeout" : work->reason;
        }
        if (work && work->survey && work->cancel.stop_requested() && can_defer())
            failure_reason = "busy";
        if (returned || (work && work->cancel.stop_requested()))
            session->verified.reset();
        return failed;
    }

public:
    NativeRetry(Tasks& tasks, std::shared_ptr<DirectSession> session, Keys keys)
        : tasks(tasks)
        , session(std::move(session))
        , keys(std::move(keys)) {}

    ~NativeRetry() override { cancel(); }

    Mode mode(const IceOptions& options) const override {
        if (attempted || !adapter(options, session->verified))
            return ordinary;
        if (session->verified)
            return reuse;
        if (session->binding_exchanged || primary_address(options).empty())
            return ordinary;
        return measure;
    }

    bool keeps_binding(const IceOptions& options) const override {
        return work && binding(options, work->card.index, work->card.address);
    }

    string reason() const override { return failure_reason; }

    string comparison() const override { return local_comparison; }

    bool can_defer() const override {
        // Before exchanging seed endpoints, neither peer can send even the
        // first marker. A quiet second survey can never try a second target.
        return work && work->survey && !work->survey->committed && !session->binding_exchanged;
    }

    bool can_resurvey() const override {
        // A live marker only contacted the exchanged seed. Never run another
        // survey once either side has sent a final binding for proof.
        return work && work->survey && work->survey->committed && !session->binding_exchanged;
    }

    bool renew() override {
        // Reuse failed after both peers returned to the old path. Allow one
        // fresh measurement per established channel, never for a silent WSS,
        // an unproven binding or a flapping connection.
        if (!work || work->survey || !returned)
            return false;
        session->verified.reset();
        session->binding_exchanged = attempted = false;
        return true;
    }

    void selected() override {
        if (auto recent = history.lock(); recent && calibrated)
            recent->calibration = std::move(calibrated);
    }

    bool start(Mode request, const IceOptions& options, bool offerer, int generation,
               int attempt) override {
        failure_reason = "unavailable";
        if (work || request == ordinary || request != mode(options))
            return false;
        const auto path = session->verified;
        auto current = std::make_shared<Work>();
        if (request == measure && options.recent) {
            const bool desktop = keys.context.starts_with("call/");
            if (auto busy = options.recent->survey.lock(); busy && !busy->stop.stop_requested()) {
                if (!desktop || busy->desktop || busy->committed) {
                    failure_reason = "busy";
                    return false;
                }
                busy->stop.request_stop();
            }
            current->survey = std::make_shared<RouteHistory::Survey>();
            current->survey->desktop = desktop;
            current->cancel = current->survey->stop;
            options.recent->survey = current->survey;
        }
        failure_reason.clear();
        if (request == measure)
            local_comparison.clear();
        work = current;
        current->card = *adapter(options, path);
        history = options.recent;
        calibrated.reset();
        if (attempt && options.recent) {
            try {
                current->fingerprint =
                    RouteHistory::fingerprint(keys.peer + "/" + keys.key, current->card, options);
                auto prior = options.recent->calibration;
                if (prior && prior->fingerprint == current->fingerprint && Clock::now() < prior->until)
                    current->prior = std::move(prior);
            } catch (const std::exception&) {
                // Continue with the normal full measurement.
            }
        }
        current->offerer = offerer;
        current->quiet = attempt == 0;
        sent = returned = approved = false;
        current->until = Clock::now() + (path ? 9s : 24s);
        auto fresh = keys;
        fresh.context += "/paired-udp/" + std::to_string(wire_version) + "/" + std::to_string(generation);
        if (attempt)
            fresh.context += "/" + std::to_string(attempt);
        try {
            tasks.start([current, server = primary_address(options), offerer, fresh = std::move(fresh),
                         path]() mutable {
                std::shared_ptr<VerifiedSocket> result;
                string failure;
                try {
                    result = path ? recover(*current, current->card, fresh, path)
                                  : measure_path(*current, current->card, server, offerer, fresh);
                } catch (const std::exception& e) {
                    // Only local, enumerated reason codes may enter signaling.
                    const string_view why = e.what();
                    failure = mapping_failure(why) || why == "proof" || why == "interface" || why == "stun"
                                  ? string(why)
                              : why == "cancel" ? "timeout"
                                                : "unavailable";
                }
                std::lock_guard lock(current->mutex);
                current->path = std::move(result);
                current->reason = std::move(failure);
                current->done = true;
            });
            return true;
        } catch (const std::exception&) {
            cancel();
            return false;
        }
    }

    void input(const Json& item) override {
        if (!work)
            return;
        if (item.contains("verified")) {
            if (flag(item, "verified"))
                work->peer_verified = true;
            else
                work->stop();
            return;
        }
        std::lock_guard lock(work->mutex);
        if (work->inbox.size() >= 8 || !item.contains("value")) {
            work->stop();
            return;
        }
        session->binding_exchanged |= str(item, "step") == "binding";
        returned |= str(item, "step") == "return";
        if (work->survey && (str(item, "step") == "endpoints" || session->binding_exchanged))
            work->survey->committed = true;
        work->inbox.push_back(item);
        work->changed.notify_one();
    }

    State poll(const Send& send) override {
        if (!work || work->cancel.stop_requested())
            return failure();
        std::deque<Json> outgoing;
        bool done, proven, expired;
        std::shared_ptr<VerifiedSocket> path;
        {
            std::lock_guard lock(work->mutex);
            outgoing.swap(work->outbox);
            done = work->done;
            proven = work->proven;
            expired = Clock::now() >= work->until;
            path = work->path;
        }
        for (auto& item : outgoing) {
            const auto step = str(item, "step");
            if (step == "comparison")
                local_comparison = str(item, "value");
            if (!send(std::move(item)))
                return failure();
            session->binding_exchanged |= step == "binding";
            if (work->survey && (step == "endpoints" || session->binding_exchanged))
                work->survey->committed = true;
        }
        if ((done && !path) || ((!path || !work->peer_verified) && expired))
            return failure();
        if (!sent && (path || proven)) {
            sent = send({{"verified", true}});
            if (!sent)
                return failure();
        }
        if (!path || !work->peer_verified)
            return pending;
        calibrated = work->calibrated;
        session->verified = std::move(path);
        approved = true;
        return ready;
    }

    void restart() override { attempted = false; }

    void cancel() override {
        approved = false;
        if (work)
            work->stop();
        work.reset();
    }

    void forget() override {
        attempted = true;
        cancel();
        session->verified.reset();
    }

    std::shared_ptr<VerifiedSocket> result() const override {
        // A cached socket is eligible for proof, never for an early ICE offer.
        return approved ? session->verified : nullptr;
    }
};
} // namespace

std::unique_ptr<Retry> make_retry(Tasks& tasks, std::shared_ptr<DirectSession> session,
                                  const Identity& local, const string& remote, const string& context,
                                  const string& me, const string& peer) {
    return std::make_unique<NativeRetry>(tasks, std::move(session), Keys{local, remote, context, me, peer});
}
} // namespace nl::win::paired_udp
