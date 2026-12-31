#include "mesh.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
struct Queue {
    std::mutex lock;
    std::deque<string> packets;

    bool put(string data) {
        std::lock_guard guard(lock);
        packets.push_back(std::move(data));
        return true;
    }

    string get() {
        std::lock_guard guard(lock);
        if (packets.empty())
            return {};
        auto result = std::move(packets.front());
        packets.pop_front();
        return result;
    }

    bool received(const string& expected) {
        auto data = get();
        if (data.empty())
            return false;
        check(data == expected, "unexpected IP packet");
        return true;
    }
};

string datagram(IP source, IP dest, int type, int from, int to, int flags = 2) {
    string bytes(type == 6 ? 40 : 28, 0);
    bytes.resize(mtu, 'z');
    auto word = [&](int pos, size_t n) {
        bytes[pos] = static_cast<char>(n >> 8);
        bytes[pos + 1] = static_cast<char>(n & 255);
    };
    bytes[0] = 0x45;
    word(2, bytes.size());
    bytes[8] = 64;
    bytes[9] = static_cast<char>(type);
    std::copy_n(source.begin(), 4, bytes.begin() + 12);
    std::copy_n(dest.begin(), 4, bytes.begin() + 16);
    word(20, from);
    word(22, to);
    if (type == 6) {
        bytes[32] = 0x50;
        bytes[33] = static_cast<char>(flags);
    } else
        word(24, bytes.size() - 20);
    return bytes;
}

#ifdef NL_DIRECT_LOOPBACK
// The disposable gateway supplies both accounts, grants, pair nonces and tickets.
// Only the adapters are synthetic. All control and stream sockets are real.
string fixture(const char* key) {
    char value[512]{};
    auto size = GetEnvironmentVariableA(key, value, sizeof(value));
    check(size && size < sizeof(value), "missing mesh fixture");
    return value;
}

struct EndpointPeer {
    Profile profile;
    IceOptions ice;
    std::shared_ptr<Link> link = std::make_shared<Link>();
    std::unique_ptr<Mesh> mesh;
    Tasks tasks;
    Queue inbox, packets;
    std::atomic<bool> closed{};
    IP address{};
    int network{}, tickets{}, signals{}, ticket_signals{};
    string sid, left, tcp, udp;
    bool online{}, offline_stream{}, change_before_ready{};

    EndpointPeer(const Endpoint& endpoint, const string& user, const string& password,
                 const string& route) {
        profile.user = user;
        profile.address = endpoint.url;
        profile.device_key = utf8(random_name() + random_name());
        profile.identity = Identity::create();
        auto auth = login(endpoint, profile, password, "Synthetic mesh");
        profile.id = str(auth, "id");
        ice.policy = user == "admin" ? "b" : "a";
        ice.interfaces = network_interfaces();
        ice.route = route;
        auto port = fixture("NESTLINK_FIXTURE_PRIMARY");
        check(nl::port(decimal(port)), "fixture STUN port");
        ice.server = "127.0.0.1:" + port;
        tasks.start([this, endpoint, token = str(auth, "token")] {
            try {
                link->connect(
                    endpoint, token,
                    [this](Message message) {
                        check(message.binary == signal_packet(message.data), "unexpected signaling frame");
                        inbox.put(std::move(message.data));
                    },
                    profile.identity.public_key);
            } catch (const std::exception&) {
            }
            closed = true;
        });
    }

    ~EndpointPeer() {
        mesh.reset();
        link->stop();
        tasks.finish();
    }

    void tell(const Json& event) { check(link->tell(event), "send command"); }

    void route(const string& mode) {
        ice.route = mode;
        mesh->configure(ice, IceChange::discovery);
    }

    void poll() {
        check(!closed, "signaling disconnected");
        for (auto data = inbox.get(); !data.empty(); data = inbox.get()) {
            if (signal_packet(data)) {
                check(mesh && data.front() == 'P', "unexpected signal");
                mesh->receive(data);
                continue;
            }
            auto event = parse(data, max_snapshot);
            auto op = str(event, "op");
            if (op == "error")
                throw Failure(str(event, "action") + " " + str(event, "code"));
            if (op == "welcome") {
                check(str(event, "id") == profile.id, "wrong device");
                online = true;
                ice.relay_allowed = flag(event, "relayAllowed");
            } else if (op == "relay_policy") {
                ice.relay_allowed = flag(event, "enabled");
                if (mesh)
                    mesh->configure(ice, IceChange::discovery);
            } else if (op == "assigned") {
                network = number(event, "network");
                address = parse_ip(str(event, "ip")).value();
                mesh = std::make_unique<Mesh>(
                    profile.identity, profile.id, profile.user, ice, address, network,
                    [this](string data) {
                        check(signal_packet(data), "unexpected IP data on signaling link");
                        ++signals;
                        return link->send(std::move(data), true);
                    },
                    [this](string data) { packets.put(std::move(data)); }, &tasks);
                mesh->set_gateway(link);
                tell({{"op", "ready"}, {"network", network}, {"ip", format_ip(address)}});
            } else if (op == "state") {
                for (auto& group : event.at("networks"))
                    if (number(group, "id") == network)
                        for (auto& service : group.at("services"))
                            (str(service, "protocol") == "tcp" ? tcp : udp) = str(service, "id");
            } else if (op == "pair") {
                check(sid.empty(), "old pair still active");
                sid = str(event, "sid");
                tell(mesh->invitation(event));
            } else if (op == "pair_start") {
                check(mesh->begin(event), "pair authentication");
                // The answerer has sent ready, but cannot have processed its
                // peer's encrypted ready until the next mesh tick.
                if (std::exchange(change_before_ready, false)) {
                    check(signals > 0, "answerer did not send ready");
                    route("direct");
                }
            } else if (op == "relay") {
                check(ice.relay_allowed && sid == str(event, "sid") && hex_id(str(event, "ticket"), 32),
                      "unexpected relay ticket");
                ++tickets;
                ticket_signals = signals;
                auto stream_endpoint = profile.address;
                if (offline_stream) {
                    auto port = decimal(fixture("NESTLINK_FIXTURE_OFFLINE"));
                    check(nl::port(port), "fixture offline port");
                    stream_endpoint = "http://127.0.0.1:" + std::to_string(port);
                }
                mesh->relay_ticket(event, stream_endpoint);
            } else if (op == "unpair") {
                check(sid == str(event, "sid"), "wrong pair revoked");
                mesh->remove(sid);
                sid.clear();
            } else if (op == "left")
                left = str(event, "reason");
        }
        if (mesh)
            mesh->tick();
    }
};

void check_relay() {
    auto endpoint = Endpoint::from(fixture("NESTLINK_TEST_URL"));
    check(!endpoint.tls && endpoint.host == L"127.0.0.1", "use the disposable loopback gateway");
    const auto mode = fixture("NESTLINK_FIXTURE_MODE");
    const bool manual = mode == "relay-only", direct = mode == "direct-only", lan = mode == "relay-lan";
    const bool smart = mode == "relay-smart", ready_change = mode == "ready-change";
    const bool peer_lost = mode == "auto-peer-lost", local_back = mode == "auto-local-back";
    const bool adapter = mode == "auto-adapter", restore_udp = mode == "auto-udp" || adapter || local_back;
    const bool recover = restore_udp || mode == "auto-retry" || peer_lost;
    check(manual || direct || lan || smart || mode == "relay-auto" || ready_change || recover,
          "unknown test case");
    EndpointPeer a(endpoint, "admin", fixture("NESTLINK_TEST_PASSWORD"), direct ? "direct" : "auto");
    EndpointPeer b(endpoint, fixture("NESTLINK_GUEST"), fixture("NESTLINK_GUEST_PASSWORD"),
                   manual ? "relay" : "auto");
    if (smart)
        for (auto peer : {&a, &b}) {
            peer->ice.smart = true;
            peer->ice.recent = peer->profile.recent;
        }
    auto& provider = a.profile.id;
    auto& guest = b.profile.id;
    auto& offerer = provider < guest ? a : b;
    auto& answerer = provider < guest ? b : a;
    if (ready_change) {
        offerer.ice.route = "relay";
        answerer.change_before_ready = true;
    }
    if (recover)
        a.offline_stream = b.offline_stream = true;
    if (adapter)
        answerer.ice.interfaces.clear();
    auto wait = [&](auto ready, const char* error, std::chrono::seconds limit = 12s) {
        auto end = Clock::now() + limit;
        do {
            a.poll();
            b.poll();
            if (ready())
                return;
            std::this_thread::sleep_for(15ms);
        } while (Clock::now() < end);
        if (offerer.mesh && answerer.mesh) {
            for (auto peer : {&offerer, &answerer}) {
                const auto other = peer == &offerer ? &answerer : &offerer;
                const auto state = peer->mesh->status(other->profile.id);
                std::cerr << (peer == &offerer ? "offerer" : "answerer") << " checked=" << state.checked
                          << " reachable=" << state.reachable << " conflict=" << state.conflict
                          << " relay_failed=" << state.relay_failed << " tickets=" << peer->tickets
                          << " signals=" << peer->signals << "\n";
            }
        }
        throw Failure(error);
    };
    wait([&] { return a.online && b.online; }, "login");
    auto allow = [&](bool enabled) {
        a.tell({{"op", "relay_policy"}, {"enabled", enabled}});
        wait([&] { return a.ice.relay_allowed == enabled && b.ice.relay_allowed == enabled; },
             "missing policy update");
    };
    check(!a.ice.relay_allowed && !b.ice.relay_allowed, "unexpected initial policy");
    if (!manual)
        allow(true);
    a.tell({{"op", "create"}, {"name", "Mesh fixture"}});
    wait([&] { return a.network > 0; }, "create network");
    for (auto protocol : {"tcp", "udp"})
        a.tell({{"op", "grant_service"},
                {"network", a.network},
                {"guest", b.profile.user},
                {"protocol", protocol},
                {"port", string_view(protocol) == "tcp" ? 8080 : 7070}});
    wait([&] { return hex_id(a.tcp) && hex_id(a.udp); }, "grant services");
    b.tell({{"op", "join"}, {"network", a.network}});
    wait([&] { return !a.sid.empty() && a.sid == b.sid; }, "join network");
    auto& host = *a.mesh;
    auto& visitor = *b.mesh;
    auto request = datagram(b.address, a.address, 6, 45000, 8080);
    auto reply = datagram(a.address, b.address, 6, 8080, 45000, 18);
    auto udp = datagram(b.address, a.address, 17, 5555, 7070);
    auto response = datagram(a.address, b.address, 17, 7070, 5555);
    auto both = [&](auto test) { return test(host.status(guest)) && test(visitor.status(provider)); };
    auto blocked = [&](bool conflict) {
        return both([&](Connectivity state) {
            return state.checked && !state.reachable && !state.direct && !state.relayed &&
                   !state.relay_failed && state.conflict == conflict && state.relay_off == manual;
        });
    };
    auto connected = [&](bool relay) {
        return both([&](Connectivity state) {
            return state.checked && state.reachable && state.latency > 0 && !state.conflict &&
                   !state.relay_off && !state.relay_failed && state.relayed == relay &&
                   state.direct != relay;
        });
    };
    check(!visitor.send(request) && !host.send(response), "data before authentication");
    const auto original = a.sid;
    if (ready_change) {
        wait([&] { return blocked(true); }, "only one side learned the new route preference");
        check(!visitor.send(request) && !host.send(response), "data during route conflict");
        answerer.route("auto");
    }
    if (recover) {
        const bool late_loss = peer_lost || local_back;
        if (late_loss) {
            // Wait for direct, paths and an offer after both failed streams,
            // plus the answerer's return signals, before withdrawing a card.
            wait(
                [&] {
                    return a.tickets == 2 && b.tickets == 2 &&
                           offerer.signals >= offerer.ticket_signals + 3 &&
                           answerer.signals >= answerer.ticket_signals + 2;
                },
                "no fresh ICE negotiation after second relay failure", 45s);
            auto& missing = peer_lost ? answerer : offerer;
            missing.ice.interfaces.clear();
            missing.mesh->configure(missing.ice, IceChange::network);
        }
        // Keep signaling online through two failed streams and the remaining
        // ordinary ICE attempts. Let the answerer's relay grace expire too.
        const auto outage = Clock::now();
        wait(
            [&] {
                return (!late_loss || Clock::now() - outage >= 17s) && a.tickets == 2 && b.tickets == 2 &&
                       both([](Connectivity state) { return state.checked && !state.reachable; }) &&
                       answerer.mesh->status(offerer.profile.id).relay_failed;
            },
            "automatic route did not exhaust", 135s);
        std::cout << mode << " exhausted after "
                  << std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - outage).count()
                  << " s, offerer relay_failed=" << offerer.mesh->status(answerer.profile.id).relay_failed
                  << " answerer relay_failed=" << answerer.mesh->status(offerer.profile.id).relay_failed
                  << " tickets=" << offerer.tickets << "/" << answerer.tickets << std::endl;
        check(!visitor.send(request) && !host.send(response), "data during transport outage");
        if (restore_udp)
            check(SetEnvironmentVariableA("NESTLINK_FIXTURE_LAN", "1"), "restore loopback path");
        else
            a.offline_stream = b.offline_stream = false;
        if (adapter || local_back) {
            auto& restored = local_back ? offerer : answerer;
            restored.ice.interfaces = network_interfaces();
            restored.mesh->configure(restored.ice, IceChange::network);
        } else
            offerer.mesh->probe(answerer.profile.id);
    }
    if (manual || direct) {
        wait([&] { return blocked(false); }, "restricted route did not stop", direct ? 85s : 12s);
        check(!a.tickets && !b.tickets && !visitor.send(request), "forbidden fallback");
        if (manual)
            allow(true);
        else {
            b.route("relay");
            wait([&] { return blocked(true); }, "route conflict");
            check(!a.tickets && !b.tickets && !visitor.send(udp), "conflicting modes opened a path");
            a.route("auto");
        }
    }
    if (lan) {
        wait([&] { return connected(false); }, "LAN preferred");
        check(!a.tickets && !b.tickets && visitor.send(request), "unexpected relay on LAN");
        wait([&] { return a.packets.received(request); }, "LAN packet");
        a.route("relay");
    }
    wait([&] { return connected(!restore_udp); },
         restore_udp ? "direct path did not recover" : "encrypted mesh relay did not connect", 30s);
    check(a.sid == original && b.sid == original, "recreated session instead of recovering");
    const int expected = recover ? (restore_udp ? 2 : 3) : 1;
    // An announcement for the old choice can reach the offerer first.
    check(answerer.tickets == expected && offerer.tickets >= expected &&
              offerer.tickets <= expected + int(ready_change),
          "unexpected stream attempts");
    // Turning off extra discovery must not tear down the established stream.
    if (smart)
        for (auto peer : {&a, &b}) {
            peer->ice.smart = false;
            peer->mesh->configure(peer->ice, IceChange::discovery);
        }
    check(visitor.destination(provider, 8080) == a.address && !visitor.destination(provider, 7070) &&
              !visitor.send(datagram(b.address, a.address, 17, 5555, 8080)) &&
              !visitor.send(datagram(b.address, a.address, 6, 45000, 80)) && !host.send(response),
          "mesh bypassed service rules");
    auto signals = a.signals + b.signals;
    check(visitor.send(request), "mesh TCP request");
    wait([&] { return a.packets.received(request); }, "mesh TCP payload");
    check(host.send(reply), "mesh TCP response");
    wait([&] { return b.packets.received(reply); }, "mesh TCP return");
    check(signals && a.signals + b.signals == signals, "TCP data on signaling link");
    if (manual) {
        allow(false);
        wait([&] { return blocked(false); }, "active relay survived shutdown");
        check(!visitor.send(udp) && !host.send(reply), "data after relay shutdown");
        // Leave signaling healthy while the dedicated stream endpoint is down.
        a.offline_stream = b.offline_stream = true;
        allow(true);
        wait(
            [&] {
                return both([](Connectivity state) {
                    return state.checked && !state.reachable && state.relay_failed && !state.relay_off;
                });
            },
            "relay outage not reported", 55s);
        check(!visitor.send(udp) && a.tickets == 4 && b.tickets == 4, "relay retry limit");
        a.offline_stream = b.offline_stream = false;
        host.probe(guest);
        wait([&] { return connected(true); }, "relay did not recover");
        check(a.tickets == 5 && b.tickets == 5, "missing fresh relay tickets");
    }
    if (lan) {
        a.route("direct");
        wait([&] { return connected(false); }, "direct route not restored");
        check(a.tickets == 1 && b.tickets == 1, "relay in direct-only mode");
        a.route("relay");
        wait([&] { return connected(true); }, "manual relay after direct");
    }
    auto revoke = [&](const string& service) {
        a.tell({{"op", "revoke_service"}, {"network", a.network}, {"id", service}});
    };
    const auto sid = a.sid;
    const auto left = a.tickets, right = b.tickets;
    revoke(a.tcp);
    wait([&] { return a.sid != sid && !a.sid.empty() && a.sid == b.sid && connected(!restore_udp); },
         "new pair after partial revocation", 30s);
    check(a.tickets == left + int(!restore_udp) && b.tickets == right + int(!restore_udp) &&
              !visitor.destination(provider, 8080) && !visitor.send(request) && !host.send(reply),
          "revoked TCP flow survived");
    signals = a.signals + b.signals;
    check(visitor.observe_udp(provider, 7070) && visitor.send(udp), "remaining UDP grant");
    wait([&] { return a.packets.received(udp); }, "mesh UDP payload");
    check(!host.send(datagram(a.address, b.address, 17, 7070, 5556)) && host.send(response),
          "UDP reply must match request");
    wait([&] { return b.packets.received(response); }, "mesh UDP return");
    check(a.signals + b.signals == signals, "UDP data on signaling link");
    check(visitor.status(provider).udp == UdpCheck::received, "UDP observation");
    revoke(a.udp);
    wait([&] { return a.sid.empty() && b.sid.empty() && b.left == "revoked"; }, "final revocation");
    check(!visitor.send(udp) && !host.send(response) && !visitor.observe_udp(provider, 7070) &&
              a.packets.get().empty() && b.packets.get().empty(),
          "data after revocation");
    a.tell({{"op", "delete_network"}, {"network", a.network}});
    wait([&] { return a.left == "deleted"; }, "network cleanup");
    allow(false);
    a.tell({{"op", "revoke"}, {"id", provider}});
    b.tell({{"op", "revoke"}, {"id", guest}});
    for (auto peer : {&a, &b}) {
        peer->tasks.finish();
        check(peer->closed, "device cleanup");
    }
    std::cout << "PASS: " << mode << " mesh, service grants, MTU-sized TCP/UDP and live revocation\n";
}
#endif

void check_mesh(bool observe_timeouts) {
    IP a = network_address(5, 2), b = network_address(5, 3);
    Json rules =
        Json::array({Json{{"protocol", "tcp"}, {"port", 8080}}, Json{{"protocol", "udp"}, {"port", 7070}}});
    ServicePolicy left("provider", rules), right("guest", rules);
    auto request = datagram(b, a, 6, 45000, 8080), response = datagram(a, b, 6, 8080, 45000, 18);
    check(!right.permit(response, false) && !left.permit(response, true), "unsolicited");
    check(!left.permit(datagram(b, a, 6, 45000, 8080, 16), false), "ack without SYN");
    check(!right.permit(datagram(b, a, 6, 45000, 80), true) && !right.permit(datagram(b, a, 1, 0, 0), true),
          "only granted ports");
    auto fragmented = request;
    fragmented[6] = 0x20;
    check(!left.permit(fragmented, false), "fragmented");
    check(right.permit(request, true) && left.permit(request, false) && left.permit(response, true) &&
              right.permit(response, false),
          "handshake");
    check(!right.permit(datagram(a, b, 6, 8080, 45001, 18), false), "wrong tuple");
    check(right.permit(datagram(a, b, 6, 8080, 45000, 4), false) && !right.permit(response, false),
          "reset");
    check(!right.permit(datagram(b, a, 17, 4010, 8080), true) &&
              right.permit(datagram(b, a, 17, 4010, 7070), true),
          "protocol scoped");
    check(!right.permit(datagram(a, b, 17, 7070, 4020), false) &&
              right.permit(datagram(a, b, 17, 7070, 4010), false),
          "udp return");
    check(service_check(a, {127, 0, 0, 1}, 80) == "route", "diagnostic isolation");

    Queue to_host, to_guest, host_ip, guest_ip;
    auto h = Identity::create(), v = Identity::create();
    string provider(16, 'a'), guest(16, 'b'), sid(16, 'c');
    Tasks workers;
    IceOptions first_ice, second_ice;
#ifdef NL_DIRECT_LOOPBACK
    char port[8]{};
    const auto size = GetEnvironmentVariableA("NESTLINK_FIXTURE_PRIMARY", port, sizeof(port));
    check(size && size < sizeof(port) && nl::port(decimal(port)), "fixture STUN address");
    first_ice.policy = "b";
    second_ice.policy = "a";
    for (auto settings : {&first_ice, &second_ice}) {
        settings->recent = std::make_shared<RouteHistory>();
        settings->smart = true;
        settings->server = "127.0.0.1:" + string(port);
        settings->interfaces = network_interfaces();
    }
#endif
    Mesh host(
        h, provider, "home", first_ice, a, 5, [&](string data) { return to_guest.put(std::move(data)); },
        [&](string data) { host_ip.put(std::move(data)); }, &workers);
    Mesh visitor(
        v, guest, "away", second_ice, b, 5, [&](string data) { return to_host.put(std::move(data)); },
        [&](string data) { guest_ip.put(std::move(data)); }, &workers);
    auto pair = [&] {
        auto first = host.invitation({{"id", guest},
                                      {"user", "away"},
                                      {"network", 5},
                                      {"sid", sid},
                                      {"role", "provider"},
                                      {"services", rules},
                                      {"ip", format_ip(b)},
                                      {"publicKey", v.public_key}});
        auto second = visitor.invitation({{"id", provider},
                                          {"user", "home"},
                                          {"network", 5},
                                          {"sid", sid},
                                          {"role", "guest"},
                                          {"services", rules},
                                          {"ip", format_ip(a)},
                                          {"publicKey", h.public_key}});
        first["peerNonce"] = second["nonce"];
        second["peerNonce"] = first["nonce"];
        check(host.begin(first) && visitor.begin(second) && !host.begin(first), "fresh challenges");
    };
    pair();
#ifdef NL_DIRECT_LOOPBACK
    char type[48]{};
    GetEnvironmentVariableA("NESTLINK_FIXTURE_MODE", type, sizeof(type));
    const string mode(type);
    const bool waiting = mode == "mesh-wait" || mode == "mesh-wait-recheck";
    auto reserve = [&](const string& context) {
        // Exercise the production arbitration code up to the plan exchange.
        // No other endpoint is contacted or supplied to this competing peer.
        auto contender = paired_udp::make_retry(workers, std::make_shared<paired_udp::DirectSession>(), h,
                                                v.public_key, context, provider, guest);
        check(contender->start(paired_udp::Retry::measure, first_ice, true, 1, 1), "schedule contender");
        return contender;
    };
    const auto queue_start = Clock::now();
    std::unique_ptr<paired_udp::Retry> contender;
    if (waiting)
        contender = reserve("network/first");
    bool interrupted = false;
    auto measuring = Clock::time_point{};
#endif
    check(visitor.destination(provider, 8080) == a && !visitor.destination(provider, 80) &&
              !host.destination(guest, 8080),
          "allowed checks");
    check(!visitor.send(datagram(a, b, 6, 100, 8080)) && !visitor.send(datagram(b, a, 17, 324, 80)),
          "address and port isolation");
    check(!visitor.send(request) && to_host.get().empty() && !host.send(response),
          "mesh packets never use signaling");
    string opaque;
    auto pump = [&] {
#ifdef NL_DIRECT_LOOPBACK
        if (waiting && contender && Clock::now() - queue_start >= 17s)
            contender.reset();
        if (mode == "mesh-preempt" && !interrupted && !first_ice.recent->survey.expired()) {
            if (measuring == Clock::time_point{})
                measuring = Clock::now();
            if (Clock::now() - measuring >= 400ms) {
                auto before = first_ice.recent->survey.lock();
                contender = reserve("call/foreground");
                check(before && before->stop.stop_requested(), "no priority for remote control");
                interrupted = true;
                contender.reset();
            }
        }
#endif
        host.tick();
        visitor.tick();
        for (auto data = to_host.get(); !data.empty(); data = to_host.get()) {
            check(signal_packet(data), "only marked signals");
            opaque = data;
            host.receive(data);
        }
        for (auto data = to_guest.get(); !data.empty(); data = to_guest.get())
            visitor.receive(data);
        std::this_thread::sleep_for(20ms);
    };
    auto deadline = Clock::now() + (first_ice.smart ? 35s : 12s);
#ifdef NL_DIRECT_LOOPBACK
    // Only this case forces a full extra measurement after round two ends.
    if (mode == "mesh-wait-recheck")
        deadline += 12s;
#endif
    while (Clock::now() < deadline &&
           (!host.status(guest).direct || !visitor.status(provider).direct ||
            !host.status(guest).reachable || !visitor.status(provider).reachable))
        pump();
    check(host.status(guest).reachable && visitor.status(provider).reachable, "authenticated round trip");
    check(host.status(guest).direct && visitor.status(provider).direct, "direct path");
#ifdef NL_DIRECT_LOOPBACK
    check(mode != "mesh-preempt" || interrupted, "mesh interruption did not occur");
    check(!waiting || Clock::now() - queue_start >= 17s, "concurrent allocation");
    check(first_ice.recent->prefer(guest + "/" + v.public_key, first_ice) &&
              second_ice.recent->prefer(provider + "/" + h.public_key, second_ice),
          "mesh must learn its selected enhanced path");
#endif
    check(visitor.send(request), "direct request");
    string delivered;
    deadline = Clock::now() + 5s;
    while (Clock::now() < deadline && (delivered = host_ip.get()).empty())
        pump();
    check(delivered == request && host.send(response), "response flow");
    deadline = Clock::now() + 5s;
    while (Clock::now() < deadline && (delivered = guest_ip.get()).empty())
        pump();
    check(delivered == response && !opaque.empty(), "direct response");
    auto udp = datagram(b, a, 17, 5555, 7070);
    check(!host.observe_udp(guest, 7070) && !visitor.observe_udp(provider, 8080) &&
              visitor.observe_udp(provider, 7070),
          "UDP checks require a matching grant");
    check(visitor.status(provider).udp == UdpCheck::waiting, "not yet sent");
    check(visitor.send(udp) && visitor.status(provider).udp == UdpCheck::sent, "P2P UDP");
    deadline = Clock::now() + 5s;
    while (Clock::now() < deadline && (delivered = host_ip.get()).empty())
        std::this_thread::sleep_for(10ms);
    check(delivered == udp, "direct delivery without relay");
    check(!host.send(datagram(a, b, 17, 7070, 5556)), "wrong UDP destination");
    check(visitor.status(provider).udp == UdpCheck::sent, "no false positive");
    check(host.send(datagram(a, b, 17, 7070, 5555)), "UDP response");
    deadline = Clock::now() + 5s;
    while (visitor.status(provider).udp != UdpCheck::received && Clock::now() < deadline)
        pump();
    check(visitor.status(provider).udp == UdpCheck::received, "confirmed application reply");
    if (observe_timeouts) {
        const auto reply = datagram(a, b, 17, 7070, 5555);
        deadline = Clock::now() + 5s;
        while (Clock::now() < deadline && (delivered = guest_ip.get()).empty())
            pump();
        check(delivered == reply, "receive initial response");
        // A healthy peer can have an inactive client or an application that never responds.
        // Use the production observation clock and keep the encrypted connection active.
        for (auto expected : {UdpCheck::no_request, UdpCheck::no_reply}) {
            auto began = Clock::now();
            check(visitor.observe_udp(provider, 7070), "begin timed observation");
            if (expected == UdpCheck::no_reply)
                check(visitor.send(udp), "UDP without response");
            while (Clock::now() - began < 17s && visitor.status(provider).udp != expected)
                pump();
            auto observed = visitor.status(provider);
            check(observed.reachable && observed.udp == expected && Clock::now() - began >= 15s,
                  "incorrect UDP wait result");
            if (expected == UdpCheck::no_reply) {
                check(host_ip.get() == udp, "missing actual UDP request");
                check(host.send(reply), "late UDP response");
                deadline = Clock::now() + 5s;
                while (Clock::now() < deadline && (delivered = guest_ip.get()).empty())
                    pump();
                check(delivered == reply && visitor.status(provider).udp == UdpCheck::no_reply,
                      "late reply missing or changed old result");
            }
        }
        std::cout << "PASS: real-time UDP observation distinguished inactivity and missing reply\n";
    }
    host.remove(sid);
    visitor.remove(sid);
    check(!host.receive(opaque) && !visitor.send(request) && !visitor.destination(provider, 8080),
          "revoked");
    pair();
    host.receive(opaque);
    check(host_ip.get().empty(), "no old session replay");
    visitor.stop();
    host.stop();
}
} // namespace

int main(int argc, char** argv) {
    bool timed = argc == 2 && string_view(argv[1]) == "--timeouts";
    bool relay = false;
#ifdef NL_DIRECT_LOOPBACK
    relay = argc == 2 && string_view(argv[1]) == "--relay";
#endif
    if (argc != 1 && !timed && !relay)
        return 2;
    WSADATA w{};
    if (WSAStartup(MAKEWORD(2, 2), &w))
        return 1;
    try {
#ifdef NL_DIRECT_LOOPBACK
        if (relay)
            check_relay();
        else
#endif
        {
            check_mesh(timed);
            std::cout << "PASS: signal-only setup, direct IP packets, diagnostics, per-service flows and "
                         "revocation\n";
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    WSACleanup();
}
