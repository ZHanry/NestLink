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
};

string datagram(IP source, IP dest, int type, int from, int to, int flags = 2) {
    string payload(1300, 'z');
    string bytes(type == 6 ? 40 : 28, 0);
    bytes += payload;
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
    if (argc != 1 && !timed)
        return 2;
    WSADATA w{};
    if (WSAStartup(MAKEWORD(2, 2), &w))
        return 1;
    try {
        check_mesh(timed);
        std::cout << "PASS: signal-only setup, direct IP packets, diagnostics, per-service flows and "
                     "revocation\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    WSACleanup();
}
