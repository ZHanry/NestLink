
#include "channel.hpp"
#include <iostream>
#include <rtc/rtc.h>

using namespace nl;
using namespace nl::win;

// Optional, two endpoints in one process. Only mapped candidates cross the
// delayed signaling fixture. No desktop, accounts, user input or relayed data.
static void mapped_link(const string& server, string_view mode) {
    const bool wan = mode != "--crossing";
    const auto host = server.substr(0, server.find(':'));
    check(stun_endpoint(server) && (wan ? public_stun_ip(host) : host == "127.0.0.1"),
          "expected an explicit STUN endpoint");
    IceOptions left, right;
    left.dns = right.dns = "literal";
    left.server = right.server = server;
    if (wan) {
        auto cards = network_interfaces();
        auto nic = std::find_if(cards.begin(), cards.end(), [](const auto& c) {
            return c.physical() && c.index && !c.address.empty();
        });
        check(nic != cards.end(), "missing physical IPv4");
        if (mode == "--wan-auto") {
            left.policy = right.policy = "auto";
            left.interfaces = cards;
        } else {
            left.policy = nic->id;
            left.interfaces.push_back(*nic);
            left.interfaces.front().ipv6.clear();
        }
        right.interfaces = std::move(cards);
    } else {
        left.policy = "loop";
        left.interfaces = {{"loop", "127.0.0.1", "ethernet", "", L"Fixture", 8}};
        left.interfaces[0].index = 1;
        right = left;
    }
    const auto a = Identity::create(), b = Identity::create();
    const string me(16, 'a'), peer(16, 'b'), context = "call/fixture/mapped";
    Cipher from_a(b, a.public_key, context, peer, me), from_b(a, b.public_key, context, me, peer);
    using Packet = std::pair<Clock::time_point, string>;
    std::deque<Packet> to_a, to_b;
    std::atomic<int> arrived{};
    auto forward = [&](std::deque<Packet>& queue, Cipher& inspect, string data) {
        check(data.starts_with("S2"), "unexpected signaling");
        auto plain = inspect.open(string_view(data).substr(2));
        check(plain && plain->starts_with('S'), "business data on signaling");
        auto j = parse(string_view(*plain).substr(1));
        if (str(j, "op") == "candidate" && str(j, "candidate").find(" typ srflx") == string::npos)
            return true;
        check(str(j, "sdp").find("a=candidate:") == string::npos, "embedded candidate");
        queue.emplace_back(Clock::now() + 160ms, std::move(data));
        return true;
    };
    Channel first(
        a, b.public_key, context, me, peer,
        [&](string data) { return forward(to_b, from_a, std::move(data)); },
        [&](string data) {
            if (data == "Jreply")
                ++arrived;
        });
    Channel second(
        b, a.public_key, context, peer, me,
        [&](string data) { return forward(to_a, from_b, std::move(data)); },
        [&](string data) {
            if (data == "Jprobe")
                ++arrived;
        });
    auto drain = [](Channel& channel, auto& queue, auto& next) {
        if (Clock::now() < next)
            return;
        while (!queue.empty() && queue.front().first <= Clock::now()) {
            channel.receive(queue.front().second);
            queue.pop_front();
        }
        channel.tick();
        next = Clock::now() + std::chrono::milliseconds(channel.poll_ms());
    };
    first.begin(true, left);
    second.begin(false, right);
    const auto end = Clock::now() + 78s;
    bool sent = false;
    int last = 0;
    auto show = [](const Json& info) {
        if (!info.contains("paths") || info.at("paths").empty())
            return;
        for (const auto& r : info.at("paths")) {
            std::cout << str(info, "stage") << " round=" << number(info, "round")
                      << " path=" << number(r, "slot") << " pinned=" << flag(r, "pinned");
            for (auto key : {"mapping", "sent", "toMapped", "datagrams", "otherPort", "requests",
                             "responses", "sameExit"})
                std::cout << " " << key << "=" << number(r, key);
            std::cout << " aligned=" << flag(r, "aligned") << " selected=" << flag(r, "selected")
                      << std::endl;
        }
    };
    // Independent Win32-style timer phases. A shared fast test loop masks skew.
    auto tick_a = Clock::now(), tick_b = tick_a + 37ms;
    while (Clock::now() < end && arrived < 2) {
        drain(first, to_a, tick_a);
        drain(second, to_b, tick_b);
        if (first.phase() == "retry" && last != number(first.diagnostics(), "round")) {
            last = number(first.diagnostics(), "round");
            show(first.diagnostics());
            show(second.diagnostics());
        }
        if (first.phase() == "failed" && second.phase() == "failed")
            break;
        if (!sent && first.direct() && second.direct()) {
            check(first.send("Jprobe") && second.send("Jreply"), "direct test payload");
            sent = true;
        }
        std::this_thread::sleep_until(std::min(tick_a, tick_b));
    }
    show(first.diagnostics());
    show(second.diagnostics());
    check(arrived == 2 && first.direct() && second.direct(), "no two-way mapped path");
    for (auto stats : {first.diagnostics(), second.diagnostics()}) {
        const auto& paths = stats.at("paths");
        auto selected = std::find_if(paths.begin(), paths.end(),
                                     [](const Json& path) { return flag(path, "selected"); });
        check(selected != paths.end(), "missing selected path");
        const auto& r = *selected;
        check(flag(r, "nominated") && flag(r, "selected") && flag(r, "open") &&
                  number(r, "succeeded") > 0 && number(r, "toMapped") > 0 &&
                  str(stats, "pairRemote") != "host",
              "unconfirmed mapped pair");
        if (!wan)
            check(number(stats, "round") == 3 && flag(r, "aligned"),
                  "expected a coordinated third attempt");
    }
    std::cout << "PASS: mapped-only ICE, two nominated pairs and bidirectional authenticated traffic"
              << std::endl;
}

int main(int argc, char** argv) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    try {
        const string_view mode = argc >= 2 ? argv[1] : "";
        if (argc == 3 && (mode == "--crossing" || mode == "--wan" || mode == "--wan-auto")) {
            mapped_link(argv[2], mode);
            rtcCleanup();
            WSACleanup();
            return 0;
        }
        {
            // The OS must reject a vanished interface. A bound socket may not
            // silently use the default route when IP_UNICAST_IF fails.
            rtcConfiguration config{};
            config.disableAutoNegotiation = true;
            config.bindAddress = "127.0.0.1";
            config.bindInterface = 0xffffffffu;
            int pc = rtcCreatePeerConnection(&config);
            int dc = pc < 0 ? -1 : rtcCreateDataChannel(pc, "unavailable");
            check(dc >= 0, "create path for invalid interface");
            auto error = rtcSetLocalDescription(pc, "offer");
            rtcDeleteDataChannel(dc);
            rtcDeletePeerConnection(pc);
            check(error < 0, "unavailable egress index must fail closed");
        }
        IceOptions automatic;
        automatic.policy = "auto";
        automatic.interfaces = {{"w", "192.168.10.2", "wifi", "", L"WLAN", 24},
                                {"tun", "198.18.0.1", "tun", "", L"TUN", 30},
                                {"e", "10.10.0.2", "ethernet", "", L"LAN", 24},
                                {"third", "10.11.0.2", "ethernet", "", L"LAN 2", 24}};
        automatic.server = "stun.example.com:28748";
        automatic.hint = "8.8.8.8";
        automatic.dns = "fake";
        check(stun_resolution("198.19.1.7:3478") == "fake" &&
                  stun_resolution("127.0.0.1:3478") == "literal",
              "numeric STUN diagnosis");
        automatic.interfaces.insert(automatic.interfaces.begin() + 1,
                                    {"same", "192.168.10.2", "wifi", "", L"duplicate", 24});
        auto paths = automatic.paths();
        check(paths.size() == 3 && paths[0].stun == "stun:8.8.8.8:28748" && paths[1].bind == "10.10.0.2" &&
                  paths[2].bind.empty() && paths[2].stun == "stun:8.8.8.8:28748" &&
                  automatic.paths(2)[0].bind == "10.11.0.2",
              "physical route opt-in, limit and rotation");
        check(automatic.on_lan("192.168.10.2", "192.168.10.222") &&
                  !automatic.on_lan("192.168.10.2", "192.168.11.5") &&
                  !automatic.on_lan("198.18.0.1", "198.18.0.2"),
              "LAN classification");
        automatic.policy = "system";
        check(automatic.paths().size() == 1 && automatic.paths()[0].bind.empty() &&
                  automatic.paths()[0].stun == "stun:8.8.8.8:28748",
              "system policy");
        automatic.policy = "tun";
        check(automatic.paths().size() == 1 && automatic.paths()[0].bind == "198.18.0.1" &&
                  automatic.paths()[0].stun == "stun:8.8.8.8:28748",
              "pinned virtual route");
        automatic.policy = "w";
        automatic.hint = "127.0.0.1";
        check(automatic.paths().size() == 1 && automatic.paths()[0].stun.empty(), "no synthetic STUN");
        IceOptions disabled, missing;
        disabled.policy = "missing";
        missing.policy = "unavailable";
        check(disabled.paths().empty() && missing.paths().empty(), "no implicit alternatives");
        IceOptions dual;
        dual.policy = "auto";
        dual.server = automatic.server;
        dual.hint = "8.8.8.8";
        dual.interfaces = {{"eth", "10.0.0.4", "ethernet", "", L"Test", 24, 0, "2001:db8:1::5", 64}};
        auto both = dual.paths();
        check(both.size() == 3 && both[0].family() == 4 && both[1].family() == 6 && both[1].stun.empty() &&
                  both[2].family() == 0 && !both[2].stun.empty(),
              "bounded IPv4, IPv6 and system routes");
        check(dual.on_lan("2001:db8:1::5", "2001:db8:1::7") &&
                  !dual.on_lan("2001:db8:1::5", "2001:db8:2::7") &&
                  dual.interface_kind("2001:db8:1:0:0:0:0:5") == "ethernet" &&
                  global_ipv6("2001:db8:1::5") && !global_ipv6("fe80::2") && !global_ipv6("fd00::2") &&
                  !global_ipv6("::ffff:192.168.1.1") && !global_ipv6("::1"),
              "IPv6 canonical binding and prefix");
        auto refreshed = dual;
        auto saved = refreshed.interfaces;
        saved.front().index = 12;
        refreshed.interfaces = saved;
        auto churn = saved;
        churn[0].metric++;
        churn[0].name = L"renamed";
        churn.push_back({"tun", "198.18.0.1", "tun", "", L"TUN", 30});
        churn.push_back({"vm", "172.22.0.1", "virtual", "", L"Virtual", 16});
        std::reverse(churn.begin(), churn.end());
        check(!refreshed.refresh(churn, 12, 12) && !refreshed.refresh(saved, 12, 12),
              "irrelevant changes do not reset checks");
        check(refreshed.refresh(saved, 12, 14), "system route change is relevant");
        refreshed.policy = "eth";
        check(!refreshed.refresh(churn, 14, 12), "a pinned path ignores other routes");
        saved[0].address = "10.0.0.8";
        check(refreshed.refresh(saved, 12, 12) && refreshed.refresh({}, 12, 12) &&
                  refreshed.refresh(saved, 12, 12),
              "pinned address changed, removed and restored");
        check(dual.single_family() == 0, "dual-stack default");
        auto v4only = dual;
        v4only.interfaces.front().ipv6.clear();
        check(v4only.single_family() == 4, "IPv4-only system route");
        auto v6only = dual;
        v6only.interfaces.front().address.clear();
        check(v6only.single_family() == 6, "IPv6-only system route");
        for (unsigned round = 0; round < 3; ++round) {
            auto route = answer_path(both, 1, round, v4only.single_family());
            check(route && route->family() != 6, "unbound IPv4-only offer skips IPv6-only answer");
        }
        check(!answer_path(v4only.paths(), 1, 0, 6) && !answer_path(v6only.paths(), 0, 0, 4) &&
                  dual.paths(0, 4).size() == 2 && dual.paths(0, 6).size() == 2,
              "skip incompatible single-stack offers and answers");
        dual.policy = "eth";
        check(dual.paths().size() == 2 && !answer_path({both[0]}, 0, 0, 6) &&
                  !answer_path({both[1]}, 0, 0, 4) && !answer_path(both, 0, 0, 5),
              "no cross-family pinned path");
        for (auto offers : {std::vector<IcePath>{both[0]}, std::vector<IcePath>{both[1], both[0]}, both,
                            std::vector<IcePath>{both[2], both[0], both[1]}}) {
            for (auto answers : {std::vector<IcePath>{both[0]}, std::vector<IcePath>{both[1]},
                                 std::vector<IcePath>{both[0], both[1]}, both}) {
                for (unsigned i = 0; i < offers.size(); ++i) {
                    std::set<string> possible, covered;
                    for (auto& answer : answers)
                        if (answer.accepts(offers[i].family()))
                            possible.insert(answer.bind);
                    for (int attempt = 0; attempt < 3; ++attempt)
                        if (auto found = answer_path(answers, i, attempt, offers[i].family()))
                            covered.insert(found->bind);
                    check(covered == possible, "each compatible bind pair within three rounds");
                }
            }
        }
        // Test-only P-256 fixture generated using Python cryptography. AES-GCM IV is
        // uint96be(1), context "test", ids b... -> a... as documented in secure.cpp.
        auto fixture =
            Identity::restore("45434b3220000000bd4f269cd2a45df25bf657c24c7dbff69ddcf4f615966f155560ee4c8273"
                              "76e3e9641f5c85cf98cdb6dd864a6f128f28a2bd9f1c7e28d3fdd7a0cba1fac399f0d0198e92"
                              "0a4953c7c1dac721885aa7aae39f1d9301104a503eba624c9eb56485");
        Cipher interop(fixture,
                       "04eaa24cd00c75b564d9b5687159948e32daa2acd96a2502fd56019e133f7d647ae4f26e83045f79c89"
                       "05b87863bd503fb3d07c48a9fdce3298343ad0ae368c266",
                       "test", string(16, 'a'), string(16, 'b'));
        const char message[] =
            "\x00\x00\x00\x00\x00\x00\x00\x01\x72\x6d\x5b\x55\x6f\x1e\x56\xed\x6a\xdc\x3b\x25\xb2\x5a\xe9"
            "\x6b\x58\x07\xc4\x9e\x10\xe1\xcb\xf2\xb1\x12\x14\x2f\xbe\xce\x6f\x2f\x3c";
        check(interop.open(string_view(message, sizeof(message) - 1)) == R"(J{"kind":"hello"})",
              "WebCrypto interop");
        auto a = Identity::create(), b = Identity::create();
        string alice(16, 'a'), bob(16, 'b'), context = "call/1234/test/salt";
        std::deque<string> left, right;
        std::atomic<int> received{};
        string payload = "F" + string(460000, 'x');
        string reply = "J{\"kind\":\"test\"}";
        Channel one(
            a, b.public_key, context, alice, bob,
            [&](string data) {
                right.push_back(std::move(data));
                return true;
            },
            [&](string data) {
                if (data == reply)
                    received++;
            });
        Channel two(
            b, a.public_key, context, bob, alice,
            [&](string data) {
                left.push_back(std::move(data));
                return true;
            },
            [&](string data) {
                if (data == payload)
                    received++;
            });
        check(!one.send(payload) && !one.tell({{"kind", "hello"}}) && right.empty(),
              "no application data during setup");
        {
            auto test = context + "/isolation";
            Cipher sender(a, b.public_key, test, alice, bob);
            Channel receiver(
                b, a.public_key, test, bob, alice, [](string) { return false; },
                [&](string) { ++received; });
            receiver.receive("S2" + sender.seal(reply));
            receiver.receive("S2" + sender.seal("I" + string(512, 'x')));
            check(received == 0, "authenticated data disguised as signaling");
        }
        one.begin(true, disabled);
        two.begin(false, missing);
        auto pump = [&] {
            one.tick();
            two.tick();
            while (!left.empty()) {
                one.receive(left.front());
                left.pop_front();
            }
            while (!right.empty()) {
                two.receive(right.front());
                right.pop_front();
            }
            std::this_thread::sleep_for(20ms);
        };
        auto wait_paths = [&](bool active) {
            auto until = Clock::now() + 12s;
            do {
                pump();
                if (active ? (one.direct() && two.direct())
                           : (one.phase() == "disabled" && two.phase() == "disabled" && !one.direct() &&
                              !two.direct()))
                    return;
            } while (Clock::now() < until);
            throw Failure("dynamic route policy");
        };
        wait_paths(false);
        check(number(one.diagnostics(), "round") == 0 && number(two.diagnostics(), "round") == 0,
              "no attempts before a permitted adapter is available");
        IceOptions test4, test6;
        test4.policy = test6.policy = "loopback";
        test4.interfaces = {{"loopback", "127.0.0.1", "ethernet", "", L"Fixture", 8}};
        test6.interfaces = {{"loopback", "", "ethernet", "", L"Fixture", 0, 0, "::1", 128}};
        test4.interfaces[0].index = test4.interfaces[0].index6 = test6.interfaces[0].index6 =
            1; // Windows loopback
        for (int family : {4, 6}) {
            auto host = test4;
            if (family == 6)
                host.interfaces[0].ipv6 = "::1";
            one.configure(host, IceChange::restart);
            two.configure(family == 4 ? test4 : test6, IceChange::restart);
            wait_paths(true);
            for (auto stats : {one.diagnostics(), two.diagnostics()}) {
                check(number(stats, "family") == family && stats.dump().find("127.0.0.1") == string::npos &&
                          stats.dump().find("::1") == string::npos,
                      "selected family, redacted diagnostics");
                bool selected = false;
                for (const auto& route : stats.at("paths")) {
                    if (!flag(route, "selected"))
                        continue;
                    selected = true;
                    check(number(route, "ice") == RTC_ICE_COMPLETED && flag(route, "bound") &&
                              flag(route, "pinned") && number(route, "socketMatch") == 1 &&
                              number(route, "sent") == number(route, "checks") &&
                              number(route, "datagrams") > 0 && number(route, "firstMs") >= 0 &&
                              number(route, "lastMs") >= number(route, "firstMs") &&
                              number(route, "family") == family &&
                              number(route, family == 4 ? "local4" : "local6") > 0 &&
                              number(route, family == 4 ? "remote4" : "remote6") > 0 &&
                              number(route, "checks") > 0 && number(route, "requests") > 0 &&
                              number(route, "responses") > 0 && number(route, "succeeded") > 0,
                          "verified bidirectional native checks");
                }
                check(selected, "selected bound route");
            }
            auto round_before_change = number(one.diagnostics(), "round");
            auto updated = host;
            updated.interfaces[0].name = L"Other";
            if (family == 4)
                updated.interfaces[0].ipv6 = "2001:db8::3";
            else
                updated.interfaces[0].address.clear();
            one.configure(updated, IceChange::network);
            pump();
            check(one.direct() && two.direct() && number(one.diagnostics(), "round") == round_before_change,
                  "changing the other family does not interrupt a selected socket");
            check(one.send(payload) && two.send(reply), "bound traffic");
            auto before = Clock::now() + 4s;
            while (received < 2 && Clock::now() < before)
                pump();
            check(received == 2, "both bound endpoints received data");
            received = 0;
            std::cout << "PASS: bound IPv" << family
                      << " selected on both peers, authenticated checks and data\n";
            one.configure(missing, IceChange::restart);
            two.configure(disabled, IceChange::restart);
            wait_paths(false);
        }
        if (argc == 2 && string_view(argv[1]) == "--self") {
            // Both endpoints use this machine's own local IPv4 address. No
            // remote STUN, default route, DNS or firewall changes required.
            auto cards = network_interfaces();
            auto it = std::find_if(cards.begin(), cards.end(), [](const auto& card) {
                return card.physical() && card.index && !card.address.empty();
            });
            check(it != cards.end(), "local hardware IPv4 required");
            IceOptions hardware;
            hardware.policy = it->id;
            hardware.interfaces.push_back(*it);
            hardware.interfaces[0].ipv6.clear();
            one.configure(hardware, IceChange::restart);
            two.configure(hardware, IceChange::restart);
            wait_paths(true);
            for (auto info : {one.diagnostics(), two.diagnostics()}) {
                const auto& path = info.at("paths").at(0);
                check(flag(path, "pinned") && flag(path, "bound") && flag(path, "nearby") &&
                          flag(path, "nominated") && flag(path, "selected") && flag(path, "open") &&
                          number(path, "socketMatch") == 1 && number(path, "sent") > 0 &&
                          number(path, "datagrams") > 0 && number(path, "succeeded") > 0 &&
                          info.dump().find(it->address) == string::npos,
                      "adapter / port / authenticated checks on a local hardware address");
            }
            check(one.send(payload) && two.send(reply), "local adapter data");
            auto until = Clock::now() + 5s;
            while (received < 2 && Clock::now() < until)
                pump();
            check(received == 2, "local adapter data received");
            received = 0;
            std::cout << "PASS: both peers on the same local " << it->kind
                      << " IPv4 address, verified egress index, nominated, data both ways\n";
            one.configure(missing, IceChange::restart);
            two.configure(disabled, IceChange::restart);
            wait_paths(false);
        }
        auto paused_round = number(one.diagnostics(), "round");
        one.configure({}, IceChange::restart);
        for (int i = 0; i < 5; ++i)
            pump();
        check(!one.direct() && !two.direct() && number(one.diagnostics(), "round") == paused_round,
              "unavailable pinned interface fails closed");
        two.configure({}, IceChange::restart);
        wait_paths(true);
        int round = number(one.diagnostics(), "round");
        two.configure(disabled, IceChange::restart);
        wait_paths(false);
        two.configure({}, IceChange::restart);
        wait_paths(true);
        check(number(one.diagnostics(), "round") > round, "new credentials on restart");
        one.configure(missing, IceChange::restart);
        wait_paths(false);
        check(str(one.diagnostics(), "reason") == "interface", "pinned adapter lost");
        one.configure({}, IceChange::restart);
        auto until = Clock::now() + 12s;
        while (Clock::now() < until && (!one.direct() || !two.direct()))
            pump();
        check(one.direct() && two.direct(), "WebRTC candidate negotiation");
        for (auto stats : {one.diagnostics(), two.diagnostics()}) {
            check(!str(stats, "pairLocal").empty() && !str(stats, "pairRemote").empty() &&
                      flag(stats.at("paths")[0], "open") && flag(stats.at("paths")[0], "nominated"),
                  "confirmed candidate pair");
        }
        pump();
        check(!one.peer_info().empty() && !two.peer_info().empty() && !one.peer_info().contains("info") &&
                  !two.peer_info().contains("info"),
              "bounded status in both directions");
        check(one.send(payload) && two.send(reply) && left.empty() && right.empty(),
              "direct bypasses relay");
        until = Clock::now() + 6s;
        while (Clock::now() < until && received != 2)
            pump();
        check(received == 2, "direct reassembly");
        two.stop();
        until = Clock::now() + 9s;
        while (Clock::now() < until && one.direct())
            pump();
        auto signals = right.size();
        check(!one.direct() && !one.send(payload) && !one.send(reply) && right.size() == signals,
              "no application data on loss");
        one.stop();
        check(!one.send(payload), "stop");
        std::cout << "PASS: signaling isolation, selected pairs, direct frames and fail-closed loss\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    rtcCleanup();
    WSACleanup();
}
