
#include "channel.hpp"
#include <iostream>
#include <rtc/rtc.h>

using namespace nl;
using namespace nl::win;

int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    try {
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
        one.configure({}, true);
        for (int i = 0; i < 5; ++i)
            pump();
        check(!one.direct() && !two.direct() && number(one.diagnostics(), "round") == 0,
              "unavailable pinned interface fails closed");
        two.configure({}, true);
        wait_paths(true);
        int round = number(one.diagnostics(), "round");
        two.configure(disabled, true);
        wait_paths(false);
        two.configure({}, true);
        wait_paths(true);
        check(number(one.diagnostics(), "round") > round, "new credentials on restart");
        one.configure(missing, true);
        wait_paths(false);
        check(str(one.diagnostics(), "reason") == "interface", "pinned adapter lost");
        one.configure({}, true);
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
