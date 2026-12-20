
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
        check(one.send(payload) && right.size() == 1 && right.front().find(string(30, 'x')) == string::npos,
              "encrypted relay");
        two.receive(right.front());
        two.receive(right.front());
        right.clear();
        check(received == 1, "replay window");
        one.begin(true, "");
        two.begin(false, "");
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
        auto until = Clock::now() + 12s;
        while (Clock::now() < until && (!one.direct() || !two.direct()))
            pump();
        check(one.direct() && two.direct(), "WebRTC candidate negotiation");
        check(one.send(payload) && two.send(reply) && left.empty() && right.empty(),
              "direct bypasses relay");
        until = Clock::now() + 6s;
        while (Clock::now() < until && received != 3)
            pump();
        check(received == 3, "direct reassembly");
        two.stop();
        until = Clock::now() + 9s;
        while (Clock::now() < until && one.direct())
            pump();
        check(!one.direct() && one.send(payload) && right.size() == 1, "automatic relay fallback");
        one.stop();
        check(!one.send(payload), "stop");
        std::cout << "PASS: authenticated relay, duplicate rejection, ICE P2P, large frames and automatic "
                     "fallback\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    rtcCleanup();
    WSACleanup();
}
