
#include "windows_logon.hpp"
#include <iostream>

namespace nl::win {
namespace {
struct Pair {
    SOCKET client{INVALID_SOCKET}, bridge{INVALID_SOCKET};

    Pair() {
        auto listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr{};
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_family = AF_INET;
        int length = sizeof(addr);
        check(listener != INVALID_SOCKET &&
                  bind(listener, reinterpret_cast<const sockaddr*>(&addr), length) == 0 &&
                  listen(listener, 1) == 0 &&
                  getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &length) == 0,
              "listen");
        client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        check(connect(client, reinterpret_cast<const sockaddr*>(&addr), length) == 0, "connect");
        bridge = accept(listener, nullptr, nullptr);
        closesocket(listener);
        check(bridge != INVALID_SOCKET, "accept");
        int timeout = 10000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
    }

    ~Pair() {
        closesocket(client);
        closesocket(bridge);
    }
};

bool exchange_bytes(SOCKET sender, SOCKET receiver, const string& payload) {
    auto work = std::async(std::launch::async, [&] {
        size_t offset = 0;
        while (offset < payload.size()) {
            int n = send(sender, payload.data() + offset, static_cast<int>(payload.size() - offset), 0);
            if (n <= 0)
                return false;
            offset += n;
        }
        return true;
    });
    string bytes(payload.size(), 0);
    size_t offset = 0;
    while (offset < bytes.size()) {
        int n = recv(receiver, bytes.data() + offset, static_cast<int>(bytes.size() - offset), 0);
        if (n <= 0)
            return false;
        offset += n;
    }
    return work.get() && bytes == payload;
}
} // namespace

struct LogonTest {
    static void check_progress(bool ok, const char* name) {
        std::cout << name << (ok ? " complete" : " failed") << std::endl;
    }

    static void run() {
        auto a = Identity::create(), b = Identity::create();
        auto alice = string(16, 'a'), bob = string(16, 'b'), id = string(16, 'd');
        std::shared_ptr<WindowsLogon> sender, receiver;
        std::shared_ptr<Channel> left, right;
        left = std::make_shared<Channel>(
            a, b.public_key, "call/test", alice, bob,
            [&](string packet) {
                right->receive(packet);
                return true;
            },
            [&](string data) { sender->receive(data); });
        right = std::make_shared<Channel>(
            b, a.public_key, "call/test", bob, alice,
            [&](string packet) {
                left->receive(packet);
                return true;
            },
            [&](string data) { receiver->receive(data); });
        Pair x, y;
        sender = std::make_shared<WindowsLogon>(left, id);
        receiver = std::make_shared<WindowsLogon>(right, id);
        sender->connected = x.bridge;
        receiver->connected = y.bridge;
        std::jthread first([&] { sender->pump(x.bridge); });
        std::jthread second([&] { receiver->pump(y.bridge); });
        sender->receive("D" + bob + "dignored");
        bool sent = exchange_bytes(x.client, y.client, string(1200300, 'x'));
        check_progress(sent, "outbound");
        bool back = exchange_bytes(y.client, x.client, string(600123, 'y'));
        check_progress(back, "return");
        sender->stop();
        receiver->stop();
        first.join();
        second.join();
        check(sent && back, "bounded duplex loopback");
        check(sender->stopped && receiver->stopped, "close");
    }
};
} // namespace nl::win

int main() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return 1;
    try {
        nl::win::LogonTest::run();
        std::cout << "PASS: encrypted bounded bidirectional stream, scope and shutdown\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    WSACleanup();
}
