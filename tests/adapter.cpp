// Only run on a disposable elevated Windows runner with no existing NestLink adapter.
#include "network.hpp"
#include <iostream>
#include <iphlpapi.h>

using namespace nl;
using namespace nl::win;

namespace {
constexpr IP mine{100, 110, 219, 2}, other{100, 110, 219, 3};

bool present() {
    NET_LUID id{};
    return ConvertInterfaceAliasToLuid(L"NestLink", &id) == NO_ERROR;
}

void run_test() {
    check(elevated() && !present(), "Use an isolated administrator runner");
    Adapter card(1, mine);
    std::promise<string> result;
    auto ready = result.get_future();
    std::atomic<bool> done{};
    std::jthread worker([&] {
        card.run([&](Json event) {
            auto ok = str(event, "op") == "adapter_ready";
            if (!done.exchange(true))
                result.set_value(ok ? "ready" : str(event, "code"));
            else if (!ok)
                std::cerr << "adapter stopped: " << str(event, "code") << "\n";
        });
    });

    struct Cleanup {
        Adapter& card;

        ~Cleanup() { card.stop(); }
    } stop{card};

    check(ready.wait_for(50s) == std::future_status::ready, "adapter timeout");
    auto outcome = ready.get();
    check(outcome == "ready", outcome.c_str());
    check(present(), "adapter missing");
    // Route a real UDP request through Wintun. Echo it as the other endpoint.
    // Swapping both endpoint tuples preserves IP and UDP checksums.
    card.bind([&](string packet) {
        IP dst{};
        if (!nl::packet(packet, mine, true, &dst) || dst != other || packet[9] != 17 ||
            packet.size() < 28 || string_view(packet).substr(28) != "NestLink test")
            return;
        for (int i = 0; i < 4; ++i)
            std::swap(packet[12 + i], packet[16 + i]);
        std::swap(packet[20], packet[22]);
        std::swap(packet[21], packet[23]);
        card.feed(std::move(packet));
    });
    auto s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    check(s != INVALID_SOCKET, "UDP socket");
    sockaddr_in src{}, target{};
    src.sin_family = target.sin_family = AF_INET;
    memcpy(&src.sin_addr, mine.data(), 4);
    memcpy(&target.sin_addr, other.data(), 4);
    target.sin_port = htons(47123);
    bool bound = false;
    for (int i = 0; i < 30 && !bound; i++) {
        bound = bind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src)) == 0;
        if (!bound)
            std::this_thread::sleep_for(100ms);
    }
    check(bound, "local address");
    DWORD timeout = 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    char response[100]{};
    bool ok = false;
    for (int i = 0; i < 5 && !ok; ++i) {
        int n = sendto(s, "NestLink test", 13, 0, reinterpret_cast<sockaddr*>(&target), sizeof(target));
        if (n == 13 && recv(s, response, sizeof(response), 0) == 13)
            ok = string_view(response, 13) == "NestLink test";
        else
            std::cerr << "UDP error " << WSAGetLastError() << "\n";
    }
    closesocket(s);
    check(ok, "UDP not echoed");
    card.stop();
    worker.join();
    for (int i = 0; i < 100 && present(); ++i)
        std::this_thread::sleep_for(100ms);
    check(!present(), "adapter remains after exit");
    std::cout << "PASS: Wintun, /24, UDP echo with simulated peer, adapter removal\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    if (argc == 5 && wstring_view(argv[1]) == L"--adapter")
        return adapter_main(argv[2], argv[3], argv[4]);
    if (argc != 2 || wstring_view(argv[1]) != L"--isolated")
        return 2;
    try {
        run_test();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    WSACleanup();
    return 0;
}
