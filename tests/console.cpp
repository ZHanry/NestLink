#include "console.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;

int main() {
    try {
        for (auto state : {Station::normal, Station::locked, Station::offline})
            for (int mask = 0; mask < 16; ++mask)
                check(can_open_console(mask & 1, mask & 2, mask & 4, mask & 8, state) ==
                          (state == Station::locked && mask == 13),
                      "console policy");
        check(station(0) == Station::offline && station(MAXDWORD) == Station::offline, "session 0");
        check(console_size(1280, 720) && console_size(720, 1280) && !console_size(1279, 720) &&
                  !console_size(-2, 4) && !console_size(2, INT_MAX),
              "pixel bounds");
        // Exercise real local message boundaries, including a payload larger than
        // the pipe buffer. The bytes here are synthetic and unrelated to a screen.
        auto nonce = random_name();
        Pipe server;
        server.create(nonce, L"D:P(A;;GA;;;SY)(A;;GA;;;OW)");
        auto peer = std::async(std::launch::async, [&] {
            Pipe client;
            client.connect(nonce);
            check(client.receive(nullptr, 3000) == "test", "read");
            check(client.send("pixels") && client.send(string(1280 * 720 * 4, 42)), "send");
        });
        check(server.accept(nullptr, 3000), "connect");
        ULONG pid{};
        check(GetNamedPipeClientProcessId(server.pipe.value, &pid) && pid == GetCurrentProcessId() &&
                  same_program(pid),
              "pipe peer");
        check(server.send("test") && server.receive(nullptr, 3000) == "pixels", "reply");
        std::vector<unsigned char> pixels(1280 * 720 * 4);
        server.receive_pixels(pixels, nullptr);
        peer.get();
        check(std::all_of(pixels.begin(), pixels.end(), [](auto b) { return b == 42; }), "pixels");
        Handle stop(CreateEventW(nullptr, TRUE, TRUE, nullptr));
        Pipe stopped;
        stopped.create(random_name(), L"D:P(A;;GA;;;SY)(A;;GA;;;OW)");
        check(!stopped.accept(stop.value, 3000), "cancel accept");
        std::cout << "PASS: lock policy matrix, local IPC, pixel limits and cancellation\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << " (" << GetLastError() << ")\n";
        return 1;
    }
}
