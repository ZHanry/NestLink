#include "console.hpp"
#include "network.hpp"
#include "media.hpp"
#include <iostream>
#include <shlobj.h>

using namespace nl;
using namespace nl::win;

namespace {
bool hosted_runner() {
    auto matches = [](const wchar_t* name, wstring_view expected) {
        wchar_t value[64]{};
        return GetEnvironmentVariableW(name, value, 64) == expected.size() && value == expected;
    };
    return matches(L"GITHUB_ACTIONS", L"true") && matches(L"NESTLINK_RUNNER", L"github-hosted") &&
           matches(L"RUNNER_OS", L"Windows") && matches(L"GITHUB_EVENT_NAME", L"workflow_dispatch");
}

// Isolated CI only. Use the production broker and the same local capture path,
// without a network connection, account profile, simulated input or credentials.
int hosted_console(int argc, wchar_t** argv) {
    PWSTR root{};
    check(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &root)), "Program Files");
    const auto expected = wstring(root) + LR"(\NestLink-Console-Test\console_tests.exe)";
    CoTaskMemFree(root);
    check(!_wcsicmp(expected.c_str(), executable().c_str()), "isolated test directory");
    if (argc == 2 && wstring_view(argv[1]) == L"--service")
        return service_main();
    if (argc == 4 && wstring_view(argv[1]) == L"--console")
        return console_main(argv[2], argv[3]);
    check(argc == 2 && wstring_view(argv[1]) == L"--hosted-console" && hosted_runner() && elevated(),
          "manual disposable runner required");
    if (local_station() != Station::normal) {
        std::cout << "SKIP: runner has no unlocked interactive console\n";
        return 0;
    }
    check(accessible_desktop() && !login_desktop(), "user desktop boundary");
    check(service_setup(L"--install-service") == 0, "test service installation");

    struct Cleanup {
        ~Cleanup() { service_setup(L"--remove-service"); }
    } cleanup;

    auto permit = std::make_shared<ConsolePermit>();
    check(permit->alive(), "unlocked permit");
    std::cout << "PASS: signed-in Windows console and local authorization" << std::endl;
    if (!LockWorkStation()) {
        std::cout << "SKIP: hosted VM policy does not allow locking the session\n";
        return 0;
    }
    for (int i = 0; i < 100 && local_station() != Station::locked; ++i)
        Sleep(100);
    check(local_station() == Station::locked && permit->alive() && !accessible_desktop(),
          "Windows session lock");
    std::cout << "PASS: Windows reported a locked console, prior authorization preserved" << std::endl;
    // The runner is discarded in the locked state. Do not attempt an unlock.
    Com com;
    bool frame = false;
    for (int i = 0; i < 4 && permit->alive() && !frame; ++i) {
        Sleep(750);
        try {
            ConsoleView view(permit);
            Picture picture;
            check(view.capture(picture, 640, true, false) && console_size(picture.width, picture.height),
                  "frame size");
            bool varied = false;
            for (size_t n = 4; n < picture.bgra.size(); n += 4) {
                if (memcmp(picture.bgra.data(), picture.bgra.data() + n, 3)) {
                    varied = true;
                    break;
                }
            }
            if (varied) {
                VideoEncoder encoder(true);
                auto payload = encoder.encode(picture, 1, 0, true);
                auto video = VideoFrame::parse(payload);
                check(video && video->key, "console IDR");
                VideoDecoder decoder;
                auto decoded = decoder.decode(*video);
                frame = decoded.width == picture.width && decoded.height == picture.height;
                SecureZeroMemory(decoded.bgra.data(), decoded.bgra.size());
                SecureZeroMemory(payload.data(), payload.size());
            }
            SecureZeroMemory(picture.bgra.data(), picture.bgra.size());
            view.stop();
        } catch (const Failure& e) {
            std::cout << "Waiting for Windows sign-in UI (" << e.what() << ")\n";
        }
    }
    check(frame, "login screen unavailable on locked CI console");
    std::cout << "PASS: job-bound helper, non-uniform login frame and H.264 round trip, no input or saved "
                 "pixels\n";
    check(service_setup(L"--install-service") == 0 && !permit->alive(), "restart invalidates permit");
    bool issued = false;
    try {
        ConsolePermit denied;
        issued = denied.alive();
    } catch (const Failure&) {
        // A fresh permit requires an unlocked, logged-in desktop.
    }
    check(!issued && local_station() == Station::locked, "re-armed while locked");
    std::cout << "PASS: prior pipe invalid, fresh authorization denied while locked\n";
    check(permit->approval && permit->approval->valid(), "original approval missing");
    auto forged = std::make_shared<ConsoleApproval>();
    forged->event = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    forged->name = permit->approval->name;
    forged->name.back() = forged->name.back() == '0' ? '1' : '0';
    Sleep(500);
    try {
        ConsolePermit invalid(forged);
        issued = invalid.alive();
    } catch (const Failure&) {
    }
    check(!issued, "unknown approval accepted");
    Sleep(500);
    auto resumed = std::make_shared<ConsolePermit>(permit->approval);
    check(resumed->alive() && resumed->approval == permit->approval, "same-session reconnect");
    {
        ConsoleView view(resumed);
        Picture picture;
        check(view.capture(picture, 640, true, false), "resumed login frame");
        SecureZeroMemory(picture.bgra.data(), picture.bgra.size());
        view.stop();
    }
    std::cout
        << "PASS: same-process, same-logon approval survives service restart, resumed frame, no input\n";
    return 0;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc > 1)
            return hosted_console(argc, argv);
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
