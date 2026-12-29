#include "console.hpp"
#include "network.hpp"
#include "signin.hpp"
#include <functional>
#include <utility>
#include "hosted.hpp"
#include "settings.hpp"
#include "test_profile.hpp"
#include "hevc.hpp"
#include <iostream>
#include <shlobj.h>

using namespace nl;
using namespace nl::win;

namespace {
// Scripts only what Windows would report. The state machine is production code.
struct ScriptedDesk final : SignInDesk {
    LoginSurface now{"curtain", 10};
    std::function<void()> capturing; // One shot, runs inside capture.
    std::vector<string> actions;
    bool held{}, releasable = true, accepts = true;

    LoginSurface surface() override { return now; }

    bool release(const LoginSurface& target) override {
        check(target.valid() && target == now, "release on an unverified surface");
        if (releasable && std::exchange(held, false))
            actions.push_back(string(now.kind) + ":release");
        return releasable;
    }

    bool apply(const Json& event, const LoginSurface& target) override {
        check(target.valid() && target == now, "stale input reached another surface");
        if (!accepts)
            return false;
        held = flag(event, "down");
        actions.push_back(string(now.kind) + ":" + string(str(event, "kind")));
        return true;
    }

    bool capture(Picture& picture, int, bool, bool) override {
        picture.width = picture.height = 2;
        picture.bgra.resize(16);
        if (auto hook = std::exchange(capturing, nullptr))
            hook();
        return true;
    }
};

void sign_in_transitions() {
    using Actions = std::vector<string>;
    const LoginSurface curtain{"curtain", 10}, logon{"logon", 20};
    const Json probe{{"kind", "probe"}};
    const Json frame{{"kind", "frame"}, {"limit", 640}, {"force", true}, {"cursor", false}};
    const Json click{{"kind", "button"}, {"button", 0}, {"down", true}, {"x", 100}, {"y", 100}};
    const Json press{{"kind", "key"}, {"key", 65}, {"down", true}, {"extended", false}};
    const Json lift{{"kind", "key"}, {"key", 65}, {"down", false}, {"extended", false}};
    check(input_event(click) && input_event(press) && input_event(lift) && !input_event(probe) &&
              !input_event(frame),
          "test events");
    auto reply = [](SignInSession& session, const Json& request, string_view text, const char* what) {
        const auto result = session.handle(request);
        check(result.text == text && !result.pixels, what);
    };
    auto prime = [&](SignInSession& session, const char* what) {
        const auto result = session.handle(frame);
        check(result.pixels && session.picture().width == 2, what);
    };
    {
        // Curtain to logon with no null foreground ever sampled.
        ScriptedDesk desk;
        SignInSession session(desk);
        reply(session, probe, "curtain", "curtain probe");
        session.handle(click);
        check(desk.actions.empty(), "input before the first frame");
        prime(session, "curtain frame");
        desk.now = logon;
        session.handle(click);
        desk.now = curtain; // Returning must not revive the burst.
        session.handle(click);
        desk.now = logon;
        reply(session, frame, "wait", "transition kept the old grant");
        session.handle(click);
        check(desk.actions.empty(), "input while suspended");
        reply(session, probe, "logon", "logon probe");
        prime(session, "logon frame");
        session.handle(click);
        session.handle(press);
        session.handle(lift);
        const Actions expected{"logon:button", "logon:key", "logon:key"};
        check(desk.actions == expected, "input after the new grant");
    }
    {
        // One press dismisses the curtain; its release waits for logon.
        ScriptedDesk desk;
        SignInSession session(desk);
        reply(session, probe, "curtain", "dismiss probe");
        prime(session, "dismiss frame");
        session.handle(press);
        session.handle(lift);
        session.handle(click);
        const Actions once{"curtain:key"}, released{"curtain:key", "logon:release"};
        check(desk.actions == once, "more than one press on the curtain");
        reply(session, frame, "wait", "dismissal kept the old grant");
        desk.now = LoginSurface{"foreground"};
        reply(session, probe, "foreground", "null foreground");
        check(desk.actions == once, "release without a surface");
        desk.now = logon;
        desk.releasable = false;
        reply(session, probe, "foreground", "ready before release");
        desk.releasable = true;
        reply(session, probe, "logon", "release probe");
        check(desk.actions == released, "release exactly once");
        prime(session, "frame after dismissal");
    }
    {
        // A grant is tied to the successful probe, including the first frame.
        ScriptedDesk desk;
        SignInSession session(desk);
        reply(session, frame, "wait", "frame without probe");
        reply(session, probe, "curtain", "early probe");
        desk.now = logon;
        reply(session, frame, "wait", "surface changed before the first frame");
        session.handle(click);
        check(desk.actions.empty(), "unprimed input accepted");
        reply(session, frame, "wait", "unprobed retry");
        reply(session, probe, "logon", "re-probe before first frame");
        prime(session, "first frame after change");
        session.handle(click);
        const Actions expected{"logon:button"};
        check(desk.actions == expected, "input on the bound surface");
    }
    {
        // Windows can refuse input after the helper verified the foreground.
        ScriptedDesk desk;
        desk.now = logon;
        SignInSession session(desk);
        reply(session, probe, "logon", "refusal probe");
        prime(session, "refusal frame");
        desk.accepts = false;
        session.handle(press);
        desk.accepts = true;
        session.handle(lift);
        session.handle(click);
        check(desk.actions.empty(), "input after a refused event");
        reply(session, frame, "wait", "refusal kept the old grant");
    }
    const std::vector<std::pair<LoginSurface, LoginSurface>> changes{{curtain, logon},
                                                                     {logon, curtain},
                                                                     {logon, LoginSurface{"logon", 21}},
                                                                     {logon, LoginSurface{"other"}}};
    for (const auto& change : changes) {
        ScriptedDesk desk;
        SignInSession session(desk);
        auto begin = [&] {
            desk.now = change.first;
            reply(session, probe, change.first.kind, "transition probe");
        };
        begin();
        prime(session, "steady frame");
        desk.now = change.second;
        reply(session, frame, "wait", "stale frame between samples");
        begin();
        desk.capturing = [&] { desk.now = change.second; };
        reply(session, frame, "wait", "stale first frame");
        begin();
        prime(session, "steady frame");
        desk.capturing = [&] { desk.now = change.second; };
        reply(session, frame, "wait", "stale later frame");
        begin();
        desk.capturing = [&] {
            desk.now = change.second;
            throw Failure("capture");
        };
        reply(session, frame, "wait", "transition dropped the helper");
    }
    {
        ScriptedDesk desk;
        SignInSession session(desk);
        reply(session, probe, "curtain", "failure probe");
        desk.capturing = [] { throw Failure("capture"); };
        bool failed = false;
        try {
            session.handle(frame);
        } catch (const Failure&) {
            failed = true;
        }
        check(failed, "steady capture failure hidden");
    }
    for (auto unknown : {"desktop", "foreground", "identity", "other", "session", "unavailable"}) {
        ScriptedDesk desk;
        desk.now = logon;
        SignInSession session(desk);
        reply(session, probe, "logon", "known probe");
        prime(session, "known frame");
        desk.now = LoginSurface{unknown, 20};
        session.handle(click);
        check(desk.actions.empty(), "input on an unknown surface");
        reply(session, frame, "wait", "frame of an unknown surface");
        reply(session, probe, unknown, "unknown surface accepted");
        desk.now = LoginSurface{"logon"};
        reply(session, probe, "foreground", "surface without an owner");
    }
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
    if (argc == 4 && wstring_view(argv[1]) == L"--session-settings" && test::hosted_runner()) {
        TemporaryUser isolated;
        Com com(COINIT_APARTMENTTHREADED);
        return settings_main(argv[2], argv[3]);
    }
    const bool transition = argc == 2 && wstring_view(argv[1]) == L"--hosted-transition";
    check(argc == 2 && (transition || wstring_view(argv[1]) == L"--hosted-console") &&
              test::hosted_runner() && elevated(),
          "manual disposable runner required");
    check(local_station() == Station::normal, "unlocked interactive console required");
    check(accessible_desktop() && !login_desktop(), "user desktop boundary");
    check(service_setup(L"--install-service") == 0, "test service installation");

    struct Cleanup {
        ~Cleanup() { service_setup(L"--remove-service"); }
    } cleanup;

    auto permit = std::make_shared<ConsolePermit>();
    check(permit->alive(), "unlocked permit");
    std::cout << "PASS: signed-in Windows console and local authorization" << std::endl;
    Com com;
    const test::HevcSupport support;
    if (transition) {
        check(LockWorkStation() != FALSE, "hosted VM policy must allow locking the session");
    } else {
        // Exercise the product's actual same-user helper on the disposable
        // server. The short Windows 11 transition probe above remains direct.
        auto link = make_settings_link();
        check(link->request({{"option", "lock"}, {"value", true}}), "arm auto lock");
        bool armed{}, finished{};
        link->run([&](Json reply) {
            if (flag(reply, "reply")) {
                armed = flag(reply, "lock") && local_station() == Station::normal;
                link->close(!armed);
            }
            if (flag(reply, "finished"))
                finished = !flag(reply, "lockFailed") && !flag(reply, "restoreFailed");
        });
        check(armed && finished, "auto lock on disconnect failed");
        std::cout << "PASS: session guard armed auto lock and confirmed lock on disconnect" << std::endl;
    }
    for (int i = 0; i < 500 && (local_station() != Station::locked || accessible_desktop()); ++i)
        Sleep(20);
    check(local_station() == Station::locked && permit->alive() && !accessible_desktop(),
          "Windows session lock");
    std::cout << "PASS: Windows reported a locked console, prior authorization preserved" << std::endl;
    // The Windows 11 Arm image can immediately unlock itself even on a fresh
    // VM with no test program. Observe this before opening ANY worker pipe.
    // Never classify a helper or capture failure as a successful unlock test.
    if (transition) {
        const auto start = Clock::now();
        while (Clock::now() - start < 5s && local_station() == Station::locked)
            Sleep(20);
        if (local_station() != Station::locked) {
            for (int i = 0; i < 100 && !accessible_desktop(); ++i)
                Sleep(20);
            check(local_station() == Station::normal && accessible_desktop() && !login_desktop() &&
                      permit->alive() && permit->approval->valid(),
                  "Windows did not return to the authorized user desktop");
            ConsoleView view(permit);
            Picture picture;
            bool denied = false;
            try {
                view.capture(picture, 1280, true, false);
            } catch (const Failure& e) {
                denied = string_view(e.what()) == "console station";
            }
            check(denied && picture.bgra.empty() && view.last_probe.empty() && permit->alive() &&
                      !can_open_console(true, false, true, true, local_station()),
                  "login capture must stop when the system unlocks");
            std::cout
                << "PASS: Windows auto-unlocked before worker launch, login access denied, permit intact\n"
                << "SKIP: sustained sign-in frames and service restart on this auto-unlocking VM\n";
            return 0;
        }
    }
    // The runner is discarded in the locked state. Do not attempt an unlock.
    auto next_frame = [](ConsoleView& view, Picture& picture) {
        const auto until = Clock::now() + 12s;
        string last;
        while (Clock::now() < until) {
            const auto stage = view.stage.load();
            if (stage == ConsoleStage::interrupted)
                view.stage = ConsoleStage::probing;
            if (stage == ConsoleStage::ready) {
                // The viewer has lost focus before its first frame. No input
                // should be injected, and the helper must remain connected.
                view.stage = ConsoleStage::starting;
                view.queue({{"kind", "reset"}}, false);
            }
            const bool captured = view.capture(picture, 1920, true, false);
            if (last != view.last_probe && stage == ConsoleStage::probing) {
                last = view.last_probe;
                std::cout << "Windows sign-in surface: " << last << std::endl;
            }
            if (captured) {
                check(view.stage == ConsoleStage::streaming && console_size(picture.width, picture.height),
                      "frame size");
                for (size_t n = 4; n < picture.bgra.size(); n += 4)
                    if (memcmp(picture.bgra.data(), picture.bgra.data() + n, 3))
                        return;
            }
            Sleep(100);
        }
        throw Failure("login screen unavailable on locked CI console");
    };
    {
        ConsoleView view(permit);
        Picture picture;

        struct Clear {
            Picture& picture;

            ~Clear() { SecureZeroMemory(picture.bgra.data(), picture.bgra.size()); }
        } clear{picture};

        try {
            next_frame(view, picture);
        } catch (const Failure& fault) {
            std::cerr << "First frame failed at " << fault.what() << std::endl;
            for (int i = 0; i < 5; ++i) {
                std::cerr << "Console state (0 offline, 1 unlocked, 2 locked): " << int(local_station())
                          << " permit=" << permit->alive() << " approval=" << permit->approval->valid()
                          << " user desktop=" << accessible_desktop() << std::endl;
                Sleep(500);
            }
            throw;
        }
        if (support.available()) {
            VideoEncoder encoder;
            auto payload = encoder.encode(picture, 1, 0, true);
            auto video = VideoFrame::parse(payload);
            check(video && video->key, "console IDR");
            VideoDecoder decoder;
            auto decoded = decoder.decode(*video);
            check(decoded.width == picture.width && decoded.height == picture.height, "console decode");
            SecureZeroMemory(decoded.bgra.data(), decoded.bgra.size());
            SecureZeroMemory(payload.data(), payload.size());
        }
        // A single view can open only one data pipe. Hold it past the old
        // retry ceiling and verify that later forced frames still arrive.
        for (int i = 0; i < 30; ++i) {
            Sleep(2000);
            next_frame(view, picture);
        }
        view.stop();
    }
    std::cout
        << "PASS: one helper for 60 s, early reset dropped, non-uniform login frames, no saved pixels\n";
    std::cout << (support.available() ? "PASS: login HEVC round trip\n"
                                      : "SKIP: login codec test, no Windows HEVC transform pair\n");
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
        next_frame(view, picture);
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
        // Match the DPI context used by the installed client and helper.
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if (argc > 1)
            return hosted_console(argc, argv);
        for (auto state : {Station::normal, Station::locked, Station::offline})
            for (int mask = 0; mask < 16; ++mask)
                check(can_open_console(mask & 1, mask & 2, mask & 4, mask & 8, state) ==
                          (state == Station::locked && mask == 13),
                      "console policy");
        check(station(0) == Station::offline && station(MAXDWORD) == Station::offline, "session 0");
        check(sign_in_surface("curtain") && sign_in_surface("logon"), "Windows sign-in UI");
        for (auto unknown :
             {"", "desktop", "foreground", "identity", "other", "session", "unavailable", "logon "})
            check(!sign_in_surface(unknown), "unknown sign-in UI");
        sign_in_transitions();
        std::cout << "PASS: sign-in transitions, input consumption, re-prime and denial\n";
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
