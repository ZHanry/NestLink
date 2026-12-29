#include "console.hpp"
#include "hosted.hpp"
#include "pipe.hpp"
#include "settings.hpp"
#include "test_profile.hpp"
#include "virtual_display.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
// Normal CTest exercises the actual parent, local pipe and child identity
// without using any system settings. Only manual hosted tests run Guard.
int echo(wstring_view parent, wstring_view nonce) {
    Pipe pipe;
    pipe.connect(nonce);
    ULONG pid{};
    check(GetNamedPipeServerProcessId(pipe.pipe.value, &pid) && pid == DWORD(decimal(utf8(parent))) &&
              same_program(pid),
          "test guard identity");
    auto command = parse(pipe.receive(nullptr, 6000), mtu);
    check(str(command, "option") == "probe" && pipe.send(R"({"reply":true})"), "test guard send");
    check(pipe.receive(nullptr, 6000) == "revoke", "test guard disarm");
    return pipe.send(R"({"finished":true})") ? 0 : 1;
}

struct Link {
    std::shared_ptr<SettingsLink> link = make_settings_link();
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<Json> replies;
    std::thread worker{[this] {
        link->run([this](Json message) {
            std::lock_guard lock(mutex);
            replies.push_back(std::move(message));
            changed.notify_all();
        });
    }};

    ~Link() {
        if (worker.joinable()) {
            link->close(true);
            worker.join();
        }
    }

    Json wait(string_view key, std::chrono::seconds duration = 20s) {
        const auto deadline = Clock::now() + duration;
        std::unique_lock lock(mutex);
        for (;;) {
            check(changed.wait_until(lock, deadline, [&] { return !replies.empty(); }), "guard timeout");
            Json reply = std::move(replies.front());
            replies.pop_front();
            check(!flag(reply, "closed"), "unexpected guard exit");
            if (flag(reply, key))
                return reply;
        }
    }

    Json send(Json command) {
        check(link->request(std::move(command)), "guard command");
        auto result = wait("reply");
        std::cout << "guard " << result.dump() << std::endl;
        return result;
    }

    void finish() {
        link->close(true);
        auto reply = wait("finished");
        worker.join();
        check(!flag(reply, "restoreFailed") && !flag(reply, "lockFailed"), "guard cleanup");
    }
};

void hosted() {
    check(test::hosted_runner(), "use a disposable GitHub-hosted VM");
    for (int i = 0; i < 40 && !virtual_driver_present(); ++i)
        Sleep(250);
    check(virtual_driver_present(), "virtual driver not ready");
    std::cout << "PASS: signed driver installed, device interface available" << std::endl;
    display::SystemCcd ccd;
    display::Config before, after;
    auto baseline = scan_outputs(true);
    auto status = ccd.query(display::query_active, before);
    if (status || baseline.empty() || before.paths.empty() || !default_input_desktop() ||
        local_station() != Station::normal) {
        std::cout << "SKIP: no interactive CCD console on the VM, status=" << status
                  << " displays=" << baseline.size() << std::endl;
        return;
    }
    auto restored = [&] {
        for (int i = 0; i < 40; ++i) {
            if (!ccd.query(display::query_active, after) &&
                display::signature(before) == display::signature(after))
                return true;
            Sleep(125);
        }
        return false;
    };
    std::cout << "Active sources=" << baseline.size() << " paths=" << before.paths.size()
              << " modes=" << baseline.front().modes.size() << " scales=" << baseline.front().scales.size()
              << std::endl;
    Link guard;
    const auto toggle = [&](const string& name, bool on) {
        return guard.send({{"option", name}, {"value", on}});
    };
    check(!flag(toggle("lock", false), "lock"), "lock disarm");
    const auto shade = toggle("shade", true);
    if (flag(shade, "shade")) {
        check(!flag(shade, "lock") && !flag(toggle("shade", false), "shade"), "clear privacy");
        std::cout << "PASS: capture exclusion and GDI witness" << std::endl;
    } else {
        std::cout << "SKIP: the DWM/GDI witness was not available on this VM" << std::endl;
    }
    const auto mute = toggle("mute", true);
    if (flag(mute, "mute")) {
        check(!flag(toggle("mute", false), "mute"), "unmute");
        std::cout << "PASS: endpoint mute and unmute" << std::endl;
    } else {
        std::cout << "SKIP: no controllable render endpoint" << std::endl;
    }
    const auto super = toggle("super", true);
    check(flag(super, "super") && flag(super, "confirm"), "exclusive display failed");
    check(guard.link->request({{"option", "decoded"}}), "display confirmation");
    auto virtual_only = scan_outputs(true);
    check(virtual_only.size() == 1 && !ccd.query(display::query_active, after) && after.paths.size() == 1 &&
              matches_adapter(after.paths[0].targetInfo.adapterId, virtual_adapter().instance),
          "physical output still active");
    std::cout << "PASS: virtual-only desktop, modes=" << virtual_only.front().modes.size()
              << " scales=" << virtual_only.front().scales.size() << std::endl;
    auto panel = virtual_only.front();
    auto change = [&](Json command) {
        command["identity"] = utf8(panel.identity);
        command["device"] = utf8(panel.device);
        auto changed = guard.send(std::move(command));
        check(flag(changed, "confirm") && flag(changed, "modified"), "display change");
    };
    bool resized = false;
    for (auto size : panel.modes) {
        if (size == panel.info.size || size.width > 1920 || size.height > 1080)
            continue;
        change({{"option", "mode"}, {"width", size.width}, {"height", size.height}});
        check(guard.link->request({{"option", "decoded"}}), "mode confirmation");
        panel = scan_outputs(true).at(0);
        check(panel.info.size == size, "resolution readback");
        resized = true;
        std::cout << "PASS: temporary resolution " << size.width << "x" << size.height << std::endl;
        break;
    }
    check(resized, "no alternate monitor mode");
    for (int value : panel.scales) {
        if (value == panel.info.scale)
            continue;
        change({{"option", "scale"}, {"scale", value}});
        check(guard.link->request({{"option", "decoded"}}), "DPI confirmation");
        check(scan_outputs(false).at(0).info.scale == value, "DPI readback");
        std::cout << "PASS: temporary scale " << value << "%" << std::endl;
        break;
    }
    check(!flag(toggle("super", false), "super") && restored(), "virtual output not restored");
    check(flag(toggle("super", true), "super"), "second virtual display");
    auto rollback = guard.wait("rollback", 35s);
    check(str(rollback, "error") == "noFrame" && !flag(rollback, "super") && restored(), "unseen frame");
    std::cout << "PASS: no decoded frame within 15 seconds restores original desktop" << std::endl;
    check(flag(toggle("super", true), "super"), "final virtual display");
    guard.finish();
    check(restored(), "disconnect restore");
    std::cout << "PASS: session end restored baseline topology" << std::endl;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        Com com(COINIT_APARTMENTTHREADED);
        if (argc == 4 && wstring_view(argv[1]) == L"--session-settings") {
            if (!test::hosted_runner())
                return echo(argv[2], argv[3]);
            TemporaryUser isolated;
            return settings_main(argv[2], argv[3]);
        }
        check(argc == 2, "guard test argument");
        if (wstring_view(argv[1]) == L"--hosted") {
            hosted();
        } else {
            check(wstring_view(argv[1]) == L"--pipe" && !test::hosted_runner(), "unexpected test mode");
            Link guard;
            guard.send({{"option", "probe"}});
            guard.finish();
            std::cout << "PASS: authenticated child and explicit disarm" << std::endl;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "guard test: " << e.what() << '\n';
        return 1;
    }
}
