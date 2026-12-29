#include "account.hpp"
#include "console.hpp"
#include "hosted.hpp"
#include "pipe.hpp"
#include "media.hpp"
#include <dwmapi.h>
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
    Handle disarmed(OpenEventW(SYNCHRONIZE, FALSE, settings_disarm(nonce).c_str()));
    check(disarmed && WaitForSingleObject(disarmed.value, 0) == WAIT_TIMEOUT, "early revoke");
    auto command = parse(pipe.receive(nullptr, 6000), mtu);
    check(str(command, "option") == "probe" && pipe.send(R"({"reply":true})"), "test guard send");
    // Simulate a delayed operation: do not read a single shutdown byte
    // before observing the independent, persistent revocation signal.
    if (flag(command, "end")) {
        check(pipe.receive(nullptr, 6000) == "end" &&
                  WaitForSingleObject(disarmed.value, 0) == WAIT_TIMEOUT,
              "end cancelled lock");
        return pipe.send(R"({"finished":true})") ? 0 : 1;
    }
    check(WaitForSingleObject(disarmed.value, 5000) == WAIT_OBJECT_0, "revoke hidden by driver stall");
    check(pipe.receive(nullptr, 6000) == "revoke", "test guard disarm");
    if (flag(command, "delayed")) {
        for (int i = 0; i < 5; ++i)
            if (!pipe.send(R"({"busy":true})"))
                return 1;
        return pipe.send(R"({"finished":true,"deferred":true,"restoreFailed":true})") ? 0 : 1;
    }
    if (flag(command, "lost"))
        return 0;
    return pipe.send(R"({"finished":true})") ? 0 : 1;
}

struct GuardClient {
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

    ~GuardClient() {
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

// Draw a marker entirely inside the synthetic VM desktop. No captured
// image leaves memory. Only the known marker and the capture method matter.
bool matches(COLORREF a, COLORREF b) {
    return std::abs(GetRValue(a) - GetRValue(b)) < 10 && std::abs(GetGValue(a) - GetGValue(b)) < 10 &&
           std::abs(GetBValue(a) - GetBValue(b)) < 10;
}

struct Above {
    bool cover{};
    int other{};
};

Above above(HWND marker, const RECT& area) {
    Above result;
    RECT own{}, r{}, hit{};
    GetWindowRect(marker, &own);
    auto w = marker;
    for (int i = 0; i < 512 && (w = GetWindow(w, GW_HWNDPREV)); ++i) {
        DWORD cloaked{}, affinity{};
        DwmGetWindowAttribute(w, DWMWA_CLOAKED, &cloaked, sizeof cloaked);
        if (!IsWindowVisible(w) || cloaked || !GetWindowRect(w, &r) || !IntersectRect(&hit, &r, &own))
            continue;
        wchar_t name[64]{};
        GetClassNameW(w, name, 64);
        if (!wcscmp(name, L"NestLink.Privacy") && EqualRect(&r, &area) &&
            GetWindowDisplayAffinity(w, &affinity) && affinity == WDA_EXCLUDEFROMCAPTURE)
            result.cover = true;
        else
            ++result.other;
    }
    return result;
}

void prove(HWND marker, const RECT& area, COLORREF wanted, bool shaded) {
    DesktopSurface capture;
    capture.shaded = shaded;
    int streak = 0, hits = 0, tries = 0;
    bool raw = false, outside = false;
    Above order;
    const auto start = GetTickCount64();
    const auto end = start + 4000;
    do {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
            DispatchMessageW(&msg);
        DwmFlush();
        Picture image; // fresh: width 0 keeps this on GDI
        CaptureMethod method{};
        check(capture.capture(image, area, 3840, true, true, method) && method == CaptureMethod::gdi,
              "capture path");
        auto at = [&](int dx, int dy) {
            const size_t x = MulDiv(dx, image.width, area.right - area.left);
            const size_t y = MulDiv(dy, image.height, area.bottom - area.top);
            const auto* p = &image.bgra.at((y * image.width + x) * 4);
            return RGB(p[2], p[1], p[0]);
        };
        hits = 0;
        for (POINT p : {POINT{64, 64}, POINT{160, 64}, POINT{112, 112}, POINT{64, 160}, POINT{160, 160}})
            hits += matches(at(p.x, p.y), wanted);
        outside = matches(at(24, 24), wanted);
        SecureZeroMemory(image.bgra.data(), image.bgra.size());
        auto dc = GetDC(nullptr);
        raw = matches(GetPixel(dc, area.left + 112, area.top + 112), wanted);
        ReleaseDC(nullptr, dc);
        order = above(marker, area);
        ++tries;
        streak = hits == 5 && !outside && order.cover == shaded ? streak + 1 : 0;
        if (streak < 2)
            Sleep(50);
    } while (streak < 2 && GetTickCount64() < end);
    std::cout << "marker shaded=" << shaded << " elapsed_ms=" << GetTickCount64() - start
              << " tries=" << tries << " hits=" << hits << "/5 raw=" << raw << " outside=" << outside
              << " cover=" << order.cover << " otherAbove=" << order.other
              << " inputDesktop=" << default_input_desktop() << std::endl;
    check(streak == 2, shaded ? "marker hidden by privacy cover" : "marker missing before or after cover");
}

struct Marker {
    HWND window{};
    WNDCLASSW wc{};
    COLORREF color = RGB(42, 181, 97);

    static LRESULT CALLBACK paint(HWND window, UINT msg, WPARAM w, LPARAM l) {
        if (msg == WM_NCCREATE)
            SetWindowLongPtrW(window, GWLP_USERDATA,
                              LONG_PTR(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
        if (msg == WM_ERASEBKGND)
            return 1;
        if (msg != WM_PAINT)
            return DefWindowProcW(window, msg, w, l);
        PAINTSTRUCT ps{};
        auto dc = BeginPaint(window, &ps);
        auto marker = reinterpret_cast<Marker*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        SetDCBrushColor(dc, marker->color);
        FillRect(dc, &ps.rcPaint, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
        EndPaint(window, &ps);
        return 0;
    }

    void show(RECT area, const wchar_t* name = L"NestLink.GuardMarker") {
        MONITORINFO monitor{sizeof(monitor)};
        check(GetMonitorInfoW(MonitorFromRect(&area, MONITOR_DEFAULTTONULL), &monitor) &&
                  EqualRect(&monitor.rcMonitor, &area),
              "obsolete marker area");
        wc.lpfnWndProc = paint;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = name;
        check(RegisterClassW(&wc) != 0, "marker class");
        window = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST, wc.lpszClassName, L"",
                                 WS_POPUP, 0, 0, 1, 1, nullptr, nullptr, wc.hInstance, this);
        RECT bounds{};
        check(window &&
                  SetWindowPos(window, HWND_TOPMOST, area.left + 48, area.top + 48, 128, 128,
                               SWP_NOACTIVATE | SWP_SHOWWINDOW) &&
                  IsWindowVisible(window) && GetWindowRect(window, &bounds) &&
                  bounds.left == area.left + 48 && bounds.top == area.top + 48,
              "marker geometry");
        redraw();
    }

    void redraw() {
        check(RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW) &&
                  SUCCEEDED(DwmFlush()),
              "paint marker");
    }

    ~Marker() {
        if (window)
            DestroyWindow(window);
        if (wc.lpszClassName)
            UnregisterClassW(wc.lpszClassName, wc.hInstance);
    }
};

void visibility(GuardClient& guard, RECT area) {
    check(test::hosted_runner(), "disposable runner required");
    Marker marker;
    marker.show(area);
    prove(marker.window, area, marker.color, false);
    const auto state = guard.send({{"option", "shade"}, {"value", true}});
    check(flag(state, "shade") && !flag(state, "lock"), "privacy cover not enabled");
    // The remote image must change under the cover, without raising this
    // window or relying on an old screenshot.
    marker.color = RGB(181, 41, 127);
    marker.redraw();
    prove(marker.window, area, marker.color, true);
    check(!flag(guard.send({{"option", "shade"}, {"value", false}}), "shade"), "clear privacy");
    prove(marker.window, area, marker.color, false);
    std::cout << "PASS: overlay above marker, remote capture sees the updated pixels" << std::endl;
}

// A short-lived parent leaves its guard running. Only the disposable
// runner may reach this branch. No destructors or explicit End are used.
int abandon() {
    check(test::hosted_runner(), "disposable runner required");
    GuardClient child;
    check(flag(child.send({{"option", "super"}, {"value", true}}), "super"), "orphan setup");
    ExitProcess(0);
}

void parent_loss() {
    auto path = executable();
    auto command = L"\"" + path + L"\" --abandon";
    STARTUPINFOW start{sizeof(start)};
    PROCESS_INFORMATION info{};
    check(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                         nullptr, &start, &info) != FALSE,
          "start disposable parent");
    Handle process(info.hProcess), thread(info.hThread);
    DWORD code{};
    check(WaitForSingleObject(process.value, 30000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(process.value, &code) && !code,
          "unexpected parent exit");
}

// Give the test VM two live, independently capturable Windows desktops.
// The fixture owns the IDD, separate from the guard, just as if another
// monitor had been plugged into the host. Do not save the layout.
void extended_desktop(const display::Config& baseline, SuperScreen& fixture) {
    check(test::hosted_runner() && default_input_desktop() && baseline.paths.size() == 1,
          "disposable single-monitor console required");
    display::SystemCcd ccd;
    display::Config second, extended;
    check(fixture.exclusive() && !ccd.query(display::query_active, second) && second.paths.size() == 1,
          "secondary display fixture");
    // Keep the two known-good path timings. Only the extra desktop's
    // position and the indices into the merged mode list change.
    auto append = [&](const display::Config& active, bool secondary) {
        auto path = active.paths.front();
        auto& src = path.sourceInfo;
        auto& target = path.targetInfo;
        const auto* source = display::source_mode(active, path);
        std::cout << "extend secondary=" << secondary << " flags=" << path.flags
                  << " available=" << target.targetAvailable << " status=" << target.statusFlags
                  << " index=" << src.modeInfoIdx << " targetIndex=" << target.modeInfoIdx
                  << " modes=" << active.modes.size() << " width=" << (source ? source->width : 0)
                  << " height=" << (source ? source->height : 0) << std::endl;
        check(source && source->width && source->height, "missing active source");
        const auto offset = UINT32(extended.modes.size());
        extended.modes.insert(extended.modes.end(), active.modes.begin(), active.modes.end());
        if (display::packed_source(path)) {
            src.cloneGroupId = DISPLAYCONFIG_PATH_CLONE_GROUP_INVALID;
            src.sourceModeInfoIdx = (src.sourceModeInfoIdx + offset) & 0xffff;
            if (target.targetModeInfoIdx != DISPLAYCONFIG_PATH_TARGET_MODE_IDX_INVALID)
                target.targetModeInfoIdx = (target.targetModeInfoIdx + offset) & 0xffff;
            if (target.desktopModeInfoIdx != DISPLAYCONFIG_PATH_DESKTOP_IMAGE_IDX_INVALID)
                target.desktopModeInfoIdx = (target.desktopModeInfoIdx + offset) & 0xffff;
        } else {
            src.modeInfoIdx += offset;
            if (target.modeInfoIdx != DISPLAYCONFIG_PATH_MODE_IDX_INVALID)
                target.modeInfoIdx += offset;
        }
        extended.paths.push_back(path);
    };
    for (auto& mode : second.modes)
        if (mode.infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE)
            mode.sourceMode.position = {-LONG(mode.sourceMode.width), 0};
    append(baseline, false);
    append(second, true);
    constexpr UINT32 validate = SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_VIRTUAL_MODE_AWARE;
    std::cout << "console alone validate=" << ccd.set(baseline, validate) << std::endl;
    LONG status = ERROR_GEN_FAILURE;
    for (auto extra : {UINT32{0}, UINT32{SDC_ALLOW_CHANGES}}) {
        status = ccd.set(extended, validate | extra);
        std::cout << "extend validate changes=" << (extra != 0) << " result=" << status << std::endl;
        if (status)
            continue;
        status = ccd.set(extended, display::restore_flags | extra);
        std::cout << "extend layout result=" << status << std::endl;
        if (!status)
            break;
    }
    check(!status, "extend temporary desktop");
    display::Config live;
    std::vector<Output> screens;
    for (int i = 0; i < 40; ++i) {
        screens = scan_outputs(true);
        if (screens.size() == 2 && screens[1].scales.size() >= 2 &&
            !ccd.query(display::query_active, live) && display::same_layout(live, extended))
            break;
        Sleep(125);
    }
    check(screens.size() == 2 && screens[0].area.left == 0 && screens[1].area.right == 0 &&
              screens[1].area.left < 0 && screens[0].identity != screens[1].identity,
          "two independent screens, left of primary");
    check(display::same_layout(live, extended), "CCD and requested extended layout differ");
    for (const auto& path : live.paths) {
        const auto* mode = display::source_mode(live, path);
        check(mode, "live screen mode");
        const auto& area = screens[mode->position.x < 0 ? 1 : 0].area;
        check(mode->position.x == area.left && mode->position.y == area.top &&
                  LONG(mode->width) == area.right - area.left &&
                  LONG(mode->height) == area.bottom - area.top,
              "CCD and GDI disagree about a screen");
    }
    GuardClient session;
    const auto& panel = screens[1];
    const auto pick = std::find_if(panel.scales.begin(), panel.scales.end(), [&](int dpi) {
        return dpi != panel.info.scale && dpi != screens[0].info.scale;
    });
    check(pick != panel.scales.end(), "no independent DPI");
    const auto change = session.send({{"option", "scale"},
                                      {"scale", *pick},
                                      {"identity", utf8(panel.identity)},
                                      {"device", utf8(panel.device)}});
    check(flag(change, "confirm") && session.link->request({{"option", "decoded"}}), "secondary scale");
    const auto mixed = scan_outputs(true);
    check(mixed.size() == 2 && mixed[0].info == screens[0].info && mixed[1].info.scale == *pick &&
              mixed[1].identity == panel.identity,
          "mixed DPI readback");
    std::cout << "dual primary=" << mixed[0].info.scale << "% left=" << mixed[1].info.scale
              << "% origin=" << mixed[1].area.left << std::endl;
    Marker primary, secondary;
    primary.show(mixed[0].area);
    secondary.color = RGB(156, 42, 171);
    secondary.show(mixed[1].area, L"NestLink.SecondMarker");
    Control input;
    auto sample = [&](int index, Marker& marker, bool shaded) {
        const auto& r = mixed[index].area;
        prove(marker.window, r, marker.color, shaded);
        check(SetCursorPos(r.left + 16, r.top + 16), "park pointer");
        check(input.apply({{"kind", "move"}, {"x", 32768}, {"y", 32768}}, r), "move pointer");
        POINT cursor{};
        const auto x = r.left + (r.right - r.left) / 2, y = r.top + (r.bottom - r.top) / 2;
        for (int i = 0; i < 50; ++i) {
            if (GetCursorPos(&cursor) && std::abs(cursor.x - x) <= 1 && std::abs(cursor.y - y) <= 1)
                return;
            Sleep(20);
        }
        std::cout << "expected " << x << "," << y << " got " << cursor.x << "," << cursor.y << std::endl;
        check(false, "pointer on wrong monitor");
    };
    sample(0, primary, false);
    sample(1, secondary, false);
    auto shade = session.send({{"option", "shade"}, {"value", true}});
    check(flag(shade, "shade") && str(shade, "cover").empty(), "two covers");
    primary.color = RGB(30, 124, 198);
    secondary.color = RGB(205, 121, 37);
    primary.redraw();
    secondary.redraw();
    sample(0, primary, true);
    sample(1, secondary, true);
    auto restored = session.send({{"option", "restore"}});
    auto now = scan_outputs(false);
    check(flag(restored, "shade") && str(restored, "error").empty() && now.size() == 2 &&
              now[1].info == panel.info,
          "restore only the secondary screen");
    // Windows can relocate a topmost window to the surviving panel.
    ShowWindow(secondary.window, SW_HIDE);
    check(fixture.stop(), "unplug external monitor");
    for (int i = 0; i < 40; ++i) {
        now = scan_outputs(false);
        if (now.size() == 1 && now[0].info == screens[0].info && !ccd.query(display::query_active, live) &&
            display::same_layout(live, baseline))
            break;
        Sleep(125);
    }
    check(now.size() == 1 && follow_output(mixed, 1, now) == 0 && now[0].info == screens[0].info,
          "fallback to original screen");
    check(display::same_layout(live, baseline), "original geometry after unplug");
    primary.color = RGB(181, 41, 127);
    primary.redraw();
    sample(0, primary, true);
    session.finish();
    std::cout << "PASS: two live screens, mixed DPI, negative origin, pointer and covered pixels on "
                 "both, secondary restored and unplugged"
              << std::endl;
}

// Run on its own disposable VM. A lock while Super Screen is active
// must allow the person at the physical console to see Windows sign-in.
void hosted_lock() {
    check(test::hosted_runner() && local_station() == Station::normal && default_input_desktop(),
          "disposable interactive console required");
    for (int i = 0; i < 40 && !virtual_driver_present(); ++i)
        Sleep(250);
    display::SystemCcd ccd;
    display::Config baseline, current;
    check(virtual_driver_present() && !ccd.query(display::query_active, baseline) &&
              !baseline.paths.empty(),
          "no baseline");
    GuardClient guard;
    check(flag(guard.send({{"option", "lock"}, {"value", true}}), "lock"), "arm on disconnect");
    check(flag(guard.send({{"option", "super"}, {"value", true}}), "super"), "exclusive display");
    check(guard.link->request({{"option", "decoded"}}), "confirm virtual desktop");
    auto list = scan_outputs(false);
    check(list.size() == 1 && list.front().identity.ends_with(L'\n'), "virtual monitor identity");
    auto path = list.front().identity;
    path.pop_back();
    const auto id = monitor_arrival(path);
    check(id && LockWorkStation(), "lock while displaying on virtual screen");
    auto report = guard.wait("rollback", 25s);
    for (int i = 0; i < 60 && monitor_arrival(path) == id; ++i)
        Sleep(100);
    const LONG status = ccd.query(display::query_active, current);
    const bool unplugged = monitor_arrival(path) == 0;
    std::cout << "locked display query=" << status << " active=" << current.paths.size()
              << " removed=" << unplugged << " armed=" << flag(report, "lock")
              << " super=" << flag(report, "super") << " error=" << str(report, "error") << std::endl;
    check(local_station() == Station::locked && flag(report, "lock"), "auto-lock lost at sign-in");
    check(unplugged && !flag(report, "super") && str(report, "error").empty(),
          "virtual monitor not cleanly removed at sign-in");
    check(!status && display::same_layout(current, baseline), "physical layout at sign-in");
    guard.finish();
    std::cout
        << "PASS: Windows locked during Super Screen, virtual monitor removed, disconnect lock retained"
        << std::endl;
}

void hosted() {
    check(test::hosted_runner(), "use a disposable GitHub-hosted VM");
    DisableProcessWindowsGhosting();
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
        std::cout << "No interactive CCD console on the VM, status=" << status
                  << " displays=" << baseline.size() << std::endl;
        check(false, "no interactive CCD console");
    }
    auto restored = [&] {
        for (int i = 0; i < 40; ++i) {
            if (!ccd.query(display::query_active, after) && display::same_layout(before, after))
                return true;
            Sleep(125);
        }
        return false;
    };
    std::cout << "Active sources=" << baseline.size() << " paths=" << before.paths.size()
              << " modes=" << baseline.front().modes.size() << " scales=" << baseline.front().scales.size()
              << std::endl;
    {
        TemporaryUser registry;
        VirtualMark first;
        {
            SuperScreen lost;
            check(lost.start([] { return false; },
                             [&](const VirtualMark& mark) {
                                 first = mark;
                                 return persist_settings({{"virtual", utf8(mark.path)},
                                                          {"arrival", mark.arrival},
                                                          {"audio", Json::array()},
                                                          {"displays", Json::array()}});
                             }),
                  "prepare virtual recovery");
            check(first.arrival && scan_outputs(false).at(0).identity == first.identity(),
                  "virtual identity mismatch");
            // Drop the screen object without stop(). A new owner has just
            // the protected journal and the current device inventory.
        }
        recover_settings();
        check(pending_settings().is_null() && restored(), "recover interrupted virtual desktop");
        std::cout << "PASS: restored a virtual-only layout from the protected journal" << std::endl;
        SuperScreen replacement;
        VirtualMark second;
        check(replacement.start([] { return false; },
                                [&](const VirtualMark& mark) {
                                    second = mark;
                                    return true;
                                }),
              "recreate virtual monitor");
        check(first != second && second.arrival &&
                  persist_settings({{"virtual", utf8(first.path)},
                                    {"arrival", first.arrival},
                                    {"audio", Json::array()},
                                    {"displays", Json::array()}}),
              "stale arrival marker");
        recover_settings();
        check(pending_settings().is_null() && replacement.exclusive(), "removed another monitor");
        extended_desktop(before, replacement);
        check(!replacement.pending() && restored(), "replacement cleanup");
        std::cout << "PASS: a stale journal did not remove a newly created target" << std::endl;
    }
    parent_loss();
    check(restored(), "parent loss rollback");
    std::cout << "PASS: unexpected parent exit restored baseline topology" << std::endl;
    for (int i = 0; i < 60; ++i) {
        Handle previous(OpenMutexW(SYNCHRONIZE, FALSE, LR"(Local\NestLink.SettingsGuard)"));
        if (!previous)
            break;
        Sleep(100);
    }
    GuardClient guard;
    const auto toggle = [&](const string& name, bool on) {
        return guard.send({{"option", name}, {"value", on}});
    };
    check(!flag(toggle("lock", false), "lock"), "lock disarm");
    visibility(guard, baseline.front().area);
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
              matches_adapter(after.paths[0].targetInfo.adapterId, virtual_adapter().instance) == true,
          "physical output still active");
    std::cout << "PASS: virtual-only desktop, modes=" << virtual_only.front().modes.size()
              << " scales=" << virtual_only.front().scales.size() << std::endl;
    auto panel = virtual_only.front();
    visibility(guard, panel.area);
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
        std::cout << "PASS: temporary resolution " << size.width << "x" << size.height
                  << " refresh=" << panel.hz << " Hz" << std::endl;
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
    Marker across;
    auto active = scan_outputs(false).at(0);
    across.show(active.area);
    prove(across.window, active.area, across.color, false);
    check(flag(toggle("shade", true), "shade"), "cover while undoing super screen");
    prove(across.window, active.area, across.color, true);
    // Sample window lifetimes independently while the guard reconfigures
    // CCD. This checks cover retention, not what reaches a physical panel.
    unsigned samples{}, missing{};
    std::jthread watch([&](std::stop_token stop) {
        do {
            HWND window{};
            bool held = false;
            for (int i = 0; i < 32; ++i) {
                window = FindWindowExW(nullptr, window, L"NestLink.Privacy", nullptr);
                if (!window)
                    break;
                if (IsWindowVisible(window) && (GetWindowLongW(window, GWL_EXSTYLE) & WS_EX_LAYERED)) {
                    held = true;
                    break;
                }
            }
            ++samples;
            missing += !held;
            Sleep(5);
        } while (!stop.stop_requested());
    });
    auto undo = toggle("super", false);
    watch.request_stop();
    watch.join();
    std::cout << "cover window samples=" << samples << " absent=" << missing << std::endl;
    check(samples && !missing, "all covers disappeared during switch");
    check(!flag(undo, "super") && flag(undo, "shade") && str(undo, "cover").empty() &&
              str(undo, "error").empty() && restored(),
          "virtual output not restored or privacy cover lost");
    // Position the same window under the restored cover without raising
    // it, so a stale virtual display image cannot pass this check.
    const auto physical = scan_outputs(false).at(0).area;
    check(SetWindowPos(across.window, nullptr, physical.left + 48, physical.top + 48, 128, 128,
                       SWP_NOACTIVATE | SWP_NOZORDER),
          "move covered marker");
    across.color = RGB(42, 117, 218);
    across.redraw();
    prove(across.window, physical, across.color, true);
    check(!flag(toggle("shade", false), "shade"), "remove restored cover");
    std::cout << "PASS: covered virtual to physical transition with new remote pixels" << std::endl;
    check(flag(toggle("super", true), "super"), "second virtual display");
    auto rollback = guard.wait("rollback", 35s);
    check(str(rollback, "error") == "noFrame" && !flag(rollback, "super") && restored(), "unseen frame");
    std::cout << "PASS: no decoded frame within 15 seconds restores original desktop" << std::endl;
    check(flag(toggle("super", true), "super"), "final virtual display");
    check(guard.link->request({{"option", "decoded"}}), "final confirm");
    check(flag(toggle("lock", true), "lock"), "prepare local revoke");
    guard.finish();
    check(restored() && local_station() == Station::normal, "local revoke must disarm lock");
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
        if (wstring_view(argv[1]) == L"--abandon")
            return abandon();
        if (wstring_view(argv[1]) == L"--hosted-lock") {
            hosted_lock();
        } else if (wstring_view(argv[1]) == L"--hosted") {
            hosted();
        } else {
            check(wstring_view(argv[1]) == L"--pipe" && !test::hosted_runner(), "unexpected test mode");
            GuardClient guard;
            guard.send({{"option", "probe"}});
            guard.finish();
            GuardClient normal;
            normal.send({{"option", "probe"}, {"end", true}});
            normal.link->close(false);
            normal.wait("finished");
            normal.worker.join();
            std::cout << "PASS: authenticated child, disarm before pipe read and normal end" << std::endl;
            for (bool delayed : {true, false}) {
                GuardClient tail;
                tail.send({{"option", "probe"}, {delayed ? "delayed" : "lost", true}});
                tail.link->close(true);
                tail.worker.join();
                int terminals = 0;
                for (const auto& event : tail.replies) {
                    if (flag(event, "finished") || flag(event, "closed")) {
                        ++terminals;
                        check(delayed ? flag(event, "finished") && flag(event, "restoreFailed") &&
                                            flag(event, "deferred")
                                      : flag(event, "closed"),
                              "wrong terminal status");
                    }
                }
                check(terminals == 1, "missing or duplicate settings cleanup status");
            }
            std::cout << "PASS: cleanup status delivered after pending messages or child exit" << std::endl;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "guard test: " << e.what() << '\n';
        return 1;
    }
}
