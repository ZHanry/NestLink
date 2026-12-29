#include "settings.hpp"
#include "account.hpp"
#include "console.hpp"
#include "session_changes.hpp"
#include "shade.hpp"
#include "virtual_display.hpp"
#include <mmdeviceapi.h>
#include <endpointvolume.h>

namespace nl::win {
namespace {
constexpr wchar_t guard_name[] = LR"(Local\NestLink.SettingsGuard)";
constexpr int emergency_key = 7;
using Mixer = IAudioEndpointVolume;

ComPtr<Mixer> volume(IMMDevice* endpoint) {
    ComPtr<Mixer> result;
    if (endpoint)
        endpoint->Activate(__uuidof(Mixer), CLSCTX_INPROC_SERVER, nullptr,
                           reinterpret_cast<void**>(result.GetAddressOf()));
    return result;
}

class WindowsPort final : public ChangesPort {
    ComPtr<IMMDeviceEnumerator> enumerator;

    bool ready() {
        return enumerator || SUCCEEDED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr,
                                                        CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&enumerator)));
    }

    std::optional<std::map<wstring, bool>> read_audio() {
        ComPtr<IMMDeviceCollection> devices;
        UINT count{};
        if (!ready() || FAILED(enumerator->EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE, &devices)) ||
            FAILED(devices->GetCount(&count)) || count > 64)
            return {};
        std::map<wstring, bool> outputs;
        for (UINT i = 0; i < count; ++i) {
            ComPtr<IMMDevice> endpoint;
            if (FAILED(devices->Item(i, &endpoint)))
                return {};
            auto mixer = volume(endpoint.Get());
            BOOL muted{};
            LPWSTR id{};
            if (!mixer || FAILED(mixer->GetMute(&muted)) || FAILED(endpoint->GetId(&id)))
                return {};
            outputs.emplace(id, muted != FALSE);
            CoTaskMemFree(id);
        }
        return outputs;
    }

public:
    std::optional<std::map<wstring, bool>> audio() override {
        if (auto devices = read_audio())
            return devices;
        // A render endpoint can disappear between enumeration and
        // GetMute. Never report success for a partially enumerated set.
        enumerator.Reset();
        return read_audio();
    }

    bool mute(const wstring& id, bool value) override {
        ComPtr<IMMDevice> endpoint;
        if (!ready() || FAILED(enumerator->GetDevice(id.c_str(), &endpoint)))
            return false;
        auto mixer = volume(endpoint.Get());
        BOOL readback{};
        return mixer && SUCCEEDED(mixer->SetMute(value, nullptr)) && SUCCEEDED(mixer->GetMute(&readback)) &&
               (readback != FALSE) == value;
    }

    std::vector<Output> outputs() override { return scan_outputs(false); }

    bool mode(const Output& output, Resolution size, int preferred_hz) override {
        return set_resolution(output, size, preferred_hz);
    }

    bool scale(const Output& output, int percent) override { return set_scale(output, percent); }

    bool save(const Json& state) override { return persist_settings(state); }
};

bool lock_permitted() {
    DWORD value{}, bytes = sizeof(value);
    constexpr auto policies = LR"(Software\Microsoft\Windows\CurrentVersion\Policies\System)";
    return RegGetValueW(HKEY_CURRENT_USER, policies, L"DisableLockWorkstation", RRF_RT_REG_DWORD, nullptr,
                        &value, &bytes) != ERROR_SUCCESS ||
           !value;
}

bool lock_desktop() {
    if (local_station() == Station::locked)
        return true;
    if (local_station() != Station::normal || !lock_permitted() || !LockWorkStation())
        return false;
    for (int i = 0; i < 40; ++i) {
        Sleep(50);
        if (local_station() == Station::locked)
            return true;
    }
    return false;
}

template <class F> bool attempt(F&& f) noexcept {
    try {
        return f();
    } catch (...) {
        return false;
    }
}

class Guard {
    HANDLE disarmed{};
    WindowsPort io;
    SessionChanges changes{io};
    SuperScreen screen;
    PrivacyShade shade;
    SessionSettings state;
    Clock::time_point confirm_by{};
    bool shortcut{}, closing{};
    Clock::time_point next_audio{}, next_proof{};

    void hold_cover() {
        if (shade.active())
            shade.hold(state.lock, true);
    }

    void refresh_cover(bool reprove = false, const std::function<bool()>& cancelled = {}) {
        if (!shade.active())
            return;
        // Never silently uncover a previously protected desktop if a
        // topology change makes the proof inconclusive. Report uncertainty
        // and retry in place. Emergency exit and explicit Off still work.
        const bool interrupted = shade.changed();
        const auto now = Clock::now();
        const bool retry = !shade.issue().empty() && now >= next_proof;
        const auto budget = reprove || interrupted ? 3000ms : retry || shade.issue().empty() ? 400ms : 0ms;
        if (budget > 0ms)
            next_proof = now + 2s;
        shade.ensure(state.lock, reprove, budget, cancelled);
    }

    bool hotkey() {
        if (!shortcut)
            shortcut = RegisterHotKey(nullptr, emergency_key,
                                      MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT, VK_F10) != FALSE;
        return shortcut;
    }

    void update() {
        state.shade = shade.active();
        state.cover = shade.issue();
        state.super = screen.active();
        state.modified = changes.modified();
        if (!state.shade && !screen.pending() && std::exchange(shortcut, false))
            UnregisterHotKey(nullptr, emergency_key);
    }

    bool stop_super() {
        if (!screen.pending() && !changes.attached().empty()) {
            const auto owner = screen.adopt(changes.attached());
            if (owner == Ownership::shared || owner == Ownership::unknown)
                return false;
            if (owner != Ownership::ours)
                return changes.detached();
        }
        if (!screen.pending())
            return true;
        const auto id = changes.attached();
        bool ok = true;
        if (!id.empty() && screen.owner() == Ownership::ours)
            ok = changes.restore_displays(id.identity());
        if (!screen.stop([&] { hold_cover(); }))
            return false;
        return changes.detached() && ok;
    }

    bool rollback() {
        confirm_by = {};
        const bool removed = stop_super();
        return changes.restore_displays() && removed;
    }

    bool display_choice(const Json& request) {
        changes.settle(true);
        const auto id = wide(str(request, "identity"));
        const auto device = wide(str(request, "device"));
        if (!changes.attached().empty() && id == changes.attached().identity() &&
            (!screen.active() || screen.owner() != Ownership::ours))
            return false;
        for (const auto& current : scan_outputs(true))
            if (!id.empty() && current.identity == id && current.device == device)
                return changes.change(current, request);
        return false;
    }

public:
    explicit Guard(HANDLE signal = nullptr)
        : disarmed(signal) {
        state.driver = virtual_driver_present();
    }

    ~Guard() {
        if (!closing) {
            try {
                finish(false);
            } catch (const std::exception&) {
            }
        }
    }

    bool recover() {
        auto record = pending_settings();
        if (record.is_null())
            return true;
        if (!changes.load(record)) {
            // A failed parse must not let the destructor erase the record.
            closing = true;
            return false;
        }
        const bool removed = !changes.attached().empty() && stop_super();
        changes.sound();
        changes.restore_displays();
        // Re-enumeration after virtual unplug can lag behind CCD.
        for (int i = 0; removed && i < 20 && changes.deferred(); ++i) {
            Sleep(100);
            changes.settle();
        }
        return true;
    }

    bool cover_changed() const { return shade.changed(); }

    Json apply(const Json& msg, const std::function<bool()>& cancelled) {
        const auto option = str(msg, "option");
        if (option == "decoded") {
            confirm_by = {};
            return nullptr;
        }
        state.error.clear();
        const bool enabled = flag(msg, "value");
        bool ok = false;
        if (cancelled() || local_station() != Station::normal || !default_input_desktop())
            state.error = "offline";
        else if (option == "mode" || option == "scale")
            ok = display_choice(msg);
        else if (option == "restore")
            ok = rollback();
        else if (option == "mute") {
            ok = enabled ? changes.silence() : changes.sound();
            state.mute = enabled && ok;
        } else if (option == "lock") {
            ok = !enabled || lock_permitted();
            state.lock = enabled && ok;
        } else if ((option == "shade" || option == "super") && enabled && !hotkey())
            state.error = "hotkey";
        else if (option == "shade") {
            const bool was = shade.active();
            if (!enabled)
                shade.clear();
            ok = !enabled || shade.ensure(state.lock, true, 3000ms, cancelled);
            if (!ok && !was)
                shade.clear();
        } else if (option == "super") {
            if (enabled) {
                if (screen.active())
                    ok = screen.exclusive();
                else if (stop_super()) {
                    ok = screen.start(
                        cancelled, [&](const VirtualMark& id) { return changes.attached(id); },
                        [&] { hold_cover(); });
                    if (!ok && !screen.pending())
                        changes.detached();
                }
            } else
                ok = stop_super();
        }
        if (!ok && state.error.empty())
            state.error = option;
        if (option != "shade")
            refresh_cover(changes_display(option), cancelled);
        update();
        const bool confirm =
            ok && (option == "mode" || option == "scale" || (option == "super" && enabled));
        if (confirm)
            confirm_by = Clock::now() + 15s;
        auto reply = state.message();
        reply["reply"] = true;
        reply["confirm"] = confirm;
        return reply;
    }

    bool armed() const { return state.lock; }

    bool unrestored() const {
        return screen.pending() || !changes.attached().empty() || changes.deferred();
    }

    Json suspend() {
        // Give the physical console back on Win+L. Keep just the armed
        // disconnect lock across Windows sign-in, never the input grant.
        const bool display_ok = attempt([&] { return rollback(); });
        shade.clear();
        const bool sound_ok = attempt([&] { return changes.sound(); });
        state.mute = false;
        state.error = display_ok && sound_ok ? "" : "restore";
        update();
        auto report = state.message();
        report["rollback"] = true;
        return report;
    }

    Json check_state() {
        const auto before = state;
        bool reverted = false;
        if (confirm_by != Clock::time_point{} && Clock::now() >= confirm_by) {
            state.error = rollback() ? "noFrame" : "restore";
            reverted = true;
        } else if (screen.active() && !screen.exclusive()) {
            state.error = rollback() ? "changed" : "restore";
            reverted = true;
        }
        refresh_cover(reverted);
        if (!screen.pending() && !changes.settle())
            state.error = "restore";
        if (!state.mute && changes.pending_audio() && Clock::now() >= next_audio) {
            next_audio = Clock::now() + 2s;
            if (!changes.sound())
                state.error = "restore";
        }
        if (state.mute && !changes.silence()) {
            changes.sound();
            state.mute = false;
            state.error = "unmuted";
        }
        update();
        if (before == state && !reverted)
            return nullptr;
        auto result = state.message();
        result["rollback"] = reverted;
        return result;
    }

    Json finish(bool revoke) {
        // Windows can deny display changes on Winlogon. Restore first,
        // while the shade is still up, then wait for a real lock transition.
        bool display_ok = attempt([&] { return rollback(); });
        if (!revoke && state.lock) {
            // A temporary secure prompt is not a lock or a local revocation.
            // Allow the interactive desktop to return, without holding a
            // stale helper indefinitely if the console goes away.
            for (int i = 0; i < 50 && local_station() == Station::normal && !default_input_desktop(); ++i)
                Sleep(100);
            if (!display_ok && unrestored())
                display_ok = attempt([&] { return rollback(); });
            attempt([&] {
                hold_cover();
                return true;
            });
        }
        // An explicit revoke wins even when a driver call outlives both
        // the parent's shutdown deadline and the pipe carrying "revoke".
        const bool cancelled = disarmed && WaitForSingleObject(disarmed, 0) != WAIT_TIMEOUT;
        const bool lock_ok = revoke || cancelled || !state.lock || attempt(lock_desktop);
        shade.clear();
        const bool audio_ok = attempt([&] { return changes.sound(); });
        update();
        closing = true;
        return {{"finished", true},
                {"lockFailed", !lock_ok},
                {"deferred", changes.deferred() || changes.pending_audio()},
                {"restoreFailed", !display_ok || !audio_ok || !changes.attached().empty()}};
    }
};

Handle claim() {
    Handle mutex(CreateMutexW(nullptr, FALSE, guard_name));
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS)
        return Handle();
    return mutex;
}
} // namespace

void recover_settings() {
    if (pending_settings().is_null() || local_station() != Station::normal || !default_input_desktop())
        return;
    if (auto owner = claim()) {
        Guard recovery;
        if (recovery.recover())
            recovery.finish(true);
    }
}

int settings_main(wstring_view parent, wstring_view nonce) {
    try {
        auto pid = decimal(utf8(parent));
        check(pid > 0 && hex_id(utf8(nonce), 32), "guard");
        Handle process(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        check(process && same_program(pid), "guard");
        Pipe pipe;
        pipe.connect(nonce);
        ULONG sender{}, session{};
        check(GetNamedPipeServerProcessId(pipe.pipe.value, &sender) && sender == DWORD(pid) &&
                  GetNamedPipeServerSessionId(pipe.pipe.value, &session) &&
                  session == WTSGetActiveConsoleSessionId() &&
                  WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT,
              "guard");
        auto owner = claim();
        check(bool(owner), "guard");
        Handle disarmed(OpenEventW(SYNCHRONIZE, FALSE, settings_disarm(nonce).c_str()));
        check(bool(disarmed), "guard");
        Guard guard(disarmed.value);
        check(guard.recover(), "restore");
        bool revoke = false, suspended = false;
        auto next = Clock::now() + 500ms;
        auto cancelled = [&] {
            MSG key{};
            char next_command[7]{};
            DWORD count{};
            if (WaitForSingleObject(disarmed.value, 0) != WAIT_TIMEOUT ||
                PeekMessageW(&key, nullptr, WM_HOTKEY, WM_HOTKEY, PM_NOREMOVE) ||
                WaitForSingleObject(process.value, 0) != WAIT_TIMEOUT ||
                !PeekNamedPipe(pipe.pipe.value, next_command, sizeof(next_command), &count, nullptr,
                               nullptr))
                return true;
            // No read is outstanding inside apply(). Leave a queued stop
            // in the pipe so the main loop can distinguish revoke from end.
            const string_view queued(next_command, count);
            return queued == "revoke" || queued == "end";
        };
        for (;;) {
            HANDLE waits[] = {process.value, pipe.read()};
            const auto event = MsgWaitForMultipleObjectsEx(2, waits, 500, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            if (event == WAIT_OBJECT_0 || event == WAIT_FAILED)
                break;
            if (suspended && local_station() == Station::normal && default_input_desktop()) {
                // CCD may have refused every request during sign-in. Retry
                // before accepting a new edit on the ordinary desktop.
                if (guard.unrestored() && !pipe.send(guard.suspend().dump(), process.value))
                    break;
                suspended = false;
            }
            if (event == WAIT_OBJECT_0 + 1) {
                auto text = pipe.take();
                if (text == "revoke" || text == "end") {
                    revoke = text == "revoke";
                    break;
                }
                auto msg = parse(text, mtu);
                check(msg.is_object(), "guard");
                auto reply = guard.apply(msg, cancelled);
                if (!reply.is_null() && !pipe.send(reply.dump(), process.value))
                    break;
            }
            MSG msg{};
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_HOTKEY && msg.wParam == emergency_key) {
                    pipe.send(R"({"emergency":true})");
                    auto reply = guard.finish(false);
                    pipe.send(reply.dump());
                    return 0;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (Clock::now() >= next || guard.cover_changed()) {
                const auto station = local_station();
                if (station == Station::locked && guard.armed()) {
                    if (!suspended || guard.unrestored()) {
                        const auto report = guard.suspend();
                        if ((!suspended || !guard.unrestored()) && !pipe.send(report.dump(), process.value))
                            break;
                    }
                    suspended = true;
                    next = Clock::now() + (guard.unrestored() ? 2s : 250ms);
                    continue;
                }
                if (station != Station::normal) {
                    revoke = true;
                    break;
                }
                if (!default_input_desktop()) {
                    next = Clock::now() + 250ms;
                    continue;
                }
                auto report = guard.check_state();
                if (!report.is_null() && !pipe.send(report.dump(), process.value))
                    break;
                next = Clock::now() + 500ms;
            }
        }
        auto reply = guard.finish(revoke);
        pipe.send(reply.dump());
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}
} // namespace nl::win
