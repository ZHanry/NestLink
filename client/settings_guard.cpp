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

public:
    std::optional<std::map<wstring, bool>> audio() override {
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

    bool mode(const Output& output, Resolution size) override { return set_resolution(output, size); }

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

class Guard {
    WindowsPort io;
    SessionChanges changes{io};
    SuperScreen screen;
    PrivacyShade shade;
    SessionSettings state;
    Clock::time_point confirm_by{};
    bool shortcut{}, closing{};

    bool hotkey() {
        if (!shortcut)
            shortcut = RegisterHotKey(nullptr, emergency_key,
                                      MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT, VK_F10) != FALSE;
        return shortcut;
    }

    void update() {
        state.shade = shade.active();
        state.super = screen.active();
        state.modified = changes.modified();
        if (!state.shade && !screen.pending() && std::exchange(shortcut, false))
            UnregisterHotKey(nullptr, emergency_key);
    }

    bool stop_super() {
        if (!screen.pending())
            return true;
        bool ok = true;
        if (screen.active()) {
            const auto sources = io.outputs();
            if (sources.size() == 1 && !sources.front().identity.empty())
                ok = changes.restore_displays(sources.front().identity);
        }
        if (!screen.stop())
            return false;
        return changes.attached({}) && ok;
    }

    bool rollback() {
        confirm_by = {};
        const bool removed = stop_super();
        return changes.restore_displays() && removed;
    }

    bool display_choice(const Json& request) {
        const auto id = wide(str(request, "identity"));
        const auto device = wide(str(request, "device"));
        for (const auto& current : scan_outputs(true))
            if (!id.empty() && current.identity == id && current.device == device)
                return changes.change(current, request);
        return false;
    }

public:
    Guard() { state.driver = virtual_driver_present(); }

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
        if (!changes.load(record))
            return false;
        if (!changes.attached().empty() && screen.recover(changes.attached()))
            changes.attached({});
        changes.sound();
        changes.restore_displays();
        return changes.empty();
    }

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
            if (!enabled)
                shade.clear();
            ok = !enabled || shade.ensure(state.lock, true);
        } else if (option == "super") {
            if (enabled) {
                ok = screen.start(cancelled, [&](const wstring& id) { return changes.attached(id); });
                if (!ok && !screen.pending())
                    changes.attached({});
            } else
                ok = stop_super();
        }
        if (!ok && state.error.empty())
            state.error = option;
        if (shade.active() && !shade.ensure(state.lock, changes_display(option))) {
            shade.clear();
            state.error = "shade";
        }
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
        if (shade.active() && !shade.ensure(state.lock)) {
            shade.clear();
            state.error = "shade";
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
        const bool display_ok = rollback();
        const bool lock_ok = revoke || !state.lock || lock_desktop();
        shade.clear();
        const bool audio_ok = changes.sound();
        update();
        closing = true;
        return {{"finished", true},
                {"lockFailed", !lock_ok},
                {"restoreFailed", !display_ok || !audio_ok || !changes.empty()}};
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
        recovery.recover();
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
        Guard guard;
        check(guard.recover(), "restore");
        bool revoke = false;
        auto next = Clock::now() + 500ms;
        auto cancelled = [&] {
            return WaitForSingleObject(process.value, 0) != WAIT_TIMEOUT ||
                   !PeekNamedPipe(pipe.pipe.value, nullptr, 0, nullptr, nullptr, nullptr);
        };
        for (;;) {
            HANDLE waits[] = {process.value, pipe.read()};
            const auto event = MsgWaitForMultipleObjectsEx(2, waits, 500, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            if (event == WAIT_OBJECT_0 || event == WAIT_FAILED)
                break;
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
            if (Clock::now() >= next) {
                if (local_station() != Station::normal || !default_input_desktop()) {
                    revoke = true;
                    break;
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
