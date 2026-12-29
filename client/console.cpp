#include "console.hpp"
#include "video.hpp"
#include <wtsapi32.h>

namespace nl::win {
Station station(DWORD session) {
    if (!session || session == MAXDWORD || session != WTSGetActiveConsoleSessionId())
        return Station::offline;
    LPWSTR buffer{};
    DWORD size{};
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfoEx, &buffer, &size))
        return Station::offline;
    auto info = reinterpret_cast<const WTSINFOEXW*>(buffer);
    Station state = Station::offline;
    if (size >= sizeof(WTSINFOEXW) && info->Level == 1) {
        const auto& row = info->Data.WTSInfoExLevel1;
        if (row.SessionId == session && row.SessionState == WTSActive && row.UserName[0]) {
            if (row.SessionFlags == WTS_SESSIONSTATE_LOCK)
                state = Station::locked;
            else if (row.SessionFlags == WTS_SESSIONSTATE_UNLOCK)
                state = Station::normal;
        }
    }
    WTSFreeMemory(buffer);
    return state;
}

Station local_station() {
    DWORD id{};
    return ProcessIdToSessionId(GetCurrentProcessId(), &id) ? station(id) : Station::offline;
}

namespace {
bool on_desktop(HDESK desk, const wchar_t* expected) {
    wchar_t name[64]{};
    DWORD size{};
    return desk && GetUserObjectInformationW(desk, UOI_NAME, name, sizeof(name), &size) &&
           !_wcsicmp(name, expected);
}

// UAC, secure attention and sign-in can all use the same desktop. Require the
// real Windows sign-in UI in the foreground as well as the locked WTS state.
LoginSurface sign_in_window(HWND window) {
    DWORD pid{};
    if (!window || !GetWindowThreadProcessId(window, &pid) || !pid)
        return {"foreground"};
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t path[MAX_PATH]{}, root[MAX_PATH]{};
    DWORD length = MAX_PATH;
    auto size = GetSystemWindowsDirectoryW(root, MAX_PATH);
    if (!process || !size || size >= MAX_PATH ||
        !QueryFullProcessImageNameW(process.value, 0, path, &length))
        return {"identity"};
    if (!_wcsicmp(path, (wstring(root) + LR"(\System32\LogonUI.exe)").c_str()))
        return {"logon", pid};
    if (!_wcsicmp(path,
                  (wstring(root) + LR"(\SystemApps\Microsoft.LockApp_cw5n1h2txyewy\LockApp.exe)").c_str()))
        return {"curtain", pid};
    return {"other"};
}
} // namespace

LoginSurface login_identity() {
    if (local_station() != Station::locked ||
        !on_desktop(GetThreadDesktop(GetCurrentThreadId()), L"Winlogon"))
        return {"session"};
    auto desk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!desk)
        return {"unavailable"};
    const bool active = on_desktop(desk, L"Winlogon");
    CloseDesktop(desk);
    if (!active)
        return {"desktop"};
    auto foreground = GetForegroundWindow();
    const auto surface = sign_in_window(foreground);
    return foreground == GetForegroundWindow() ? surface : LoginSurface{"foreground"};
}

bool default_input_desktop() {
    auto desk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!desk)
        return false;
    const bool active = on_desktop(desk, L"Default");
    CloseDesktop(desk);
    return active;
}

// Windows 11 can put LockApp on Default while WTS is locked. Only the
// original interactive client checks this. The worker stays on Winlogon.
LoginSurface curtain_identity() {
    const auto covered = [] { return local_station() == Station::locked && default_input_desktop(); };
    if (!covered() || !on_desktop(GetThreadDesktop(GetCurrentThreadId()), L"Default"))
        return {"session"};
    const auto window = GetForegroundWindow();
    auto owner = sign_in_window(window);
    DWORD session{};
    if (owner.kind != "curtain" || !owner.valid() || !ProcessIdToSessionId(owner.pid, &session) ||
        session != WTSGetActiveConsoleSessionId())
        return {"other"};
    owner.window = window;
    return covered() && window == GetForegroundWindow() ? owner : LoginSurface{"foreground"};
}

ConsolePermit::ConsolePermit(std::shared_ptr<ConsoleApproval> previous) {
    control.connect(console_pipe);
    ULONG pid{};
    check(GetNamedPipeServerProcessId(control.pipe.value, &pid) && pid && service_process(pid),
          "service identity");
    const bool resume = previous && previous->valid();
    check(control.send(resume ? previous->name : "new"), "service");
    auto name = control.receive(nullptr, 2500);
    check(name.starts_with("Global\\NestLink-Approval-") && name.size() < 192 &&
              local_station() != Station::offline,
          "service authorization");
    if (resume) {
        check(name == previous->name && previous->valid(), "service authorization");
        approval = std::move(previous);
    } else {
        approval = std::make_shared<ConsoleApproval>();
        approval->name = name;
        approval->event = Handle(OpenEventW(SYNCHRONIZE, FALSE, wide(name).c_str()));
        check(approval->valid(), "service authorization");
    }
}

bool ConsolePermit::alive() const {
    return !broken && approval && approval->valid() &&
           PeekNamedPipe(control.pipe.value, nullptr, 0, nullptr, nullptr, nullptr);
}

DWORD ConsolePermit::open(wstring_view nonce, HANDLE stop) {
    std::lock_guard guard(requests);
    check(WaitForSingleObject(stop, 0) == WAIT_TIMEOUT, "cancel");
    try {
        check(alive() && control.send(utf8(nonce)), "console broker request");
        // Always consume the matching reply, even if the viewer disconnects.
        int pid = decimal(control.receive(nullptr, 3000));
        check(pid > 0, "console worker pid");
        return static_cast<DWORD>(pid);
    } catch (...) {
        broken = true;
        throw;
    }
}

void ConsoleView::connect() {
    auto nonce = random_name();
    data.create(nonce, L"D:P(A;;GA;;;SY)");
    auto pid = permit->open(nonce, cancel.value);
    ULONG caller{};
    check(data.accept(cancel.value, 4000), "console worker connection");
    check(GetNamedPipeClientProcessId(data.pipe.value, &caller) && caller == pid,
          "console worker identity");
}

void ConsoleView::queue(const Json& command, bool reset) {
    if (!input_event(command) || command.dump().size() > 384)
        return;
    std::lock_guard guard(mutex);
    if (stage != ConsoleStage::streaming)
        return;
    if (reset || input.size() >= 128) {
        input.clear();
        input.push_back({{"kind", "reset"}});
    }
    if (!input.empty() && str(command, "kind") == "move" && str(input.back(), "kind") == "move")
        input.pop_back();
    input.push_back(command);
}

bool ConsoleView::capture(Picture& picture, int limit, bool force, bool cursor) {
    check(cancel && WaitForSingleObject(cancel.value, 0) == WAIT_TIMEOUT, "console cancelled");
    check(permit->alive(), "console authorization");
    check(local_station() == Station::locked, "console station");
    const auto current = stage.load();
    if (current == ConsoleStage::probing) {
        // Win+L can leave LockApp on the locked user desktop for minutes.
        // No worker is needed there. Let Runtime present its one-shot
        // action without depending on an inactive Winlogon desktop.
        if (!data.pipe && default_input_desktop()) {
            last_probe = "desktop";
            return false;
        }
        if (!data.pipe)
            connect();
        check(data.send(R"({"kind":"probe"})", cancel.value), "console probe request");
        last_probe = data.receive(cancel.value, 3500);
        if (sign_in_surface(last_probe))
            stage = ConsoleStage::ready;
        return false;
    }
    if (current != ConsoleStage::starting && current != ConsoleStage::streaming)
        return false;
    std::deque<Json> pending;
    {
        std::lock_guard guard(mutex);
        pending.swap(input);
    }
    for (const auto& event : pending)
        check(data.send(event.dump(), cancel.value), "service");
    Json request{{"kind", "frame"},
                 {"limit", std::clamp(limit, 320, 1280)},
                 {"force", force || current == ConsoleStage::starting},
                 {"cursor", cursor}};
    check(data.send(request.dump(), cancel.value), "service");
    auto reply = data.receive(cancel.value, 3500);
    if (reply == "wait") {
        std::lock_guard guard(mutex);
        input.clear();
        picture = {};
        stage = ConsoleStage::interrupted;
        return false;
    }
    if (reply == "same" && current == ConsoleStage::streaming)
        return false;
    auto header = parse(reply, 64);
    int width = number(header, "width"), height = number(header, "height");
    check(console_size(width, height), "service");
    picture.nv12.clear();
    picture.bgra.resize(size_t(width) * height * 4);
    data.receive_pixels(picture.bgra, cancel.value);
    check(permit->alive() && local_station() == Station::locked, "service");
    picture.width = width;
    picture.height = height;
    picture.cursor = flag(header, "cursor");
    stage = ConsoleStage::streaming;
    return true;
}
} // namespace nl::win
