// Only on an ephemeral, explicitly requested Windows CI machine. The
// viewer has a synthetic picture, a local test sink and no remote peer.
#include "hosted.hpp"
#include "transfer_menu.hpp"
#include "viewer.hpp"
#include <iostream>

namespace nl::win {
struct ScreenTest {
    Viewer viewer;
    std::vector<int> keys;
    bool closed{};
    int hotkeys{}, resets{};

    ~ScreenTest() { viewer.close(); }

    template <class Ready> void wait(Ready ready, const char* stage) {
        auto end = Clock::now() + 5s;
        do {
            MSG message{};
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                if (message.message == WM_HOTKEY)
                    ++hotkeys;
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            check(!closed && !viewer.key_error, "keyboard unavailable or session closed");
            if (ready())
                return;
            std::this_thread::sleep_for(5ms);
        } while (Clock::now() < end);
        throw Failure(stage);
    }

    void show() {
        viewer.show({640, 360, std::vector<BYTE>(640 * 360 * 4, 42)});
        wait([&] { return viewer.keys.active(); }, "foreground shortcut activation");
    }

    void send(std::initializer_list<int> sequence) {
        check(ViewerKeys::focused(viewer.owner()), "test window lost focus");
        std::vector<INPUT> events;
        for (int code : sequence) {
            INPUT input{};
            input.type = INPUT_KEYBOARD;
            input.ki.wVk = WORD(abs(code));
            input.ki.wScan = WORD(MapVirtualKeyW(input.ki.wVk, MAPVK_VK_TO_VSC));
            if (code < 0)
                input.ki.dwFlags |= KEYEVENTF_KEYUP;
            if (abs(code) == VK_LWIN || abs(code) == VK_SNAPSHOT || abs(code) == VK_HOME)
                input.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
            events.push_back(input);
        }
        check(SendInput(UINT(events.size()), events.data(), sizeof(INPUT)) == events.size(), "test input");
    }

    void verify(std::initializer_list<int> sequence, const char* stage) {
        keys.clear();
        send(sequence);
        // Let the entire chord reach Windows before dispatching UI events.
        std::this_thread::sleep_for(100ms);
        wait([&] { return keys.size() >= sequence.size(); }, stage);
        check(keys == std::vector<int>(sequence) && !hotkeys && !viewer.full &&
                  ViewerKeys::focused(viewer.owner()),
              stage);
    }

    int buttons{};
    bool menu_clicked{}, share_popup{};
    HWND passive_owner{};
    const char* menu_error{};
    Clock::time_point menu_deadline{};
    static inline ScreenTest* dismissing{};

    static HWND menu_window() {
        HWND menu{};
        while ((menu = FindWindowExW(nullptr, menu, L"#32768", nullptr)))
            if (GetWindowThreadProcessId(menu, nullptr) == GetCurrentThreadId() && IsWindowVisible(menu))
                return menu;
        return nullptr;
    }

    // Low on the picture, clear of the menu below the caption.
    POINT image_point(int eighths) const {
        const auto& r = viewer.content;
        POINT p{r.left + (r.right - r.left) * eighths / 8, r.top + (r.bottom - r.top) * 7 / 8};
        ClientToScreen(viewer.owner(), &p);
        return p;
    }

    // Never click anything except the visible test window.
    bool click(POINT at) {
        const auto owner = viewer.owner();
        if (GetForegroundWindow() != (passive_owner ? passive_owner : owner) ||
            !MonitorFromPoint(at, MONITOR_DEFAULTTONULL) || WindowFromPoint(at) != owner ||
            !SetCursorPos(at.x, at.y))
            return false;
        INPUT events[2]{};
        events[0].type = events[1].type = INPUT_MOUSE;
        events[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
        events[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
        return SendInput(2, events, sizeof(INPUT)) == 2;
    }

    // The modal loop dispatches this timer. Never throw through a callback.
    static void CALLBACK dismiss(HWND, UINT, UINT_PTR, DWORD) {
        if (!dismissing)
            return;
        auto& test = *dismissing;
        if (Clock::now() >= test.menu_deadline) {
            if (!test.menu_error)
                test.menu_error =
                    test.menu_clicked ? "outside click did not close the popup" : "popup did not open";
            EndMenu();
            return;
        }
        if (test.menu_clicked || test.menu_error)
            return;
        const auto popup = menu_window();
        if (!popup)
            return;
        const auto menu = reinterpret_cast<HMENU>(SendMessageW(popup, MN_GETHMENU, 0, 0));
        const int count = menu ? GetMenuItemCount(menu) : 0;
        wchar_t last[32]{};
        if (count > 0)
            GetMenuStringW(menu, count - 1, last, int(std::size(last)), MF_BYPOSITION);
        if (wstring_view(last) != (test.share_popup ? L"取消传递" : L"结束远控"))
            test.menu_error = "unexpected viewer popup";
        else if (test.viewer.keys.active())
            test.menu_error = "popup retained shortcuts";
        else if (!(test.menu_clicked = test.click(test.image_point(1))))
            test.menu_error = "outside click target is not the test window";
        if (test.menu_error)
            EndMenu();
    }

    void menu_dismissal(bool transfer) {
        share_popup = transfer;
        const auto owner = viewer.owner();
        if (transfer)
            viewer.sync(true, false, false, L"直连", viewer.monitor, 2, L"待接收");
        const auto dpi = GetDpiForWindow(owner);
        MONITORINFO info{sizeof(info)};
        check(GetMonitorInfoW(MonitorFromWindow(owner, MONITOR_DEFAULTTOPRIMARY), &info), "menu monitor");
        const auto& work = info.rcWork;
        check(SetWindowPos(owner, nullptr, work.left, work.top,
                           std::min<int>(MulDiv(800, dpi, 96), work.right - work.left),
                           std::min<int>(MulDiv(560, dpi, 96), work.bottom - work.top),
                           SWP_NOZORDER | SWP_NOACTIVATE),
              "menu test window");
        UpdateWindow(owner);
        wait([&] { return viewer.keys.active(); }, "menu test focus");

        const auto button = transfer ? viewer.tools.transfer : viewer.tools.center;
        const float scale = dpi / 96.f;
        POINT center{LONG((button.x + button.w / 2) * scale), LONG((button.y + button.h / 2) * scale)};
        check(button.w > 0 && ClientToScreen(owner, &center), "popup button");
        keys.clear();
        buttons = 0;
        menu_clicked = false;
        menu_error = nullptr;
        menu_deadline = Clock::now() + 3s;
        dismissing = this;
        const auto timer = SetTimer(nullptr, 0, 10, dismiss);
        check(timer != 0, "menu timer");
        check(click(center), "viewer popup click target");
        // The menu runs inside this wait's DispatchMessage, so a finished
        // wait also means that TrackPopupMenu has returned.
        wait([&] { return menu_clicked || menu_error; }, "popup test");
        KillTimer(nullptr, timer);
        dismissing = nullptr;
        if (menu_error)
            throw Failure(menu_error);

        const auto settled = Clock::now() + 200ms;
        wait([&] { return Clock::now() >= settled && viewer.keys.active(); }, "shortcuts after menu");
        check(!menu_window() && !viewer.drag && !buttons && keys.empty(),
              "menu dismissal reached the remote side");
        // Positive control, away from the first point to avoid a double click.
        check(click(image_point(3)), "next click target");
        wait([&] { return buttons == 2; }, "next image click was swallowed");
        check(keys.empty() && !viewer.drag, "image click state");
        std::cout << "PASS: " << (transfer ? "transfer popup" : "control center")
                  << " opens, outside click stays local, next click is forwarded\n";
    }

    void sharing_popup() {
        // A passive host card should take focus only for a locally requested
        // menu. Use the synthetic viewer as the previous foreground window.
        const auto target = viewer.owner();
        wait([&] { return GetForegroundWindow() == target && !viewer.keys.active(); },
             "popup fixture focus");
        passive_owner = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"STATIC",
                                        L"Offline card", WS_POPUP | SS_NOTIFY, 20, 20, 272, 152, nullptr,
                                        nullptr, GetModuleHandleW(nullptr), nullptr);
        check(passive_owner, "passive owner");
        ShowWindow(passive_owner, SW_SHOWNOACTIVATE);
        check(GetForegroundWindow() == target, "passive card stole focus");
        for (int pass = 0; pass < 2; ++pass) {
            auto menu = CreatePopupMenu();
            check(menu && AppendMenuW(menu, MF_STRING, 4, L"取消传递"), "host popup fixture");
            share_popup = true;
            menu_clicked = false;
            menu_error = nullptr;
            {
                const TransferMenuFocus focus(passive_owner);
                check(focus.ready() && GetForegroundWindow() == passive_owner, "host menu activation");
                menu_deadline = Clock::now() + 3s;
                dismissing = this;
                const auto timer = SetTimer(nullptr, 0, 10, dismiss);
                check(timer != 0, "host popup timer");
                const auto choice = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                                   170, 80, 0, passive_owner, nullptr);
                KillTimer(nullptr, timer);
                dismissing = nullptr;
                DestroyMenu(menu);
                PostMessageW(passive_owner, WM_NULL, 0, 0);
                if (menu_error)
                    throw Failure(menu_error);
                check(!choice && menu_clicked, "host menu failed to dismiss");
            }
            wait([&] { return GetForegroundWindow() == target && !menu_window(); },
                 "host popup focus return");
        }
        DestroyWindow(std::exchange(passive_owner, nullptr));
        std::cout << "PASS: passive sharing popup dismissed twice, previous window has focus\n";
    }

    void run() {
        viewer.open(
            L"Keyboard test",
            [&](Json input) {
                const auto kind = str(input, "kind");
                if (kind == "key")
                    keys.push_back((flag(input, "down") ? 1 : -1) * number(input, "key"));
                if (kind == "reset")
                    ++resets;
                if (kind == "button")
                    ++buttons;
                if (kind == "share") {
                    // Same modal behavior as Runtime::share_menu, with no access to
                    // a clipboard, files, account or network.
                    POINT pt{};
                    auto menu = CreatePopupMenu();
                    if (!menu || !GetCursorPos(&pt) || !AppendMenuW(menu, MF_STRING, 4, L"取消传递"))
                        menu_error = "transfer fixture unavailable";
                    else
                        TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0,
                                       viewer.owner(), nullptr);
                    if (menu)
                        DestroyMenu(menu);
                }
            },
            [&] { closed = true; });
        viewer.sync(true, false, false, L"直连", 0, 2, L"传递");
        show();
        check(RegisterHotKey(viewer.owner(), 1, MOD_CONTROL | MOD_SHIFT, VK_F9), "test hotkey");
        const std::initializer_list<int> registered{VK_LCONTROL, VK_LSHIFT,  VK_F9,
                                                    -VK_F9,      -VK_LSHIFT, -VK_LCONTROL};
        verify(registered, "registered shortcut escaped");
        verify({VK_LWIN, -VK_LWIN}, "Windows key");
        verify({VK_LWIN, 'E', -'E', -VK_LWIN}, "Win+E");
        verify({VK_LWIN, VK_LSHIFT, 'S', -'S', -VK_LSHIFT, -VK_LWIN}, "Win+Shift+S");
        verify({VK_SNAPSHOT, -VK_SNAPSHOT}, "Print Screen");
        verify({VK_LMENU, VK_SNAPSHOT, -VK_SNAPSHOT, -VK_LMENU}, "Alt+Print Screen");
        verify({VK_LMENU, VK_TAB, -VK_TAB, -VK_LMENU}, "Alt+Tab");
        verify({VK_LMENU, VK_F4, -VK_F4, -VK_LMENU, VK_F11, -VK_F11}, "Alt+F4 or F11");
        std::cout << "PASS: foreground Win, screenshot, Alt and application shortcuts in order\n";
        keys.clear();
        auto grant = viewer.keys.generation;
        viewer.sync(true, false, false, L"直连", 0, 2, L"传递", "", "direct", 60, 14, true);
        wait([&] { return viewer.keys.active(); }, "new grant");
        viewer.shortcut(grant, 'X' | ViewerKeys::down);
        check(keys.empty(), "stale input reused across grants");
        verify({VK_LCONTROL}, "hold Ctrl");
        const auto before = resets;
        viewer.sync(true, false, false, L"直连", 1, 2, L"传递");
        check(!viewer.keys.active() && resets == before + 1, "monitor did not release Ctrl");
        send({-VK_LCONTROL});
        show();
        viewer.local_menu(true);
        check(!viewer.keys.active(), "menu retained shortcuts");
        viewer.local_menu(false);
        wait([&] { return viewer.keys.active(); }, "menu return");
        menu_dismissal(false);
        menu_dismissal(true);
        viewer.sync(false, false, false, L"直连", 1, 2, L"传递");
        sharing_popup();
        keys.clear();
        send(registered);
        wait([&] { return hotkeys == 1; }, "view-only did not return local shortcut");
        check(keys.empty() && !viewer.keys.active(), "view-only forwarded input");
        UnregisterHotKey(viewer.owner(), 1);
        viewer.sync(true, false, false, L"直连", 1, 2, L"传递");
        wait([&] { return viewer.keys.active(); }, "resume control");
        send({VK_LCONTROL, VK_LMENU, VK_HOME, -VK_HOME, -VK_LMENU, -VK_LCONTROL});
        wait([&] { return IsIconic(viewer.owner()) && !viewer.keys.active(); }, "local escape");
        std::cout << "PASS: new grants, monitor reset, menu, local hotkey after revocation, escape\n";
    }
};
} // namespace nl::win

int wmain(int argc, wchar_t** argv) {
    using namespace nl::win;
    try {
        check(argc == 2 && wstring_view(argv[1]) == L"--hosted-shortcuts" && test::hosted_runner(),
              "manual disposable runner required");
        if (local_station() != Station::normal) {
            std::cout << "SKIP: runner has no unlocked interactive console\n";
            return 0;
        }
        Com apartment(COINIT_APARTMENTTHREADED);
        ScreenTest{}.run();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
