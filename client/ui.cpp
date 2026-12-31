#include "ui.hpp"
#include <dwmapi.h>
#include <windowsx.h>
#include <wtsapi32.h>

namespace nl::win {
bool local_input() {
    INPUT_MESSAGE_SOURCE source{};
    return GetCurrentInputMessageSource(&source) && source.originId == IMO_HARDWARE;
}

HWND Window::create(HINSTANCE app, bool preview) {
    instance = app;
    testing = preview;
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = procedure;
    wc.hInstance = instance;
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(101));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = window_class;
    RegisterClassExW(&wc);
    wc.lpszClassName = L"NestLink.Sharing";
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = strip_proc;
    RegisterClassExW(&wc);
    wc.lpszClassName = L"NestLink.Visitor";
    wc.style = 0;
    wc.lpfnWndProc = visitor_proc;
    RegisterClassExW(&wc);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    auto dpi = GetDpiForSystem();
    int w = std::min<int>(work.right - work.left, MulDiv(1080, dpi, 96));
    int h = std::min<int>(work.bottom - work.top, MulDiv(724, dpi, 96));
    return CreateWindowExW(0, window_class, L"NestLink", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           work.left + (work.right - work.left - w) / 2,
                           work.top + (work.bottom - work.top - h) / 2, w, h, nullptr, nullptr, app, this);
}

void Window::layout_edits() {
    int size = -std::lround(15 * scale);
    LOGFONTW current{};
    if (font && GetObjectW(font, sizeof(current), &current) && current.lfHeight == size)
        return;
    auto next =
        CreateFontW(size, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    for (auto e : edits)
        SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(next), TRUE);
    if (font)
        DeleteObject(font);
    font = next;
}

bool Window::drop_files(const string& ticket, std::vector<wstring> paths, POINTL point) {
    auto position = viewer.drop_position(point);
    if (!position || paths.empty() || paths.size() > task_limit || ticket.empty() ||
        ticket != runtime.drop_ticket())
        return false;
    const bool started = runtime.locate_drop(*position, [this, ticket, paths = std::move(paths)](wstring target) {
        if (target.empty() || runtime.drop_ticket() != ticket) {
            viewer.copy_notice(L"无法确定位置，请拖到远端桌面或打开的文件夹");
            return;
        }
        std::vector<FileJob> jobs;
        for (const auto& path : paths) {
            std::filesystem::path file(path);
            jobs.push_back({{}, false, file.parent_path().wstring(), target, file.filename().wstring()});
        }
        if (!copy_progress.copy(viewer.owner(), runtime.open_files(), std::move(jobs))) {
            viewer.copy_notice(L"未能复制，请检查连接或传输队列");
            return;
        }
        viewer.copy_notice(L"复制到 " + target);
        copy_progress.tick();
    });
    if (started) {
        viewer.copy_notice(L"正在识别远端位置…");
        pulse.wake();
    }
    return started;
}

void Window::setup() {
    COLORREF caption = RGB(255, 255, 255);
    DwmSetWindowAttribute(window, DWMWA_CAPTION_COLOR, &caption, sizeof(caption));
    for (int i = 0; i < 3; ++i) {
        auto e = CreateWindowExW(
            0, L"EDIT", nullptr, WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | (i == 2 ? ES_PASSWORD : 0), 0, 0,
            1, 1, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(600 + i)), instance, nullptr);
        check(e != nullptr, "display");
        edits[i] = e;
        SetWindowSubclass(e, edit_proc, 1, reinterpret_cast<DWORD_PTR>(this));
        SendMessageW(e, EM_SETLIMITTEXT, i == 1 ? 64 : 256, 0);
        SendMessageW(e, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, 0);
    }
    viewer.set_metrics([this] { return signal(); });
    viewer.set_drop({[this] { return runtime.drop_ticket(); },
                     {},
                     [this](const string& ticket, std::vector<wstring> paths, POINTL point) {
                         return drop_files(ticket, std::move(paths), point);
                     }});
    runtime.notify = [this](const Json& j) { event(j); };
    runtime.frame = [this](Picture&& p) { viewer.show(std::move(p)); };
    if (!testing) {
        runtime.wake = [this] { pulse.wake(); };
        guest_port = {[this](bool on, const string& s) { return runtime.guest_listen(on, s); },
                      [this](const string& p, int days) { return runtime.guest_password(p, days); },
                      [this] { return runtime.guest_forget(); },
                      [this](const guest::Target& t) { return runtime.guest_connect(t); }};
        runtime.init(window, system_clipboard(window));
        WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION);
        taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
        tray(true);
        if (!pulse.start(window, tick_message))
            SetTimer(window, 1, timer_ms, nullptr);
    }
    reset_edits();
}

wstring Window::edit(int i) const {
    wstring value(GetWindowTextLengthW(edits[i]) + 1, L'\0');
    int count = GetWindowTextW(edits[i], value.data(), static_cast<int>(value.size()));
    value.resize(count);
    return value;
}

void Window::set_edit(int i, wstring_view value) {
    SetWindowTextW(edits[i], wstring(value).c_str());
}

void Window::reset_edits() {
    for (auto e : edits) {
        ShowWindow(e, SW_HIDE);
        SetWindowTextW(e, L"");
    }
    if (!runtime.signed_in() && modal == Modal::none) {
        set_edit(0, wide(runtime.profile.address));
        set_edit(1, wide(runtime.profile.user));
        SendMessageW(edits[2], EM_SETPASSWORDCHAR, L'\x25cf', 0);
        show_password = false;
    }
}

// Keep the account and authorization controls off the captured desktop.
// The sharing card and tray remain available, including during recovery.
void Window::share_desktop(bool on) {
    if (desktop_shared == on)
        return;
    desktop_shared = on;
    if (on) {
        // A restore request can change a hidden window's iconic state even
        // when its request to become visible is suppressed.
        restore_main = !IsWindowVisible(window) ? SW_HIDE
                       : IsIconic(window)       ? SW_SHOWMINNOACTIVE
                       : IsZoomed(window)       ? SW_SHOWMAXIMIZED
                                                : SW_SHOWNOACTIVATE;
        pressed.clear();
        if (GetCapture() == window)
            ReleaseCapture();
        ShowWindow(window, SW_HIDE);
        assist_shared();
    } else if (const int state = std::exchange(restore_main, SW_HIDE); state != SW_HIDE && !exiting)
        ShowWindow(window, state == SW_SHOWMAXIMIZED && IsZoomed(window) ? SW_SHOWNA : state);
}

void Window::show() {
    if (desktop_shared) {
        if (strip)
            reveal_strip();
        return;
    }
    if (testing)
        return;
    ShowWindow(window, IsIconic(window) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(window);
}

void Window::tray(bool on) {
    NOTIFYICONDATAW item{sizeof(item)};
    item.hWnd = window;
    item.uID = 1;
    item.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    item.uCallbackMessage = tray_message;
    item.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(101));
    wcscpy_s(item.szTip, L"NestLink");
    auto ok = Shell_NotifyIconW(on ? NIM_ADD : NIM_DELETE, &item);
    // TaskbarCreated can also be broadcast for a primary DPI change
    // while Explorer still owns the existing icon.
    if (on && !ok)
        ok = Shell_NotifyIconW(NIM_MODIFY, &item);
    tray_present = on && ok;
}

HMENU Window::make_tray_menu() const {
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return nullptr;
    AppendMenuW(menu, MF_STRING, 1, desktop_shared ? L"展开共享卡片" : L"打开 NestLink");
    if (runtime.call != CallState::idle)
        AppendMenuW(menu, MF_STRING, 2, L"结束远控");
    if (runtime.network)
        AppendMenuW(menu, MF_STRING, 3, L"断开组网");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 4, L"退出 NestLink");
    return menu;
}

void Window::tray_menu() {
    const auto menu = make_tray_menu();
    if (!menu)
        return;
    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(window);
    auto id = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, window, nullptr);
    DestroyMenu(menu);
    if (id == 1)
        show();
    if (id == 2)
        runtime.end();
    if (id == 3)
        runtime.leave();
    if (id == 4) {
        exiting = true;
        PostMessageW(window, WM_CLOSE, 0, 0);
    }
    invalidate();
}

LRESULT CALLBACK Window::edit_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ptr) {
    auto self = reinterpret_cast<Window*>(ptr);
    if (msg == WM_KEYDOWN && (wp == VK_TAB || wp == VK_ESCAPE || wp == VK_RETURN)) {
        if (wp == VK_TAB || !(lp & (1L << 30)))
            self->key(wp);
        return 0;
    }
    if (msg == WM_CHAR && (wp == VK_TAB || wp == VK_ESCAPE || wp == VK_RETURN))
        return 0;
    if (msg == WM_SETFOCUS || msg == WM_KILLFOCUS) {
        if (msg == WM_SETFOCUS)
            self->focused.clear();
        self->invalidate();
    }
    if (msg == WM_NCDESTROY)
        RemoveWindowSubclass(wnd, edit_proc, id);
    return DefSubclassProc(wnd, msg, wp, lp);
}

LRESULT CALLBACK Window::procedure(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Window*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->window = wnd;
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self) {
        try {
            return self->handle(msg, wp, lp);
        } catch (const std::exception&) {
            if (msg == WM_CREATE)
                return -1;
            if (msg != WM_DESTROY) {
                self->exiting = true;
                PostMessageW(wnd, WM_CLOSE, 0, 0);
            }
            return 0;
        }
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}

LRESULT Window::handle(UINT msg, WPARAM wp, LPARAM lp) {
    if (auto done = caption_press.handle(window, msg, wp, lp))
        return *done;
    if (taskbar_created && msg == taskbar_created) {
        tray(true);
        return 0;
    }
    switch (msg) {
        case WM_CREATE:
            setup();
            return 0;
        case WM_SYSCOMMAND:
            // A caption or taskbar request may already be queued when sharing starts.
            // DefWindowProc would make the hidden host visible, even for Minimize.
            if (desktop_shared) {
                switch (wp & 0xfff0) {
                    case SC_RESTORE:
                    case SC_MAXIMIZE:
                        show(); // reveal the sharing card only
                        return 0;
                    case SC_MINIMIZE:
                        return 0;
                }
            }
            break;
        case WM_WINDOWPOSCHANGING: {
            auto& flags = reinterpret_cast<WINDOWPOS*>(lp)->flags;
            if (desktop_shared && (flags & SWP_SHOWWINDOW))
                flags = (flags & ~SWP_SHOWWINDOW) | SWP_NOACTIVATE;
            break;
        }
        case WM_WINDOWPOSCHANGED:
            // SWP_NOSENDCHANGING skips the earlier notification.
            if (desktop_shared && (reinterpret_cast<WINDOWPOS*>(lp)->flags & SWP_SHOWWINDOW) &&
                IsWindowVisible(window))
                ShowWindow(window, SW_HIDE);
            break;
        case WM_GETMINMAXINFO: {
            int dpi = static_cast<int>(GetDpiForWindow(window));
            auto info = reinterpret_cast<MINMAXINFO*>(lp);
            info->ptMinTrackSize = {std::min(GetSystemMetrics(SM_CXSCREEN), MulDiv(788, dpi, 96)),
                                    std::min(GetSystemMetrics(SM_CYSCREEN) - 40, MulDiv(576, dpi, 96))};
            return 0;
        }
        case WM_SIZE:
            if (wp != SIZE_MINIMIZED)
                invalidate();
            return 0;
        case WM_DPICHANGED: {
            auto r = reinterpret_cast<RECT*>(lp);
            SetWindowPos(window, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            invalidate();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            auto dc = BeginPaint(window, &ps);
            paint(dc, GetDpiForWindow(window));
            EndPaint(window, &ps);
            return 0;
        }
        case WM_CTLCOLORSTATIC: {
            if (std::find(std::begin(edits), std::end(edits), reinterpret_cast<HWND>(lp)) ==
                std::end(edits))
                break;
            auto dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(83, 87, 112));
            SetBkColor(dc, RGB(246, 247, 251));
            SetDCBrushColor(dc, RGB(246, 247, 251));
            return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
        }

        case WM_CTLCOLOREDIT: {
            auto dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(33, 34, 53));
            SetBkColor(dc, RGB(255, 255, 255));
            return reinterpret_cast<LRESULT>(GetStockObject(WHITE_BRUSH));
        }
        case WM_COMMAND:
            if (HIWORD(wp) == EN_CHANGE) {
                if (modal == Modal::assist && assist_ui.tab == guest::Tab::view &&
                    (reinterpret_cast<HWND>(lp) == edits[0] || reinterpret_cast<HWND>(lp) == edits[1]) &&
                    GetWindowTextLengthW(edits[2])) {
                    assist_ui.needs_password = true;
                    set_edit(2, L"");
                    mask_secret(true);
                }
                validation.clear();
                assist_ui.invalid = -1;
                assist_ui.done.clear();
                assist_ui.closed = false;
                invalidate();
            }
            return 0;
        case WM_MOUSEMOVE: {
            if (!tracking) {
                TRACKMOUSEEVENT watch{sizeof(watch), TME_LEAVE, window, 0};
                tracking = TrackMouseEvent(&watch) != FALSE;
            }
            auto over = hit({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            if (hover != over) {
                hover = over;
                invalidate();
            }
            SetCursor(LoadCursorW(nullptr, over.empty() ? IDC_ARROW : IDC_HAND));
            return 0;
        }
        case WM_MOUSELEAVE:
            hover.clear();
            tracking = false;
            invalidate();
            return 0;
        case WM_LBUTTONDOWN: {
            if (runtime.hosting() && !local_input())
                return 0;
            SetFocus(window);
            pressed = hit({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            focused.clear();
            SetCapture(window);
            invalidate();
            return 0;
        }
        case WM_LBUTTONUP: {
            bool local = !runtime.hosting() || local_input();
            auto over = hit({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            auto action = std::exchange(pressed, {});
            ReleaseCapture();
            if (local && !over.empty() && action == over)
                command(over);
            invalidate();
            return 0;
        }
        case WM_CAPTURECHANGED:
            pressed.clear();
            return 0;
        case WM_MOUSEWHEEL:
            if (modal == Modal::none) {
                scroll = std::clamp(scroll - GET_WHEEL_DELTA_WPARAM(wp) * 0.6f, 0.f, max_scroll);
                invalidate();
            }
            return 0;
        case WM_KEYDOWN:
            // A held activation key cannot press a new action after the dialog changes.
            if (!(lp & (1L << 30)) || (wp != VK_RETURN && wp != VK_SPACE && wp != VK_ESCAPE))
                key(wp);
            return 0;
        case tick_message:
        case WM_TIMER: {
            if (msg == WM_TIMER && (wp != 1 || pulse.active()))
                break;
            Pulse::Turn turn(pulse);
            if (!turn)
                return 0;
            auto previous = runtime.status;
            auto interval = runtime.tick();
            if (copy_progress.active()) {
                copy_progress.tick();
                interval = std::min(interval, 100u);
            }
            turn.next(interval);
            if (!pulse.active() && interval != timer_ms && !testing &&
                SetTimer(window, 1, interval, nullptr))
                timer_ms = interval;
            if (visitor)
                InvalidateRect(visitor, nullptr, FALSE);
            if (strip) {
                auto activity = runtime.file_activity();
                if (activity != strip_activity ||
                    (strip_notice != Clock::time_point{} && Clock::now() >= strip_notice)) {
                    strip_activity = activity;
                    if (Clock::now() >= strip_notice)
                        strip_notice = {};
                    InvalidateRect(strip, nullptr, FALSE);
                }
            }
            if (runtime.status != previous)
                invalidate();
            if (!toast.empty() && Clock::now() >= toast_until) {
                toast.clear();
                invalidate();
            }
            return 0;
        }
        case WM_CLIPBOARDUPDATE:
            runtime.clipboard_changed();
            return 0;
        case WM_DEVICECHANGE:
            if (!testing)
                runtime.retry_settings();
            break;
        case WM_DISPLAYCHANGE:
            runtime.display_changed();
            pulse.wake();
            break;
        case WM_WTSSESSION_CHANGE:
            if (wp == WTS_SESSION_LOGOFF)
                runtime.shutdown();
            else
                runtime.desktop_changed();
            pulse.wake();
            return 0;
        case WM_POWERBROADCAST:
            if (wp == PBT_APMSUSPEND)
                runtime.suspend();
            if (wp == PBT_APMRESUMEAUTOMATIC)
                runtime.reconnect();
            return TRUE;
        case dispatch_message:
            runtime.dispatch();
            return 0;
        case bring_message:
            show();
            return 0;
        case WM_APP + 23:
            runtime.end();
            return 0;
        case tray_message:
            if (lp == WM_LBUTTONUP)
                show();
            else if (lp == WM_RBUTTONUP)
                tray_menu();
            return 0;
        case WM_CLOSE:
            if (desktop_shared && !exiting)
                return 0;
            if (!exiting && !testing && can_hide()) {
                if (modal == Modal::assist)
                    set_modal(Modal::none);
                ShowWindow(window, SW_HIDE);
                NOTIFYICONDATAW item{sizeof(item)};
                item.hWnd = window;
                item.uID = 1;
                item.uFlags = NIF_INFO;
                wcscpy_s(item.szInfoTitle, L"NestLink 已最小化到托盘");
                wcscpy_s(item.szInfo, L"连接继续运行。右键点击托盘图标可以完全退出。");
                Shell_NotifyIconW(NIM_MODIFY, &item);
                return 0;
            }
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            exiting = true;
            pulse.stop();
            KillTimer(window, 1);
            if (!testing) {
                tray(false);
                WTSUnRegisterSessionNotification(window);
            }
            show_visitor(false);
            show_strip(false);
            file_window.close();
            copy_progress.detach();
            viewer.close();
            runtime.shutdown();
            if (font) {
                DeleteObject(font);
                font = nullptr;
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(window, msg, wp, lp);
}
} // namespace nl::win
