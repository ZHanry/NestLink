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
    wc.lpfnWndProc = strip_proc;
    RegisterClassExW(&wc);
    wc.lpszClassName = L"NestLink.Visitor";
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
    runtime.notify = [this](const Json& j) { event(j); };
    runtime.frame = [this](Picture&& p) { viewer.show(std::move(p)); };
    if (!testing) {
        runtime.init(window, system_clipboard(window));
        WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION);
        taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
        tray(true);
        SetTimer(window, 1, timer_ms, nullptr);
    }
    remember = runtime.profile.remember;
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
    if (!runtime.signed_in()) {
        set_edit(0, wide(runtime.profile.address));
        set_edit(1, wide(runtime.profile.user));
        SendMessageW(edits[2], EM_SETPASSWORDCHAR, L'\x25cf', 0);
        show_password = false;
    }
}

void Window::show() {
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
    tray_present = on && ok;
}

void Window::tray_menu() {
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, 1, L"打开 NestLink");
    if (runtime.call != CallState::idle)
        AppendMenuW(menu, MF_STRING, 2, L"结束远控");
    if (runtime.network)
        AppendMenuW(menu, MF_STRING, 3, L"断开组网");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 4, L"退出 NestLink");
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

void Window::show_strip(bool on) {
    strip_down = StripAction::none;
    if (strip) {
        DestroyWindow(strip);
        strip = nullptr;
    }
    if (!on || testing)
        return;
    auto dpi = GetDpiForSystem();
    int w = std::min(GetSystemMetrics(SM_CXSCREEN), MulDiv(610, dpi, 96)), h = MulDiv(46, dpi, 96);
    strip =
        CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"NestLink.Sharing",
                        L"NestLink 正在共享屏幕", WS_POPUP | WS_VISIBLE,
                        (GetSystemMetrics(SM_CXSCREEN) - w) / 2, 0, w, h, nullptr, nullptr, instance, this);
    if (!strip)
        PostMessageW(window, WM_APP + 23, 0, 0);
}

LRESULT CALLBACK Window::strip_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Window*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self) {
        RECT r{};
        GetClientRect(wnd, &r);
        const float dpi = static_cast<float>(GetDpiForWindow(wnd));
        const float w = r.right * 96 / dpi;
        const Box finish{w - 94, 7, 86, 32}, permission{w - 194, 7, 92, 32}, share{w - 274, 7, 72, 32};
        const auto quality = w < 540 ? Box{w - 318, 7, 36, 32} : Box{w - 410, 7, 128, 32};
        if (msg == WM_CLOSE) {
            self->runtime.end();
            return 0;
        }
        if (msg == WM_CANCELMODE || msg == WM_CAPTURECHANGED)
            self->strip_down = StripAction::none;
        if (msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP) {
            const float x = GET_X_LPARAM(lp) * 96 / dpi, y = GET_Y_LPARAM(lp) * 96 / dpi;
            const auto hit = finish.contains(x, y)       ? StripAction::finish
                             : permission.contains(x, y) ? StripAction::permission
                             : share.contains(x, y)      ? StripAction::share
                             : quality.contains(x, y)    ? StripAction::quality
                                                         : StripAction::none;
            if (msg == WM_LBUTTONDOWN) {
                self->strip_down = hit == StripAction::finish || local_input() ? hit : StripAction::none;
                if (self->strip_down != StripAction::none)
                    SetCapture(wnd);
                return 0;
            }
            const auto pressed = std::exchange(self->strip_down, StripAction::none);
            if (GetCapture() == wnd)
                ReleaseCapture();
            if (hit == StripAction::none || pressed != hit)
                return 0;
            if (hit == StripAction::finish)
                self->runtime.end();
            else if (local_input()) {
                if (hit == StripAction::permission)
                    self->runtime.permission(!self->runtime.controlling);
                else if (hit == StripAction::share)
                    self->runtime.share_menu(wnd);
                else if (hit == StripAction::quality)
                    self->command("quality");
            }
            self->invalidate();
            return 0;
        }
        if (msg == WM_SETCURSOR) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return TRUE;
        }
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            auto dc = BeginPaint(wnd, &ps);
            Canvas c;
            c.begin(dc, r, dpi);
            c.rect({0, 0, w, 46}, 0x30273e);
            c.circle(17, 23, 4, 0xfe8494);
            auto& rt = self->runtime;
            auto detail = rt.call == CallState::recovering ? L"等待重连"
                          : rt.controlling                 ? L"正在控制"
                                                           : L"仅查看";
            c.text({29, 0, quality.x - 36, 46}, wstring(detail) + L" · " + wide(rt.peer), 13,
                   palette::white, true);
            c.rect(quality, 0x544861, 7);
            if (quality.w < 60)
                c.icon(Icon::network, quality.x + 9, 14, 18, palette::white);
            else
                c.text(quality, rt.route_label(), 13, palette::white, true, Align::center);
            c.rect(share, rt.transfer_label() == L"待接收" ? palette::purple : 0x544861, 7);
            c.text(share, rt.transfer_label() == L"传递" ? L"传输" : rt.transfer_label(), 13,
                   palette::white, true, Align::center);
            c.rect(permission, 0x544861, 7);
            c.text(permission, rt.controlling ? L"收回键鼠" : L"允许操作", 13, palette::white, true,
                   Align::center);
            c.rect(finish, 0xc93959, 7);
            c.text(finish, L"结束远控", 13, palette::white, true, Align::center);
            c.end();
            EndPaint(wnd, &ps);
            return 0;
        }
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}

LRESULT CALLBACK Window::edit_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ptr) {
    auto self = reinterpret_cast<Window*>(ptr);
    if (msg == WM_KEYDOWN && (wp == VK_TAB || wp == VK_ESCAPE || wp == VK_RETURN)) {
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
    if (taskbar_created && msg == taskbar_created) {
        tray(true);
        return 0;
    }
    switch (msg) {
        case WM_CREATE:
            setup();
            return 0;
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
            paint(dc);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_CTLCOLOREDIT: {
            auto dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(33, 34, 53));
            SetBkColor(dc, RGB(255, 255, 255));
            return reinterpret_cast<LRESULT>(GetStockObject(WHITE_BRUSH));
        }
        case WM_COMMAND:
            if (HIWORD(wp) == EN_CHANGE) {
                validation.clear();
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
            key(wp);
            return 0;
        case WM_TIMER: {
            auto previous = runtime.status;
            if (auto interval = runtime.tick();
                interval != timer_ms && !testing && SetTimer(window, 1, interval, nullptr))
                timer_ms = interval;
            if (visitor)
                InvalidateRect(visitor, nullptr, FALSE);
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
        case WM_WTSSESSION_CHANGE:
            if (wp == WTS_SESSION_LOGOFF)
                runtime.shutdown();
            else
                runtime.desktop_changed();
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
            if (!exiting && !testing && tray_present && runtime.signed_in()) {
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
            KillTimer(window, 1);
            if (!testing) {
                tray(false);
                WTSUnRegisterSessionNotification(window);
            }
            show_visitor(false);
            show_strip(false);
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
