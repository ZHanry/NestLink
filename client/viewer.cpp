#include "viewer.hpp"
#include <windowsx.h>

namespace nl::win {
using namespace palette;

void Viewer::open(const wstring& peer, std::function<void(Json)> send, std::function<void()> stop) {
    close();
    input = std::move(send);
    end = std::move(stop);
    name = peer;
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(101));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"NestLink.Viewer";
    RegisterClassExW(&wc);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = (work.right - work.left) * 9 / 10, h = (work.bottom - work.top) * 9 / 10;
    auto handle = CreateWindowExW(0, wc.lpszClassName, (peer + L"  ·  NestLink").c_str(),
                                  WS_OVERLAPPEDWINDOW, work.left + (work.right - work.left - w) / 2,
                                  work.top + (work.bottom - work.top - h) / 2, w, h, nullptr, nullptr,
                                  wc.hInstance, this);
    if (!handle || !SetTimer(handle, 1, 12, nullptr)) {
        end();
        return;
    }
    ShowWindow(handle, SW_SHOWNORMAL);
    SetForegroundWindow(handle);
}

void Viewer::sync(bool operate, bool hidden, bool offline, const wstring& path, int selected, int count,
                  const wstring& transfer, const string& state) {
    const bool switched = desktop != state;
    if (switched)
        picture = {};
    desktop = state;
    share = transfer;
    control = operate;
    locked = hidden;
    recovering = offline;
    route = path;
    displays = count;
    if (locked || recovering || monitor != selected)
        picture = {};
    if (switched || !control || locked || recovering || monitor != selected) {
        pending_move = drag = false;
        last_x = last_y = -1;
        if (window && GetCapture() == window)
            ReleaseCapture();
    }
    monitor = selected;
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

void Viewer::show(Picture p) {
    if (!window)
        return;
    picture = std::move(p);
    InvalidateRect(window, nullptr, FALSE);
    if (!IsIconic(window))
        UpdateWindow(window);
}

void Viewer::close() {
    if (window)
        DestroyWindow(window);
    window = nullptr;
    picture = {};
    full = drag = pending_move = false;
    content = {};
    last_x = last_y = -1;
}

void Viewer::toggle() {
    if (!full) {
        GetWindowRect(window, &restore);
        MONITORINFO info{sizeof(info)};
        GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info);
        auto r = info.rcMonitor;
        SetWindowLongPtrW(window, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(window, HWND_TOP, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED);
    } else {
        SetWindowLongPtrW(window, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPos(window, HWND_NOTOPMOST, restore.left, restore.top, restore.right - restore.left,
                     restore.bottom - restore.top, SWP_FRAMECHANGED);
    }
    full = !full;
    InvalidateRect(window, nullptr, FALSE);
}

void Viewer::paint(HDC dc) {
    RECT bounds{};
    GetClientRect(window, &bounds);
    auto dpi = GetDpiForWindow(window);
    auto scale = static_cast<float>(dpi) / 96;
    header = MulDiv(48, dpi, 96);
    int w = bounds.right, h = bounds.bottom - header;
    if (w <= 0 || h <= 0)
        return;
    int pw = 0, ph = 0;
    if (picture.width) {
        double factor = std::min(double(w) / picture.width, double(h) / picture.height);
        pw = std::max(1, int(picture.width * factor));
        ph = std::max(1, int(picture.height * factor));
    }
    RECT updated{(w - pw) / 2, header + (h - ph) / 2, (w - pw) / 2 + pw, header + (h - ph) / 2 + ph};
    bool redraw = memcmp(&updated, &content, sizeof(RECT)) != 0 || !picture.width;
    content = updated;
    if (redraw) {
        auto background = CreateSolidBrush(RGB(22, 22, 36));
        FillRect(dc, &bounds, background);
        DeleteObject(background);
    } else {
        auto background = CreateSolidBrush(RGB(22, 22, 36));
        for (auto area :
             {RECT{0, header, w, content.top}, RECT{0, content.top, content.left, content.bottom},
              RECT{content.right, content.top, w, content.bottom},
              RECT{0, content.bottom, w, bounds.bottom}})
            FillRect(dc, &area, background);
        DeleteObject(background);
    }
    if (picture.width) {
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = static_cast<LONG>(picture.width);
        info.bmiHeader.biHeight = -static_cast<LONG>(picture.height);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, nullptr);
        StretchDIBits(dc, content.left, content.top, pw, ph, 0, 0, picture.width, picture.height,
                      picture.bgra.data(), &info, DIB_RGB_COLORS, SRCCOPY);
    }
    RECT bar{0, 0, w, picture.width ? header : bounds.bottom};
    float width = w / scale;
    canvas.begin(dc, bar, static_cast<float>(dpi));
    if (!picture.width) {
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, 0, width, bounds.bottom / scale},
                    recovering ? L"网络暂时中断，正在恢复会话…"
                    : desktop == "negotiating"
                        ? (route == L"直连失败"
                               ? L"直连失败。请检查双方网络是否允许 UDP，可在连接质量中重试。"
                           : route == L"直连不可用" ? L"直连不可用，请检查所选网卡"
                                                    : L"正在建立直连…")
                    : desktop == "console"            ? L"正在连接 Windows 登录界面…"
                    : desktop == "offline"            ? L"等待对方的 Windows 用户会话恢复"
                    : desktop == "secure"             ? L"请在对方电脑完成系统确认，随后自动继续"
                    : desktop == "display"            ? L"暂时无法获取显示画面，正在重试"
                    : desktop == "lock_service"       ? L"锁屏服务暂不可用，正在自动恢复…"
                    : desktop == "lock_system"        ? L"等待 Windows 登录界面，系统确认需在本机完成"
                    : desktop == "lock_off"           ? L"被控电脑未开启锁屏连接，解锁后自动继续"
                    : desktop == "lock_authorization" ? L"当前 Windows 会话未授权，需在本机解锁"
                    : locked                          ? L"对方电脑已锁屏，解锁后自动继续"
                                                      : L"正在等待对方的画面…",
                    16, white, false, Align::center);
    }
    canvas.rect({0, 0, width, 48}, 0x25263b);
    canvas.circle(20, 24, 4, recovering ? 0xf1bf69 : 0x64dbb6);
    quality = {32, 8, 112, 32};
    canvas.rect(quality, 0x403e58, 7);
    canvas.icon(Icon::network, 42, 17, 14, 0x9be8d0);
    canvas.text({60, 8, 80, 32}, route, 13, white, true, Align::center);
    auto state = wstring(desktop == "negotiating" ? L"未连接"
                         : desktop == "console"   ? L"Windows 登录"
                         : control                ? L"可操作"
                                                  : L"仅查看");
    float remaining = width - (displays > 1 ? 557 : 467);
    if (remaining >= 42)
        canvas.text({156, 0, remaining, 48}, remaining > 170 ? state + L"   " + name : state, 13, white,
                    true);
    if (desktop != "console" && desktop != "negotiating" && !locked && !recovering) {
        float offset = displays > 1 ? 391.f : 301.f;
        canvas.rect({width - offset, 8, 80, 32}, share == L"待接收" ? purple : 0x403e58, 7);
        canvas.text({width - offset, 8, 80, 32}, share, 13, white, true, Align::center);
    }
    if (displays > 1) {
        canvas.rect({width - 301, 8, 88, 32}, 0x403e58, 7);
        canvas.text({width - 301, 8, 88, 32},
                    L"屏幕 " + std::to_wstring(monitor + 1) + L"/" + std::to_wstring(displays), 13, white,
                    true, Align::center);
    }
    canvas.icon(full ? Icon::shrink : Icon::full, width - 194, 16, 16, white);
    canvas.text({width - 172, 0, 68, 48}, full ? L"退出全屏" : L"全屏", 13, white);
    canvas.rect({width - 98, 8, 86, 32}, 0xbc3e55, 7);
    canvas.text({width - 98, 8, 86, 32}, L"结束远控", 13, white, true, Align::center);
    canvas.end();
}

void Viewer::flush_move() {
    if (std::exchange(pending_move, false) && input)
        input({{"kind", "move"}, {"x", last_x}, {"y", last_y}});
}

void Viewer::mouse(UINT msg, WPARAM wp, LPARAM lp) {
    auto x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
    if (y < header && !drag && msg != WM_MOUSEWHEEL) {
        if (msg == WM_LBUTTONDOWN) {
            auto scale = GetDpiForWindow(window) / 96.f;
            if (!recovering && input && quality.contains(x / scale, y / scale)) {
                pending_move = false;
                input({{"kind", "quality"}});
                return;
            }
            RECT r{};
            GetClientRect(window, &r);
            auto offset = MulDiv(r.right - x, 96, GetDpiForWindow(window));
            auto share_right = displays > 1 ? 311 : 221;
            if (desktop != "console" && desktop != "negotiating" && !locked && !recovering &&
                offset >= share_right && offset <= share_right + 80 && input) {
                input({{"kind", "share"}});
                return;
            }
            if (offset >= 12 && offset <= 98)
                end();
            else if (offset > 102 && offset <= 204)
                toggle();
            else if (offset >= 213 && offset <= 301 && displays > 1 && input)
                input({{"kind", "select"}, {"screen", (monitor + 1) % displays}});
        }
        return;
    }
    if (!picture.width || !input || !control || recovering || locked)
        return;
    if (msg == WM_MOUSEWHEEL) {
        flush_move();
        input({{"kind", "wheel"}, {"delta", GET_WHEEL_DELTA_WPARAM(wp)}});
        return;
    }
    auto w = content.right - content.left, h = content.bottom - content.top;
    if (w < 2 || h < 2 || (!drag && !PtInRect(&content, {x, y})))
        return;
    int rx = std::clamp(MulDiv(x - content.left, 65535, w - 1), 0, 65535);
    int ry = std::clamp(MulDiv(y - content.top, 65535, h - 1), 0, 65535);
    if (msg == WM_MOUSEMOVE) {
        if (last_x == rx && last_y == ry)
            return;
        last_x = rx;
        last_y = ry;
        // Sample the most recent position at display speed, even with high-polling mice.
        pending_move = true;
        return;
    }
    int key = msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP
                  ? 0
                  : (msg == WM_MBUTTONDOWN || msg == WM_MBUTTONUP ? 1 : 2);
    bool down = msg == WM_LBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_RBUTTONDOWN;
    pending_move = false;
    last_x = rx;
    last_y = ry;
    if (down) {
        SetCapture(window);
        drag = true;
    } else if (!(wp & (MK_LBUTTON | MK_RBUTTON | MK_MBUTTON))) {
        drag = false;
        ReleaseCapture();
    }
    input({{"kind", "button"}, {"x", rx}, {"y", ry}, {"button", key}, {"down", down}});
}

LRESULT CALLBACK Viewer::procedure(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Viewer*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Viewer*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->window = wnd;
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self)
        return self->handle(msg, wp, lp);
    return DefWindowProcW(wnd, msg, wp, lp);
}

LRESULT Viewer::handle(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            auto dc = BeginPaint(window, &ps);
            paint(dc);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_SIZE:
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_TIMER:
            flush_move();
            return 0;
        case WM_GETMINMAXINFO:
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {MulDiv(565, GetDpiForWindow(window), 96),
                                                                 320};
            return 0;
        case WM_CLOSE:
            end();
            return 0;
        case WM_CAPTURECHANGED:
            if (!drag)
                return 0;
            [[fallthrough]];
        case WM_KILLFOCUS:
            pending_move = false;
            last_x = last_y = -1;
            if (input)
                input({{"kind", "reset"}});
            drag = false;
            if (GetCapture() == window)
                ReleaseCapture();
            return 0;
        case WM_MOUSEMOVE:
        case WM_LBUTTONDOWN:
        case WM_MBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_MBUTTONUP:
        case WM_RBUTTONUP:
        case WM_MOUSEWHEEL:
            mouse(msg, wp, lp);
            return 0;
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_SYSKEYDOWN:
        case WM_SYSKEYUP: {
            bool down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            if (wp == VK_F11) {
                if (down && !(lp & (1 << 30)))
                    toggle();
                return 0;
            }
            if (wp == VK_F4 && (lp & (1 << 29))) {
                if (down)
                    end();
                return 0;
            }
            flush_move();
            if (picture.width && input && control && !recovering && !locked)
                input({{"kind", "key"},
                       {"key", static_cast<unsigned>(wp)},
                       {"down", down},
                       {"extended", bool(lp & (1 << 24))}});
            return 0;
        }
        case WM_DPICHANGED: {
            auto r = reinterpret_cast<RECT*>(lp);
            SetWindowPos(window, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER);
            return 0;
        }
    }
    return DefWindowProcW(window, msg, wp, lp);
}
} // namespace nl::win
