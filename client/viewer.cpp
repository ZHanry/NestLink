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
        MONITORINFO monitor{sizeof(monitor)};
        GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &monitor);
        auto r = monitor.rcMonitor;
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
        canvas.text({0, 0, width, bounds.bottom / scale}, L"正在等待对方的画面…", 16, white, false,
                    Align::center);
    }
    canvas.rect({0, 0, width, 48}, 0x25263b);
    canvas.circle(20, 24, 4, 0x64dbb6);
    canvas.text({34, 0, width - 260, 48}, name, 14, white, true);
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
            RECT r{};
            GetClientRect(window, &r);
            auto offset = MulDiv(r.right - x, 96, GetDpiForWindow(window));
            if (offset >= 12 && offset <= 98)
                end();
            else if (offset > 102 && offset <= 204)
                toggle();
        }
        return;
    }
    if (!picture.width || !input)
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
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {480, 320};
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
            if (picture.width && input)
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
