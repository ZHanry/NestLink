#include "ui.hpp"
#include <windowsx.h>

namespace nl::win {
namespace {
// Keep the chevron at the same screen coordinates in both layouts. A second
// click there must never grant control or end a session.
struct StripLayout {
    Box fold, finish, permission, share, quality, status;

    StripLayout(float width, bool folded) {
        float right = width - 7;
        auto take = [&](float size) {
            Box box{right - size, 7, size, 32};
            right = box.x - 6;
            return box;
        };
        const bool compact = width < 460;
        fold = take(28);
        finish = take(compact ? 46.f : 80.f);
        if (folded)
            return;
        permission = take(compact ? 64.f : 82.f);
        share = take(compact ? 64.f : 78.f);
        quality = take(width < 560 ? 32.f : 112.f);
        status = {28, 0, right - 28, 46};
    }
};
} // namespace

RECT Window::strip_bounds(RECT work, UINT dpi, bool folded) {
    const auto gap = MulDiv(12, dpi, 96);
    const auto right = work.right - gap;
    const auto bottom = work.bottom - gap;
    return {std::max<LONG>(work.left + gap, right - MulDiv(folded ? 144 : 610, dpi, 96)),
            bottom - MulDiv(46, dpi, 96), right, bottom};
}

void Window::place_strip(HWND wnd, UINT dpi) {
    MONITORINFO monitor{sizeof(monitor)};
    if (!GetMonitorInfoW(MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY), &monitor))
        return;
    auto r = strip_bounds(monitor.rcWork, dpi, strip_folded);
    SetWindowPos(wnd, HWND_TOPMOST, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE);
    InvalidateRect(wnd, nullptr, FALSE);
}

void Window::fold_strip(bool folded) {
    if (!strip || folded == strip_folded)
        return;
    strip_folded = folded;
    strip_hover = StripAction::none;
    // On automatic expansion Stop grows to the left. Keep the original
    // press and require the pointer to still be over Stop on release.
    if (folded || strip_down != StripAction::finish) {
        strip_down = StripAction::none;
        if (GetCapture() == strip)
            ReleaseCapture();
    }
    place_strip(strip, GetDpiForWindow(strip));
}

void Window::show_strip(bool on) {
    strip_hover = strip_down = StripAction::none;
    strip_folded = false;
    strip_offer = false;
    strip_control = runtime.controlling;
    if (strip)
        DestroyWindow(std::exchange(strip, nullptr));
    if (!on || testing)
        return;
    strip =
        CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"NestLink.Sharing",
                        L"NestLink 正在共享屏幕", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr, instance, this);
    if (!strip) {
        PostMessageW(window, WM_APP + 23, 0, 0);
        return;
    }
    place_strip(strip, GetDpiForWindow(strip));
    ShowWindow(strip, SW_SHOWNOACTIVATE);
}

void Window::paint_strip(HDC dc, RECT bounds, UINT dpi) {
    using namespace palette;
    const float w = bounds.right * 96.f / dpi, h = bounds.bottom * 96.f / dpi;
    const StripLayout layout(w, strip_folded);
    const bool recovering = runtime.call == CallState::recovering;
    const auto detail = recovering ? L"重连中" : runtime.controlling ? L"受控中" : L"仅查看";
    const auto dot = recovering ? amber : red;
    Canvas c;
    c.begin(dc, bounds, static_cast<float>(dpi));
    c.rect({0, 0, w, h}, white);
    c.stroke({.5f, .5f, w - 1, h - 1}, 0xc9c9d9);
    if (strip_hover == StripAction::fold)
        c.rect(layout.fold.inset(2), lavender, 6);
    c.icon(strip_folded ? Icon::back : Icon::chevron, layout.fold.x + 5, 14, 18, purple, 2.3f);
    if (strip_folded) {
        c.circle(10, 23, 3.5f, dot);
        c.text({18, 0, 39, 46}, detail, 12, ink, true);
    } else {
        c.circle(16, 23, 4, dot);
        wstring caption = detail;
        if (layout.status.w >= 96)
            caption = wstring(recovering            ? L"等待重连"
                              : runtime.controlling ? L"正在控制"
                                                    : L"仅查看") +
                      L" · " + wide(runtime.peer);
        c.text(layout.status, caption, 13, ink, true);
        auto fill = [&](StripAction tool) { return strip_hover == tool ? 0xe4defa : 0xf1f2f7; };
        c.rect(layout.quality, fill(StripAction::quality), 7);
        if (layout.quality.w < 60)
            c.icon(Icon::network, layout.quality.x + 7, 14, 18, mid);
        else
            c.text(layout.quality, runtime.route_label(), 13, mid, false, Align::center);
        auto transfer = runtime.transfer_label();
        const bool offer = transfer == L"待接收";
        c.rect(layout.share, offer ? purple : fill(StripAction::share), 7);
        c.text(layout.share, transfer == L"传递" ? L"传输" : transfer, 13, offer ? white : ink, true,
               Align::center);
        c.rect(layout.permission, fill(StripAction::permission), 7);
        c.text(layout.permission, runtime.controlling ? L"收回键鼠" : L"允许操作", 13, ink, true,
               Align::center);
    }
    c.rect(layout.finish, strip_hover == StripAction::finish ? 0xb02c46 : red, 7);
    c.text(layout.finish, layout.finish.w < 60 ? L"结束" : L"结束远控", 13, white, true, Align::center);
    c.end();
}

LRESULT CALLBACK Window::strip_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Window*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self)
        return DefWindowProcW(wnd, msg, wp, lp);
    const auto dpi = GetDpiForWindow(wnd);
    RECT r{};
    GetClientRect(wnd, &r);
    switch (msg) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_LBUTTONDBLCLK:
            return 0;
        case WM_DISPLAYCHANGE:
        case WM_SETTINGCHANGE:
        case WM_DPICHANGED:
            self->place_strip(wnd, msg == WM_DPICHANGED ? HIWORD(wp) : dpi);
            return 0;
        case WM_CLOSE:
            self->runtime.end();
            return 0;
        case WM_CANCELMODE:
        case WM_CAPTURECHANGED:
            self->strip_down = StripAction::none;
            break;
        case WM_MOUSELEAVE:
            self->strip_hover = StripAction::none;
            InvalidateRect(wnd, nullptr, FALSE);
            return 0;
        case WM_MOUSEMOVE:
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP: {
            const StripLayout layout(r.right * 96.f / dpi, self->strip_folded);
            const float x = GET_X_LPARAM(lp) * 96.f / dpi, y = GET_Y_LPARAM(lp) * 96.f / dpi;
            const auto hit = layout.fold.contains(x, y)         ? StripAction::fold
                             : layout.finish.contains(x, y)     ? StripAction::finish
                             : layout.permission.contains(x, y) ? StripAction::permission
                             : layout.share.contains(x, y)      ? StripAction::share
                             : layout.quality.contains(x, y)    ? StripAction::quality
                                                                : StripAction::none;
            if (msg == WM_MOUSEMOVE) {
                if (self->strip_hover != hit) {
                    self->strip_hover = hit;
                    TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, wnd, 0};
                    TrackMouseEvent(&track);
                    InvalidateRect(wnd, nullptr, FALSE);
                }
                SetCursor(LoadCursorW(nullptr, hit == StripAction::none ? IDC_ARROW : IDC_HAND));
                return 0;
            }
            const bool local = local_input();
            if (msg == WM_LBUTTONDOWN) {
                self->strip_down = hit == StripAction::finish || local ? hit : StripAction::none;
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
            else if (local) {
                if (hit == StripAction::fold)
                    self->fold_strip(!self->strip_folded);
                else if (hit == StripAction::permission)
                    self->runtime.permission(!self->runtime.controlling);
                else if (hit == StripAction::share)
                    self->runtime.share_menu(wnd);
                else if (hit == StripAction::quality)
                    self->command("quality");
            }
            self->invalidate();
            return 0;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            auto dc = BeginPaint(wnd, &ps);
            try {
                self->paint_strip(dc, r, dpi);
            } catch (...) {
                PostMessageW(self->window, WM_APP + 23, 0, 0);
            }
            EndPaint(wnd, &ps);
            return 0;
        }
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
} // namespace nl::win
