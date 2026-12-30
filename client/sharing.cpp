#include "ui.hpp"
#include <windowsx.h>

namespace nl::win {

Window::StripLayout::StripLayout(float w, float h, bool folded) {
    const float edge = std::min(w, float(rail));
    arrow = {w - edge / 2, h / 2};
    if (folded) {
        fold = {0, 0, w, h};
        return;
    }
    const float tab = std::min(h, float(tab_h));
    fold = {w - edge, (h - tab) / 2, edge, tab};
    const float body_width = std::max(0.f, fold.x - 24), half = std::max(0.f, (body_width - 8) / 2);
    const float row = std::min(32.f, std::max(0.f, (h - 32) / 2));
    permission = {12, h - 12 - row, half, row};
    finish = {permission.right() + 8, permission.y, half, row};
    quality = {12, permission.y - 8 - row, half, row};
    share = {quality.right() + 8, quality.y, half, row};
    if (quality.y >= 58) {
        peer = {58, 10, body_width - 46, 23};
        status = {70, 33, body_width - 58, 19};
    }
}

Window::StripAction Window::StripLayout::hit(float x, float y) const {
    return fold.contains(x, y)         ? StripAction::fold
           : finish.contains(x, y)     ? StripAction::finish
           : permission.contains(x, y) ? StripAction::permission
           : share.contains(x, y)      ? StripAction::share
           : quality.contains(x, y)    ? StripAction::quality
                                       : StripAction::none;
}

RECT Window::strip_bounds(RECT work, UINT dpi, bool folded) {
    using L = StripLayout;
    const auto px = [dpi](int dip) { return LONG(MulDiv(dip, dpi, 96)); };
    const LONG gap = std::clamp<LONG>(work.bottom - work.top - px(L::card_h), 0, px(L::gap));
    RECT r{0, 0, work.right, work.bottom - gap};
    r.left = std::max<LONG>(work.left, r.right - px(L::card_w));
    r.top = std::max<LONG>(work.top, r.bottom - px(L::card_h));
    if (!folded)
        return r;
    const LONG card = r.bottom - r.top;
    LONG tab = std::min<LONG>(card, px(L::tab_h));
    tab += (card - tab) & 1; // Same parity: both midlines are the same pixel.
    r.left = std::max<LONG>(r.left, r.right - px(L::rail));
    r.top += (card - tab) / 2;
    r.bottom = r.top + tab;
    return r;
}

void Window::place_strip(HWND wnd, UINT dpi) {
    MONITORINFO monitor{sizeof(monitor)};
    if (!GetMonitorInfoW(MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY), &monitor))
        return;
    const auto r = strip_bounds(monitor.rcWork, dpi, strip_folded);
    // Discard stale pixels when the card changes size.
    SetWindowPos(wnd, HWND_TOPMOST, r.left, r.top, r.right - r.left, r.bottom - r.top,
                 SWP_NOACTIVATE | SWP_NOCOPYBITS);
    InvalidateRect(wnd, nullptr, FALSE);
}

void Window::fold_strip(bool folded) {
    if (!strip || folded == strip_folded)
        return;
    // No press survives a mode change. The tab has no End to keep.
    strip_metrics.close();
    strip_folded = folded;
    strip_hover = strip_down = StripAction::none;
    if (strip && GetCapture() == strip)
        ReleaseCapture();
    place_strip(strip, GetDpiForWindow(strip));
}

void Window::reveal_strip() {
    // Keep End responsive. A click already on its way must never grant
    // control when a new offer or a permission change reveals the card.
    const bool revoking = strip_down == StripAction::permission && strip_control && runtime.controlling;
    if (strip_down != StripAction::finish && !revoking) {
        strip_down = StripAction::none;
        if (strip && GetCapture() == strip)
            ReleaseCapture();
    }
    grant_ready = Clock::now() + 400ms;
    fold_strip(false);
}

void Window::show_strip(bool on) {
    strip_metrics.close();
    strip_local = strip_controller = false;
    strip_local_until = strip_notice = {};
    strip_activity = {};
    strip_hover = strip_down = StripAction::none;
    strip_folded = strip_toggled = false;
    strip_control = runtime.controlling;
    grant_ready = {};
    strip_menu_closed.reset();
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
    grant_ready = Clock::now() + 400ms;
    ShowWindow(strip, SW_SHOWNOACTIVATE);
}

void Window::strip_button(StripAction hit, UINT message, bool local, bool controller) {
    // Local presses always take precedence. A click from the other endpoint
    // cannot complete or replace a local grant, revoke or End press.
    const auto now = Clock::now();
    if (!local && strip_down != StripAction::none && strip_local)
        return;
    if (local)
        strip_local_until = now + 3s;
    if (controller &&
        (now < strip_local_until || !runtime.controlling || runtime.call != CallState::hosting))
        return;
    if (controller && hit == StripAction::permission) {
        strip_notice = now + 2s;
        InvalidateRect(strip, nullptr, FALSE);
    }
    auto remote_tool = [&] {
        return controller &&
               (hit == StripAction::quality ||
                (hit == StripAction::share && !runtime.web_peer && runtime.transfer_label() != L"待接收") ||
                (hit == StripAction::fold && (strip_folded || runtime.transfer_label() != L"待接收")));
    };
    // Never dispatch an action left over from the open card.
    if (strip_folded && hit != StripAction::fold)
        hit = StripAction::none;
    // The first click may already have changed what lies under the
    // pointer. A Windows double click is one such action, not two.
    if (message == WM_LBUTTONDOWN)
        strip_toggled = false;
    else if (message == WM_LBUTTONDBLCLK && strip_toggled)
        return;
    // A lost transport may prevent the rights notification. Never turn
    // a press on Revoke into a grant if the meaning of the button changed.
    const auto stale = [&] {
        if (hit != StripAction::permission || strip_control == runtime.controlling)
            return false;
        update_viewer();
        return true;
    };
    if (message != WM_LBUTTONUP) {
        // Discard an outside press still queued when the transfer menu
        // closed. End and revoke must always remain available.
        const auto cutoff = std::exchange(strip_menu_closed, std::nullopt);
        if (stale())
            return;
        const auto stamp = DWORD(GetMessageTime());
        const bool dismissing = cutoff && LONG(stamp - *cutoff) <= 0;
        const bool revoking = hit == StripAction::permission && strip_control;
        // A busy UI thread must not age an accidental click past the guard.
        const auto age = std::chrono::milliseconds(std::max<LONG>(0, LONG(GetTickCount() - stamp)));
        const bool ready = hit != StripAction::permission || grant_ready == Clock::time_point{} ||
                           Clock::now() - age >= grant_ready;
        // A second press can end or revoke. It cannot re-grant control
        // after a revoke, toggle the arrow twice or open another menu.
        const bool fresh = message == WM_LBUTTONDOWN && !dismissing && ready;
        const bool allowed =
            hit == StripAction::finish || (local && (revoking || fresh)) || (fresh && remote_tool());
        strip_local = local;
        strip_controller = controller;
        strip_down = allowed ? hit : StripAction::none;
        if (strip_down != StripAction::none)
            SetCapture(strip);
        return;
    }
    const bool same = strip_local == local && strip_controller == controller;
    const auto initial = std::exchange(strip_down, StripAction::none);
    if (strip && GetCapture() == strip)
        ReleaseCapture();
    if (!same || hit == StripAction::none || initial != hit || stale())
        return;
    if (hit == StripAction::finish)
        runtime.end();
    else if (!local && !remote_tool())
        return;
    else if (hit == StripAction::fold) {
        strip_toggled = true;
        fold_strip(!strip_folded);
    } else if (hit == StripAction::permission && !runtime.files_only) {
        strip_toggled = true;
        runtime.permission(!strip_control);
        if (strip && strip_control != runtime.controlling)
            update_viewer();
    } else if (hit == StripAction::share) {
        strip_metrics.close();
        if (controller) {
            runtime.request_files();
            return;
        }
        const auto owner = strip;
        runtime.share_menu(owner);
        if (strip == owner)
            strip_menu_closed = GetTickCount();
    } else if (hit == StripAction::quality && strip) {
        if (strip_metrics.is_open())
            strip_metrics.close();
        else {
            MONITORINFO monitor{sizeof(monitor)};
            RECT card{};
            if (GetMonitorInfoW(MonitorFromWindow(strip, MONITOR_DEFAULTTONEAREST), &monitor) &&
                GetWindowRect(strip, &card))
                strip_metrics.open(strip, card, monitor.rcWork, [this] { return signal(); });
        }
    }
    invalidate();
}

void Window::paint_strip(HDC dc, RECT bounds, UINT dpi) {
    using namespace palette;
    const float w = bounds.right * 96.f / dpi, h = bounds.bottom * 96.f / dpi;
    const StripLayout layout(w, h, strip_folded);
    Canvas c;
    c.begin(dc, bounds, static_cast<float>(dpi));
    const float x = layout.arrow.x - 10, y = layout.arrow.y - 10;
    if (strip_folded) {
        c.rect({0, 0, w, h}, strip_hover == StripAction::fold ? purple_dark : purple);
        c.icon(Icon::back, x, y, 20, white, 2.5f);
        c.end();
        return;
    }
    const bool recovering = runtime.call == CallState::recovering;
    c.rect({0, 0, w, h}, white);
    c.rect(layout.fold, strip_hover == StripAction::fold ? lavender : backdrop);
    c.line(layout.fold.x, layout.fold.y + 5, layout.fold.x, layout.fold.bottom() - 5, palette::line);
    c.stroke({.5f, .5f, w - 1, h - 1}, 0xc9c9d9);
    c.icon(Icon::chevron, x, y, 20, purple, 2.5f);
    if (layout.peer.w > 0) {
        c.rect({12, 13, 36, 36}, lavender, 9);
        c.icon(Icon::monitor, 20, 21, 20, purple);
        c.text(layout.peer, wide(runtime.peer), 15, ink, true);
        c.circle(61.5f, 42.5f, 3.5f, recovering ? amber : runtime.controlling ? red : green);
        const auto activity = runtime.file_activity();
        c.text(layout.status,
               recovering                                                  ? L"等待重连"
               : Clock::now() < strip_notice                               ? L"请在本机操作"
               : runtime.files_only && activity == FileActivity::listing   ? L"文件传输 · 浏览目录"
               : runtime.files_only && activity == FileActivity::sending   ? L"文件传输 · 发送中"
               : runtime.files_only && activity == FileActivity::receiving ? L"文件传输 · 接收中"
               : runtime.files_only                                        ? L"仅文件传输"
               : activity == FileActivity::listing                         ? L"受控中 · 正在浏览目录"
               : activity == FileActivity::sending                         ? L"受控中 · 正在发送文件"
               : activity == FileActivity::receiving                       ? L"受控中 · 正在接收文件"
               : runtime.session_settings.super                            ? L"受控中 · 超级屏"
               : !runtime.controlling  ? L"仅查看 · 显示屏 " + std::to_wstring(runtime.screen + 1)
               : runtime.administrator ? L"受控中 · 管理员"
                                       : L"受控中 · 显示屏 " + std::to_wstring(runtime.screen + 1),
               12, mid);
    }

    const auto fill = [&](StripAction tool) -> Color { return strip_hover == tool ? 0xe4defa : 0xf1f2f7; };
    c.rect(layout.quality, fill(StripAction::quality), 7);
    c.text(layout.quality, runtime.route_label(), 12, mid, false, Align::center);
    if (!runtime.files_only)
        c.rect(layout.permission, fill(StripAction::permission), 7);
    c.text(layout.permission,
           runtime.files_only    ? L"无键鼠权限"
           : runtime.controlling ? L"收回键鼠"
                                 : L"允许操作",
           13, runtime.files_only ? mid : ink, true, Align::center);

    const auto transfer = runtime.transfer_label();
    const bool offer = transfer == L"待接收";
    const Color solid = strip_hover == StripAction::share ? purple_dark : purple;
    c.rect(layout.share, offer ? solid : fill(StripAction::share), 7);
    c.text(layout.share,
           (transfer == L"传递" || transfer == L"剪贴板开" || transfer == L"剪贴板关") ? L"文件传输"
                                                                                       : transfer,
           13, offer ? white : ink, true, Align::center);

    c.rect(layout.finish, strip_hover == StripAction::finish ? 0xb02c46 : red, 7);
    c.text(layout.finish, runtime.files_only ? L"结束传输" : L"结束远控", 13, white, true, Align::center);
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
        case WM_ERASEBKGND:
            return 1;
        case WM_DISPLAYCHANGE:
        case WM_SETTINGCHANGE:
        case WM_DPICHANGED:
            self->strip_metrics.close();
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
        case WM_LBUTTONDBLCLK:
        case WM_LBUTTONUP: {
            const StripLayout layout(r.right * 96.f / dpi, r.bottom * 96.f / dpi, self->strip_folded);
            const auto hit = layout.hit(GET_X_LPARAM(lp) * 96.f / dpi, GET_Y_LPARAM(lp) * 96.f / dpi);
            if (msg != WM_MOUSEMOVE) {
                const bool local = local_input();
                self->strip_button(hit, msg, local, !local && self->runtime.card_control());
                return 0;
            }
            if (self->strip_hover != hit) {
                self->strip_hover = hit;
                TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, wnd, 0};
                TrackMouseEvent(&track);
                InvalidateRect(wnd, nullptr, FALSE);
            }
            SetCursor(LoadCursorW(nullptr, hit == StripAction::none ? IDC_ARROW : IDC_HAND));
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
