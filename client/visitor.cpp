
#include "ui.hpp"
#include <windowsx.h>

namespace nl::win {
namespace {
constexpr Box remember_box{22, 136, 342, 31};
constexpr Box reject_box{22, 184, 88, 38};
constexpr Box view_box{120, 184, 108, 38};
constexpr Box allow_box{238, 184, 124, 38};

int action_at(HWND window, LPARAM pos) {
    auto scale = GetDpiForWindow(window) / 96.f;
    auto x = GET_X_LPARAM(pos) / scale, y = GET_Y_LPARAM(pos) / scale;
    int index = 0;
    for (auto& area : {remember_box, reject_box, view_box, allow_box}) {
        ++index;
        if (area.contains(x, y))
            return index;
    }
    return 0;
}
} // namespace

void Window::show_visitor(bool on) {
    if (visitor)
        DestroyWindow(std::exchange(visitor, nullptr));
    if (!on || testing)
        return;
    remember_visitor = false;
    visitor_down = 0;
    visitor_deadline = Clock::now() + 32s;
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    auto dpi = GetDpiForSystem();
    int w = MulDiv(384, dpi, 96), h = MulDiv(244, dpi, 96), margin = MulDiv(16, dpi, 96);
    visitor = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"NestLink.Visitor",
                              L"NestLink 远控请求", WS_POPUP, work.right - w - margin,
                              work.bottom - h - margin, w, h, nullptr, nullptr, instance, this);
    if (!visitor) {
        runtime.answer(false);
        return;
    }
    ShowWindow(visitor, SW_SHOWNOACTIVATE);
}

void Window::paint_visitor(Canvas& c) {
    using namespace palette;
    c.rect({0, 0, 384, 244}, white);
    c.stroke({0.6f, 0.6f, 382.8f, 242.8f}, 0xccc4ed, 0, 1.2f);
    c.brand(21, 18, 25);
    c.text({55, 12, 210, 38}, runtime.temporary ? L"临时协助请求" : L"远程控制请求", 16, ink, true);
    auto seconds = std::max<int64_t>(
        0, std::chrono::duration_cast<std::chrono::seconds>(visitor_deadline - Clock::now()).count());
    c.text({242, 12, 119, 38}, std::to_wstring(seconds) + L" 秒后拒绝", 12, muted, false, Align::right);
    c.text({22, 53, 340, 26},
           wide(runtime.peer) + L"  ·  " + wide(runtime.peer_user) + (runtime.web_peer ? L"（网页）" : L""),
           15, ink, true);
    c.text({22, 80, 341, 24},
           runtime.administrator ? L"管理员模式下，允许操作也能控制已提权的应用。"
                                 : L"允许操作后，对方可以看到屏幕并使用键盘和鼠标。",
           12.5f, runtime.administrator ? amber : mid);
    c.text({22, 105, 341, 24}, L"请与对方核对安全码   " + wide(runtime.fingerprint()), 12.5f, purple, true);
    if (runtime.can_trust()) {
        c.rect({22, 143, 17, 17}, remember_visitor ? purple : white, 4);
        c.stroke({22, 143, 17, 17}, remember_visitor ? purple : muted, 4);
        if (remember_visitor)
            c.icon(Icon::check, 23, 144, 15, white);
        c.text({48, 136, 318, 31}, L"记住这台设备，以后按本次权限自动接入", 12.5f, ink);
    } else
        c.text(remember_box, L"本次授权仅适用于当前会话", 13, amber);
    for (auto& box : {reject_box, view_box})
        c.stroke(box, line, 8, 1.2f);
    c.text(reject_box, L"拒绝", 14, red, true, Align::center);
    c.text(view_box, L"仅查看", 14, ink, true, Align::center);
    c.rect(allow_box, purple, 8);
    c.text(allow_box, L"允许操作", 14, white, true, Align::center);
}

LRESULT CALLBACK Window::visitor_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Window*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self) {
        if (msg == WM_CLOSE) {
            self->runtime.answer(false);
            return 0;
        }
        if (msg == WM_MOUSEACTIVATE)
            return MA_NOACTIVATE;
        if (msg == WM_LBUTTONDOWN) {
            self->visitor_down = 0;
            if (local_input()) {
                self->visitor_down = action_at(wnd, lp);
                SetCapture(wnd);
            }
            return 0;
        }
        if (msg == WM_LBUTTONUP) {
            auto item = std::exchange(self->visitor_down, 0);
            bool local = local_input();
            ReleaseCapture();
            if (item == 0 || item != action_at(wnd, lp) || !local ||
                self->runtime.call != CallState::invited || Clock::now() >= self->visitor_deadline)
                return 0;
            if (item == 1) {
                if (self->runtime.can_trust())
                    self->remember_visitor = !self->remember_visitor;
                InvalidateRect(wnd, nullptr, FALSE);
            } else {
                self->show_visitor(false);
                self->runtime.answer(item != 2, item == 4, self->remember_visitor);
            }
            return 0;
        }
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            auto dc = BeginPaint(wnd, &ps);
            RECT r{};
            GetClientRect(wnd, &r);
            try {
                Canvas canvas;
                canvas.begin(dc, r, static_cast<float>(GetDpiForWindow(wnd)));
                self->paint_visitor(canvas);
                canvas.end();
            } catch (...) {
                PostMessageW(wnd, WM_CLOSE, 0, 0);
            }
            EndPaint(wnd, &ps);
            return 0;
        }
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
} // namespace nl::win
