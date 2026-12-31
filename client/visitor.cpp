
#include "ui.hpp"
#include <windowsx.h>

namespace nl::win {
namespace {
constexpr Box reject_box{22, 184, 88, 38};
constexpr Box view_box{120, 184, 108, 38};
constexpr Box allow_box{238, 184, 124, 38};

int action_at(HWND window, LPARAM pos) {
    auto scale = GetDpiForWindow(window) / 96.f;
    auto x = GET_X_LPARAM(pos) / scale, y = GET_Y_LPARAM(pos) / scale;
    int index = 0;
    for (auto& area : {reject_box, view_box, allow_box}) {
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
    const bool anonymous = runtime.temporary && runtime.peer_user == "@guest";
    const auto seconds = std::max<int64_t>(
        0, std::chrono::duration_cast<std::chrono::seconds>(visitor_deadline - Clock::now()).count());
    const auto print = runtime.fingerprint();

    c.rect({0, 0, 384, 244}, white);
    c.stroke({0.6f, 0.6f, 382.8f, 242.8f}, 0xccc4ed, 0, 1.2f);

    c.brand(21, 17, 25);
    wstring title = anonymous ? L"访客协助请求" : runtime.temporary ? L"临时协助请求" : L"远程控制请求";
    if (runtime.web_peer)
        title += L"（网页）";
    c.text({55, 11, 190, 38}, title, 16, ink, true);
    c.text({248, 11, 114, 38}, std::to_wstring(seconds) + L" 秒后拒绝", 12, seconds <= 10 ? amber : mid,
           false, Align::right);

    c.text({22, 50, 340, 26},
           anonymous ? wstring(L"跨服务器或免登录访客 · 身份未验证")
                     : wide(runtime.peer_user) + L"  ·  " + wide(runtime.peer),
           15, anonymous ? amber : ink, true);

    const Box code{22, 80, 340, 40};
    c.rect(code, backdrop, 10);
    c.stroke(code, palette::line, 10);
    c.text({36, 80, 48, 40}, L"安全码", 13, mid);
    c.text({88, 80, 262, 40}, print.empty() ? wstring(L"正在获取…") : wide(print), 15,
           print.empty() ? mid : purple, true);

    c.text({22, 126, 340, 22},
           runtime.administrator ? L"管理员模式下，允许操作也能控制已提权的应用。"
                                 : L"对方可查看屏幕。允许操作后，还能使用键盘和鼠标。",
           12.5f, runtime.administrator ? amber : mid);
    c.text({22, 148, 340, 22}, L"请先与对方核对安全码，授权仅限本次会话。", 12.5f, mid);

    for (const auto& box : {reject_box, view_box})
        c.stroke(box, palette::line, 8, 1.2f);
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
            self->show_visitor(false);
            self->runtime.answer(item != 1, item == 3);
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
