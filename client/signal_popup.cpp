#include "signal_popup.hpp"
#include <dwmapi.h>

namespace nl::win {
RECT SignalPopup::bounds(RECT anchor, RECT area, UINT dpi) {
    const auto px = [dpi](int dip) { return LONG(MulDiv(dip, int(dpi), 96)); };
    const LONG w = px(width), h = px(height), m = px(margin);
    const LONG left = std::max<LONG>(
        area.left + m, std::min<LONG>((anchor.left + anchor.right - w) / 2, area.right - m - w));
    LONG top = anchor.bottom + px(gap);
    if (top + h > area.bottom - m) {
        const LONG above = anchor.top - px(gap) - h;
        top = above >= area.top + m ? above : std::max<LONG>(area.top + m, area.bottom - m - h);
    }
    return {left, top, left + w, top + h};
}

bool SignalPopup::contains(POINT screen) const {
    RECT r{};
    return window && GetWindowRect(window, &r) && PtInRect(&r, screen);
}

bool SignalPopup::open(HWND owner, RECT anchor, RECT area, std::function<SignalView()> read) {
    close();
    if (!owner || !read)
        return false;
    source = std::move(read);
    view = source();
    dpi = GetDpiForWindow(owner);
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"NestLink.Signal";
    RegisterClassExW(&wc);
    const auto r = bounds(anchor, area, dpi);
    const int w = r.right - r.left, h = r.bottom - r.top;
    if (!CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, wc.lpszClassName, L"连接质量", WS_POPUP,
                         r.left, r.top, w, h, owner, nullptr, wc.hInstance, this) ||
        !SetTimer(window, 1, 500, nullptr)) {
        close();
        return false;
    }
    const int round = 2; // DWMWCP_ROUND. Windows 10 rejects attribute 33.
    if (FAILED(DwmSetWindowAttribute(window, 33, &round, sizeof(round)))) {
        const int d = MulDiv(16, int(dpi), 96);
        auto shape = CreateRoundRectRgn(0, 0, w + 1, h + 1, d, d);
        if (shape && !SetWindowRgn(window, shape, FALSE))
            DeleteObject(shape);
    }
    ShowWindow(window, SW_SHOWNOACTIVATE);
    return true;
}

void SignalPopup::refresh() {
    if (!window || !source)
        return;
    auto next = source();
    if (next == view)
        return;
    view = std::move(next);
    InvalidateRect(window, nullptr, FALSE);
}

void SignalPopup::close() {
    if (window)
        DestroyWindow(window); // WM_NCDESTROY clears the handle.
    canvas.reset_target();
    source = nullptr;
    view = {};
}

void SignalPopup::paint(HDC dc, const RECT& area) {
    using namespace palette;
    const float w = area.right * 96.f / dpi, h = area.bottom * 96.f / dpi;
    canvas.begin(dc, area, float(dpi));
    canvas.rect({0, 0, w, h}, white);
    canvas.stroke({.5f, .5f, w - 1, h - 1}, line, 8);
    const auto hero = [&](float x, const wchar_t* name, const wstring& value) {
        canvas.text({x, 12, 120, 17}, name, 11.5f, muted);
        canvas.text({x, 29, 124, 30}, value, 20, ink, true);
    };
    hero(16, L"往返延迟", view.latency);
    hero(w / 2 + 4, L"帧率", view.fps);
    const std::pair<const wchar_t*, const wstring*> rows[]{
        {L"帧往返", &view.delay},        {L"接收带宽", &view.throughput}, {L"心跳丢失", &view.loss},
        {L"抖动", &view.jitter},         {L"连接方式", &view.route},      {L"控制端 IP", &view.viewer},
        {L"被控端 IP", &view.host},      {L"编码 / 解码", &view.encoder}, {L"屏幕采集", &view.capture},
        {L"传输画面", &view.resolution}, {L"显示比例", &view.scale}};
    float y = 60;
    int index = 0;
    for (const auto& [key, value] : rows) {
        if (index == 0 || index == 4 || index == 7) {
            canvas.line(16, y + 4, w - 16, y + 4, line);
            y += 9;
        }
        canvas.text({16, y, 76, 22}, key, 12, muted);
        canvas.text({92, y, w - 108, 22}, *value, value->size() > 30 ? 11.0f : 12.5f, ink, false,
                    Align::right);
        ++index;
        y += 22;
    }
    canvas.end();
}

LRESULT CALLBACK SignalPopup::procedure(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<SignalPopup*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<SignalPopup*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->window = wnd;
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self)
        return DefWindowProcW(wnd, msg, wp, lp);
    switch (msg) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_ERASEBKGND:
            return 1;
        case WM_MOUSEWHEEL:
        case WM_MOUSEHWHEEL: // Never bubble to the owner, which forwards input.
        case WM_DPICHANGED:  // Geometry follows the owner; the viewer closes us.
            return 0;
        case WM_TIMER:
            try {
                self->refresh();
            } catch (...) {
                PostMessageW(wnd, WM_CLOSE, 0, 0);
            }
            return 0;
        case WM_CLOSE:
            self->close();
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            auto dc = BeginPaint(wnd, &ps);
            RECT area{};
            GetClientRect(wnd, &area);
            try {
                self->paint(dc, area);
            } catch (...) {
                PostMessageW(wnd, WM_CLOSE, 0, 0);
            }
            EndPaint(wnd, &ps);
            return 0;
        }
        case WM_NCDESTROY:
            SetWindowLongPtrW(wnd, GWLP_USERDATA, 0);
            self->window = nullptr;
            break;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
} // namespace nl::win
