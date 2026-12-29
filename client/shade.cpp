#include "shade.hpp"
#include <dwmapi.h>

namespace nl::win {
namespace {
constexpr COLORREF shade_color = RGB(22, 22, 36);
constexpr COLORREF witness_colors[] = {RGB(21, 155, 123), RGB(196, 64, 148)};
constexpr wchar_t shade_class[] = L"NestLink.Privacy";
constexpr DWORD base_flags = WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
constexpr UINT present = SWP_NOACTIVATE | SWP_SHOWWINDOW;

void fill(HDC dc, RECT area, COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &area, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

// Probe the same GDI path and raster flags as the streaming process. Checking
// the affinity alone cannot distinguish exclusion from an opaque black frame.
bool sample(const RECT& area, COLORREF wanted) {
    const auto screen = GetDC(nullptr);
    const auto memory = CreateCompatibleDC(screen);
    const auto bitmap = CreateCompatibleBitmap(screen, 8, 8);
    const auto old = SelectObject(memory, bitmap);
    bool match = screen && memory && old && SUCCEEDED(DwmFlush()) &&
                 BitBlt(memory, 0, 0, 8, 8, screen, area.left + 16, area.top + 16, SRCCOPY | CAPTUREBLT);
    for (int d = 0; match && d < 8; ++d) {
        const auto c = GetPixel(memory, d, d);
        match = std::abs(int(GetRValue(c)) - GetRValue(wanted)) <= 10 &&
                std::abs(int(GetGValue(c)) - GetGValue(wanted)) <= 10 &&
                std::abs(int(GetBValue(c)) - GetBValue(wanted)) <= 10;
    }
    if (old)
        SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return match;
}

bool shields(HWND cover, HWND witness) {
    DWORD affinity{}, cloaked{};
    if (!IsWindowVisible(cover) || !GetWindowDisplayAffinity(cover, &affinity) ||
        affinity != WDA_EXCLUDEFROMCAPTURE ||
        FAILED(DwmGetWindowAttribute(cover, DWMWA_CLOAKED, &cloaked, sizeof cloaked)) || cloaked)
        return false;
    HWND w = witness;
    for (int i = 0; i < 64 && (w = GetWindow(w, GW_HWNDPREV)); ++i)
        if (w == cover)
            return true;
    return false;
}

// Dispatches sent messages; leaves the e-stop queued for the main loop.
bool interrupted(const std::function<bool()>& stop) {
    MSG msg{};
    return PeekMessageW(&msg, nullptr, WM_HOTKEY, WM_HOTKEY, PM_NOREMOVE) || (stop && stop());
}

bool prove(HWND cover, const RECT& area, Clock::time_point deadline, const std::function<bool()>& stop) {
    const auto witness = CreateWindowExW(base_flags, shade_class, L"", WS_POPUP, 0, 0, 1, 1, nullptr,
                                         nullptr, GetModuleHandleW(nullptr), nullptr);
    bool seen = witness != nullptr;
    // The second colour proves that capture is live, not a stale frame.
    for (int phase = 0; phase < 2 && seen; ++phase) {
        SetWindowLongPtrW(witness, 0, phase);
        for (seen = false; !interrupted(stop);) {
            DWORD affinity{};
            if (!GetWindowDisplayAffinity(cover, &affinity) || affinity != WDA_EXCLUDEFROMCAPTURE)
                SetWindowDisplayAffinity(cover, WDA_EXCLUDEFROMCAPTURE);
            seen =
                SetWindowPos(cover, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE) &&
                SetWindowPos(witness, cover, area.left + 12, area.top + 12, 16, 16, present) &&
                RedrawWindow(witness, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW) &&
                sample(area, witness_colors[phase]) && shields(cover, witness);
            if (seen || Clock::now() >= deadline)
                break;
            MsgWaitForMultipleObjectsEx(0, nullptr, 15, QS_HOTKEY | QS_SENDMESSAGE, MWMO_INPUTAVAILABLE);
        }
    }
    if (witness)
        DestroyWindow(witness);
    return seen;
}

} // namespace

LRESULT CALLBACK PrivacyShade::procedure(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCCREATE)
        SetWindowLongPtrW(window, GWLP_USERDATA,
                          LONG_PTR(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
    if (msg == WM_DISPLAYCHANGE || msg == WM_DPICHANGED) {
        if (auto self = reinterpret_cast<PrivacyShade*>(GetWindowLongPtrW(window, GWLP_USERDATA)))
            self->dirty = true;
    }
    if (msg == WM_DPICHANGED) {
        InvalidateRect(window, nullptr, FALSE);
        return 0; // hold() owns the monitor bounds.
    }
    if (msg == WM_NCHITTEST)
        return HTTRANSPARENT;
    if (msg == WM_MOUSEACTIVATE)
        return MA_NOACTIVATE;
    if (msg == WM_ERASEBKGND)
        return 1;
    if (msg != WM_PAINT)
        return DefWindowProcW(window, msg, wp, lp);
    PAINTSTRUCT ps{};
    auto dc = BeginPaint(window, &ps);
    auto self = reinterpret_cast<PrivacyShade*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    RECT area{};
    GetClientRect(window, &area);
    fill(dc, area, self ? shade_color : witness_colors[GetWindowLongPtrW(window, 0) ? 1 : 0]);
    if (self) {
        const int dpi = GetDpiForWindow(window);
        SetBkMode(dc, TRANSPARENT);
        const auto label = [&](int offset, int px, int weight, COLORREF color, const wchar_t* text) {
            HFONT font = CreateFontW(-MulDiv(px, dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                                     DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft YaHei UI");
            auto old = SelectObject(dc, font);
            SetTextColor(dc, color);
            const auto y = area.bottom / 2 + MulDiv(offset, dpi, 96);
            RECT line{0, y, area.right, y + MulDiv(px + 14, dpi, 96)};
            DrawTextW(dc, text, -1, &line, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX | DT_VCENTER);
            SelectObject(dc, old);
            DeleteObject(font);
        };
        label(-82, 16, 600, RGB(191, 175, 255), L"NestLink  ·  隐私屏保");
        label(-40, 26, 600, RGB(253, 253, 255), L"这台电脑正在被远程控制");
        label(26, 16, 400, RGB(229, 229, 243),
              self->locked ? L"按 Ctrl + Alt + Shift + F10 结束远控并锁屏"
                           : L"按 Ctrl + Alt + Shift + F10 结束远控");
        label(63, 13, 400, RGB(184, 187, 212), L"键盘和鼠标仍可操作，请勿在遮挡时输入内容");
    }
    EndPaint(window, &ps);
    return 0;
}

bool PrivacyShade::hold(bool auto_lock, bool reprove) {
    // Placement is immediate, including during a layout undo. Don't block
    // the driver unplug on GDI while the compositor is still switching.
    const bool relabel = std::exchange(locked, auto_lock) != auto_lock;
    if (std::exchange(dirty, false) || reprove)
        for (auto& c : covers)
            c.proven = false;

    WNDCLASSW wc{};
    wc.lpfnWndProc = procedure;
    wc.cbWndExtra = sizeof(LONG_PTR); // witness colour index
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = shade_class;
    std::vector<RECT> areas;
    if ((!RegisterClassW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) ||
        !EnumDisplayMonitors(
            nullptr, nullptr,
            [](HMONITOR, HDC, LPRECT r, LPARAM p) -> BOOL {
                reinterpret_cast<std::vector<RECT>*>(p)->push_back(*r);
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&areas)) ||
        areas.empty())
        return false; // existing covers stay up

    auto create = [&]() -> HWND {
        const auto w = CreateWindowExW(base_flags | WS_EX_LAYERED | WS_EX_TRANSPARENT, shade_class,
                                       L"NestLink 隐私屏保", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr,
                                       GetModuleHandleW(nullptr), this);
        if (w && !SetLayeredWindowAttributes(w, 0, 255, LWA_ALPHA)) {
            DestroyWindow(w);
            return nullptr;
        }
        return w;
    };
    // Keep covers that already fit, so reordered monitors never swap covers.
    std::vector<Cover> next;
    std::vector<RECT> missing;
    for (const auto& area : areas) {
        const auto it = std::find_if(covers.begin(), covers.end(), [&](const Cover& c) {
            return IsWindow(c.window) && EqualRect(&c.area, &area);
        });
        if (it == covers.end()) {
            missing.push_back(area);
        } else {
            next.push_back(*it);
            covers.erase(it);
        }
    }
    bool placed = true;
    for (const auto& area : missing) {
        HWND window{};
        while (!window && !covers.empty()) {
            if (IsWindow(covers.back().window))
                window = covers.back().window;
            covers.pop_back();
        }
        if (!window)
            window = create();
        if (window)
            next.push_back({window, area});
        else
            placed = false;
    }
    covers.swap(next); // next now holds only surplus covers
    for (auto& c : covers) {
        RECT now{};
        DWORD affinity{};
        const bool intact = IsWindowVisible(c.window) && GetWindowRect(c.window, &now) &&
                            EqualRect(&now, &c.area) && GetWindowDisplayAffinity(c.window, &affinity) &&
                            affinity == WDA_EXCLUDEFROMCAPTURE;
        if (affinity != WDA_EXCLUDEFROMCAPTURE)
            SetWindowDisplayAffinity(c.window, WDA_EXCLUDEFROMCAPTURE); // verified below
        const bool up = SetWindowPos(c.window, HWND_TOPMOST, c.area.left, c.area.top,
                                     c.area.right - c.area.left, c.area.bottom - c.area.top, present) &&
                        GetWindowRect(c.window, &now) && EqualRect(&now, &c.area);
        placed = placed && up;
        c.proven = c.proven && intact;
        if (!intact || relabel)
            RedrawWindow(c.window, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
    }
    for (const auto& c : next)
        if (placed)
            DestroyWindow(c.window);
        else
            covers.push_back(c); // retain any existing cover while placement is incomplete
    return placed;
}

bool PrivacyShade::ensure(bool auto_lock, bool reprove, std::chrono::milliseconds budget,
                          const std::function<bool()>& cancelled) {
    requested = true;
    if (!hold(auto_lock, reprove)) {
        warning = "exposed";
        return false;
    }
    const auto until = Clock::now() + budget;
    for (auto& cover : covers) {
        if (cover.proven)
            continue;
        if (budget <= 0ms || !prove(cover.window, cover.area, until, cancelled)) {
            warning = "unverified";
            return false;
        }
        cover.proven = true;
    }
    warning.clear();
    return true;
}

void PrivacyShade::clear() {
    for (auto& cover : covers)
        DestroyWindow(cover.window);
    covers.clear();
    requested = dirty = false;
    warning.clear();
}
} // namespace nl::win
