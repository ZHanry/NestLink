#include "shade.hpp"
#include <dwmapi.h>

namespace nl::win {
namespace {
constexpr COLORREF shade_color = RGB(22, 22, 36), witness_color = RGB(21, 155, 123);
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
    bool match = false;
    for (int i = 0; i < 6 && !match && screen && memory && old; ++i) {
        if (FAILED(DwmFlush()) ||
            !BitBlt(memory, 0, 0, 8, 8, screen, area.left + 16, area.top + 16, SRCCOPY | CAPTUREBLT))
            break;
        match = true;
        for (int d = 0; d < 8; ++d) {
            const auto c = GetPixel(memory, d, d);
            if (std::abs(int(GetRValue(c)) - GetRValue(wanted)) > 10 ||
                std::abs(int(GetGValue(c)) - GetGValue(wanted)) > 10 ||
                std::abs(int(GetBValue(c)) - GetBValue(wanted)) > 10) {
                match = false;
                break;
            }
        }
    }
    if (old)
        SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return match;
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
    fill(dc, area, self ? shade_color : witness_color);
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

bool PrivacyShade::show(const RECT& area, std::vector<Cover>& pending) {
    auto create = [&](bool cover) {
        return CreateWindowExW(base_flags | (cover ? WS_EX_LAYERED | WS_EX_TRANSPARENT : 0), shade_class,
                               L"NestLink 隐私屏保", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr,
                               GetModuleHandleW(nullptr), cover ? this : nullptr);
    };
    auto witness = create(false);
    auto window = create(true);
    if (window)
        pending.push_back({window, area});
    DWORD affinity{};
    const bool ok = witness && window && SetLayeredWindowAttributes(window, 0, 255, LWA_ALPHA) &&
                    SetWindowPos(witness, HWND_TOPMOST, area.left + 12, area.top + 12, 16, 16, present) &&
                    UpdateWindow(witness) &&
                    SetWindowPos(window, HWND_TOPMOST, area.left, area.top, area.right - area.left,
                                 area.bottom - area.top, present) &&
                    UpdateWindow(window) && sample(area, shade_color) &&
                    SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) &&
                    sample(area, witness_color) && GetWindowDisplayAffinity(window, &affinity) &&
                    affinity == WDA_EXCLUDEFROMCAPTURE;
    if (witness)
        DestroyWindow(witness);
    return ok;
}

bool PrivacyShade::ensure(bool auto_lock, bool force) {
    dirty = false;
    WNDCLASSW wc{};
    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = shade_class;
    if (!RegisterClassW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        return false;
    std::vector<RECT> areas;
    if (!EnumDisplayMonitors(
            nullptr, nullptr,
            [](HMONITOR, HDC, LPRECT rect, LPARAM data) -> BOOL {
                reinterpret_cast<std::vector<RECT>*>(data)->push_back(*rect);
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&areas)) ||
        areas.empty())
        return false;
    bool changed = std::exchange(locked, auto_lock) != auto_lock;
    if (!force && areas.size() == covers.size()) {
        bool intact = true;
        for (size_t i = 0; i < areas.size(); ++i) {
            const auto& cover = covers[i];
            DWORD affinity{};
            RECT bounds{};
            if (!EqualRect(&cover.area, &areas[i]) || !IsWindowVisible(cover.window) ||
                !GetWindowRect(cover.window, &bounds) || !EqualRect(&bounds, &areas[i]) ||
                !GetWindowDisplayAffinity(cover.window, &affinity) || affinity != WDA_EXCLUDEFROMCAPTURE) {
                intact = false;
                break;
            }
            SetWindowPos(cover.window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            if (changed)
                InvalidateRect(cover.window, nullptr, FALSE);
        }
        if (intact)
            return true;
    }
    std::vector<Cover> pending;
    for (const auto& area : areas) {
        if (!show(area, pending)) {
            for (auto& cover : pending)
                DestroyWindow(cover.window);
            return false;
        }
    }
    clear();
    covers = std::move(pending);
    return true;
}

void PrivacyShade::clear() {
    for (auto& cover : covers)
        DestroyWindow(cover.window);
    covers.clear();
}
} // namespace nl::win
