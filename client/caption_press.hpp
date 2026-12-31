#pragma once
#include "platform.hpp"
#include <windowsx.h>
#include <optional>
#include <utility>

namespace nl::win {
bool local_input();

// DefWindowProc tracks a caption button in a loop that ignores posted messages.
// While hosting, this thread injects the release, so it would wait for itself.
class CaptionPress {
public:
    std::optional<LRESULT> handle(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
            case WM_NCLBUTTONDOWN:
            case WM_NCLBUTTONDBLCLK:
                if (!command(window, wp) || local_input())
                    return {};
                SetCapture(window); // may send WM_CAPTURECHANGED, so set held after
                if (GetCapture() == window)
                    held = wp;
                return 0;
            case WM_NCLBUTTONUP:
            case WM_LBUTTONUP: { // capture turns the release into a client message
                const auto button = std::exchange(held, WPARAM{});
                if (!button)
                    return {};
                if (GetCapture() != window)
                    return 0;
                ReleaseCapture();
                POINT at{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                if (local_input() || (msg == WM_LBUTTONUP && !ClientToScreen(window, &at)))
                    return 0;
                const auto screen = MAKELPARAM(at.x, at.y);
                const auto action = command(window, button);
                if (action && SendMessageW(window, WM_NCHITTEST, 0, screen) == LRESULT(button))
                    PostMessageW(window, WM_SYSCOMMAND, action, screen);
                return 0;
            }
            case WM_CANCELMODE:
                if (std::exchange(held, WPARAM{}) && GetCapture() == window)
                    ReleaseCapture();
                return {};
            case WM_NCDESTROY:
            case WM_CAPTURECHANGED:
                held = 0;
                return {};
        }
        return {};
    }

private:
    WPARAM held{};

    static WPARAM command(HWND window, WPARAM hit) {
        const auto style = GetWindowLongPtrW(window, GWL_STYLE);
        if (hit == HTMINBUTTON && (style & WS_MINIMIZEBOX))
            return SC_MINIMIZE;
        if (hit == HTMAXBUTTON && (style & WS_MAXIMIZEBOX))
            return IsZoomed(window) ? SC_RESTORE : SC_MAXIMIZE;
        return hit == HTCLOSE ? SC_CLOSE : 0;
    }
};
} // namespace nl::win
