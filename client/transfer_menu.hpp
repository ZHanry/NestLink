#pragma once
#include <windows.h>

namespace nl::win {
// A WS_EX_NOACTIVATE card stays passive until a local click explicitly
// requests a menu. Otherwise TrackPopupMenu cannot receive Escape or
// reliably dismiss when clicking another application.
class TransferMenuFocus {
    HWND card{}, previous{};
    DWORD pid{}, tid{};

public:
    explicit TransferMenuFocus(HWND owner) {
        if (!(GetWindowLongPtrW(owner, GWL_EXSTYLE) & WS_EX_NOACTIVATE))
            return;
        card = owner;
        previous = GetForegroundWindow();
        if (previous)
            tid = GetWindowThreadProcessId(previous, &pid);
        SetForegroundWindow(card);
    }

    TransferMenuFocus(const TransferMenuFocus&) = delete;
    TransferMenuFocus& operator=(const TransferMenuFocus&) = delete;

    bool ready() const { return !card || GetForegroundWindow() == card; }

    ~TransferMenuFocus() {
        // Never pull focus back from an application selected by the user.
        if (!card || !tid || previous == card || GetForegroundWindow() != card)
            return;
        DWORD current{};
        if (GetWindowThreadProcessId(previous, &current) == tid && current == pid &&
            IsWindowVisible(previous) && IsWindowEnabled(previous) && !IsIconic(previous))
            SetForegroundWindow(previous);
    }
};
} // namespace nl::win
