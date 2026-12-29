#include "media.hpp"
#include "curtain.hpp"

namespace nl::win {
namespace {
constexpr DWORD press[] = {MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_RIGHTDOWN};
constexpr DWORD release[] = {MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTUP};

INPUT key_input(WORD key, bool down, bool extended = false) {
    INPUT item{};
    item.type = INPUT_KEYBOARD;
    item.ki.wVk = key;
    item.ki.wScan = static_cast<WORD>(MapVirtualKeyW(key, MAPVK_VK_TO_VSC));
    item.ki.dwFlags = down ? 0 : KEYEVENTF_KEYUP;
    if (extended || (key >= VK_PRIOR && key <= VK_DOWN) || key == VK_INSERT || key == VK_DELETE ||
        key == VK_RMENU || key == VK_RCONTROL || key == VK_DIVIDE || key == VK_NUMLOCK)
        item.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
    return item;
}
} // namespace

bool CurtainDesk::idle() {
    for (int key :
         {VK_SPACE, VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN, VK_LBUTTON, VK_RBUTTON, VK_MBUTTON})
        if (GetAsyncKeyState(key) & 0x8000)
            return false;
    return true;
}

unsigned CurtainDesk::press() {
    INPUT pair[]{key_input(VK_SPACE, true, false), key_input(VK_SPACE, false, false)};
    return SendInput(2, pair, sizeof(INPUT));
}

bool CurtainDesk::lift() {
    auto up = key_input(VK_SPACE, false, false);
    return SendInput(1, &up, sizeof(up)) == 1;
}

bool Control::allowed() const {
    return console ? expected.valid() && login_identity() == expected : accessible_desktop();
}

bool Control::reset() {
    if (keys.none() && buttons.none())
        return true;
    // Never deliver releases to a different desktop or sign-in window.
    if (allowed()) {
        for (size_t i = 0; i < keys.size(); ++i)
            if (keys.test(i)) {
                auto key = key_input(static_cast<WORD>(i), false, extended_keys.test(i));
                if (SendInput(1, &key, sizeof(INPUT)) == 1) {
                    keys.reset(i);
                    extended_keys.reset(i);
                }
            }
        for (size_t i = 0; i < buttons.size(); ++i)
            if (buttons.test(i)) {
                INPUT mouse{};
                mouse.type = INPUT_MOUSE;
                mouse.mi.dwFlags = release[i];
                if (SendInput(1, &mouse, sizeof(INPUT)) == 1)
                    buttons.reset(i);
            }
    }
    const bool released = keys.none() && buttons.none();
    // The sign-in helper keeps the rest for the next verified surface.
    // The user-desktop control forgets them, as before.
    if (!console) {
        keys.reset();
        extended_keys.reset();
        buttons.reset();
    }
    return released;
}

POINT absolute_point(const RECT& screen, const RECT& desktop, int x, int y) {
    const int w = std::max<LONG>(1, desktop.right - desktop.left - 1);
    const int h = std::max<LONG>(1, desktop.bottom - desktop.top - 1);
    auto px = screen.left - desktop.left + MulDiv(x, screen.right - screen.left - 1, 65535);
    auto py = screen.top - desktop.top + MulDiv(y, screen.bottom - screen.top - 1, 65535);
    return {std::clamp(MulDiv(px, 65535, w), 0, 65535), std::clamp(MulDiv(py, 65535, h), 0, 65535)};
}

bool Control::apply(const Json& j, const RECT& screen) {
    if (!input_event(j) || !allowed())
        return false;
    const auto kind = str(j, "kind");
    bool down = flag(j, "down");
    INPUT item{};
    if (kind == "reset")
        return reset() || !console;
    if (kind == "key") {
        int key = number(j, "key");
        if (!down && !keys.test(key))
            return true;
        auto extended = down ? flag(j, "extended") : extended_keys.test(key);
        item = key_input(static_cast<WORD>(key), down, extended);
        if (SendInput(1, &item, sizeof(item)) != 1)
            return false;
        keys.set(key, down);
        extended_keys.set(key, down && extended);
        return true;
    } else {
        item.type = INPUT_MOUSE;
        if (kind == "wheel") {
            item.mi.dwFlags = MOUSEEVENTF_WHEEL;
            item.mi.mouseData = static_cast<DWORD>(number(j, "delta"));
        } else {
            if (IsRectEmpty(&screen))
                return true;
            auto x = GetSystemMetrics(SM_XVIRTUALSCREEN), y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            auto point = absolute_point(
                screen,
                {x, y, x + GetSystemMetrics(SM_CXVIRTUALSCREEN), y + GetSystemMetrics(SM_CYVIRTUALSCREEN)},
                number(j, "x"), number(j, "y"));
            item.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE | MOUSEEVENTF_VIRTUALDESK;
            item.mi.dx = point.x;
            item.mi.dy = point.y;
            if (kind == "button") {
                int button = number(j, "button");
                if (!down && !buttons.test(button))
                    return true;
                item.mi.dwFlags |= down ? press[button] : release[button];
                if (SendInput(1, &item, sizeof(item)) != 1)
                    return false;
                buttons.set(button, down);
                return true;
            }
        }
    }
    // Windows still enforces the caller's integrity level and desktop boundary.
    return SendInput(1, &item, sizeof(item)) == 1;
}
} // namespace nl::win
