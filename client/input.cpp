#include "media.hpp"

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

void Control::reset() {
    for (size_t i = 0; i < keys.size(); ++i)
        if (keys.test(i)) {
            auto key = key_input(static_cast<WORD>(i), false, extended_keys.test(i));
            SendInput(1, &key, sizeof(INPUT));
        }
    for (size_t i = 0; i < buttons.size(); ++i)
        if (buttons.test(i)) {
            INPUT mouse{};
            mouse.type = INPUT_MOUSE;
            mouse.mi.dwFlags = release[i];
            SendInput(1, &mouse, sizeof(INPUT));
        }
    keys.reset();
    extended_keys.reset();
    buttons.reset();
}

bool Control::apply(const Json& j) {
    if (!input_event(j) || !accessible_desktop())
        return false;
    const auto kind = str(j, "kind");
    bool down = flag(j, "down");
    INPUT item{};
    if (kind == "reset") {
        reset();
        return true;
    }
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
            item.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
            item.mi.dx = number(j, "x");
            item.mi.dy = number(j, "y");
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
    // Windows integrity checks intentionally prevent control of elevated apps.
    return SendInput(1, &item, sizeof(item)) == 1;
}
} // namespace nl::win
