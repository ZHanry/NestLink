#include "shortcuts.hpp"

namespace nl::win {
thread_local ViewerKeys* ViewerKeys::current{};

bool ViewerKeys::focused(HWND target) {
    if (!target || GetForegroundWindow() != target || !IsWindowEnabled(target) || IsIconic(target))
        return false;
    GUITHREADINFO info{sizeof(info)};
    return GetGUIThreadInfo(0, &info) && info.hwndActive == target && info.hwndFocus == target &&
           !(info.flags & (GUI_INMENUMODE | GUI_INMOVESIZE | GUI_POPUPMENUMODE | GUI_SYSTEMMENUMODE));
}

unsigned ViewerKeys::Chord::key(unsigned vk, bool pressed, bool ext, bool already_down, bool local_paste) {
    if (vk < VK_BACK || vk > VK_OEM_CLEAR || vk == VK_PACKET || vk == VK_PROCESSKEY)
        return 0;
    const bool was = held[vk];
    // A modifier may have been pressed in the previous window. Its release
    // belongs to Windows, even if the remote picture has since taken focus.
    if (!was && (!pressed || already_down))
        return 0;
    held[vk] = pressed;
    const bool ctrl = held[VK_LCONTROL] || held[VK_RCONTROL] || held[VK_CONTROL];
    const bool shift = held[VK_LSHIFT] || held[VK_RSHIFT] || held[VK_SHIFT];
    const bool alt = held[VK_LMENU] || held[VK_RMENU] || held[VK_MENU];
    if (pressed && vk == VK_HOME && ctrl && held[VK_LMENU] && !held[VK_RMENU])
        return shift ? center : leave;
    const bool sync = pressed && !alt && !held[VK_LWIN] && !held[VK_RWIN] &&
                      (local_paste || (ctrl && vk == 'V') || (shift && vk == VK_INSERT));
    return vk | (pressed ? down : 0) | (ext ? extended : 0) | (pressed && was ? repeat : 0) |
           (sync ? paste : 0);
}

LRESULT CALLBACK ViewerKeys::route(int code, WPARAM wp, LPARAM lp) {
    auto* self = current;
    // The native callback is desktop-wide. Check ownership before reading
    // any event, including while an unhook is pending. Never block on UI,
    // IPC or the network here.
    if (code == HC_ACTION && self && self->live && focused(self->window)) {
        const auto& key = *reinterpret_cast<const KBDLLHOOKSTRUCT*>(lp);
        const bool pressed = !(key.flags & LLKHF_UP);
        // A modifier held before focus still belongs to the window-message
        // path. A paste with it must use the same clipboard barrier.
        const auto held = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
        const bool local_paste =
            (key.vkCode == 'V' && held(VK_CONTROL)) || (key.vkCode == VK_INSERT && held(VK_SHIFT));
        const auto event = self->chord.key(key.vkCode, pressed, key.flags & LLKHF_EXTENDED,
                                           pressed && held(int(key.vkCode)), local_paste);
        if (event) {
            const LPARAM data = LPARAM((uint64_t(key.time) << 32) | event);
            if (PostMessageW(self->window, message, self->generation, data)) {
                if (event == leave || event == center)
                    self->live = false;
                return 1;
            }
            self->live = false;
            self->failed = true;
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

void ViewerKeys::run() {
    current = this;
    const auto hook = SetWindowsHookExW(WH_KEYBOARD_LL, route, GetModuleHandleW(nullptr), 0);
    if (!hook) {
        failed = true;
        current = nullptr;
        return;
    }
    live = true;
    while (live &&
           MsgWaitForMultipleObjects(1, &cancel.value, FALSE, INFINITE, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG msg{};
        while (live && PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
            DispatchMessageW(&msg);
    }
    UnhookWindowsHookEx(hook);
    current = nullptr;
}

void ViewerKeys::start(HWND target) {
    if (worker.joinable() || !focused(target))
        return;
    window = target;
    cancel = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    failed = !cancel;
    if (!cancel)
        return;
    ++generation;
    try {
        worker = std::thread([this] { run(); });
    } catch (const std::system_error&) {
        failed = true;
        live = false;
    }
}

bool ViewerKeys::stop() {
    const bool running = worker.joinable();
    if (running) {
        live = false;
        SetEvent(cancel.value);
        worker.join();
        live = false;
        chord = {};
    }
    cancel.reset();
    window = nullptr;
    failed = false;
    return running;
}
} // namespace nl::win
