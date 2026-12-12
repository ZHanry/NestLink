// Windows display topology and physical-screen curtains. No display drivers,
// hooks, persistent display changes, or input suppression are installed here.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dwmapi.h>
#include <setupapi.h>
#include <cwchar>
#include <vector>
#include <memory>

namespace {
// MttVDD reports an HDMI connector. Check the adapter hardware ID rather
// than accepting a localized monitor label or a user-editable friendly name.
bool known_id(const wchar_t* id) {
    return _wcsicmp(id, L"ROOT\\MttVDD") == 0 || _wcsicmp(id, L"MttVDD") == 0;
}
struct Devices {
    HDEVINFO list = SetupDiCreateDeviceInfoList(nullptr, nullptr);
    ~Devices() { if (list != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(list); }
};
bool known_virtual_adapter(const wchar_t* source, LUID adapter) {
    for (DWORD i = 0; i < 128; ++i) {
        DISPLAY_DEVICEW device{};
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(nullptr, i, &device, 0)) break;
        if (_wcsicmp(source, device.DeviceName) != 0) continue;
        if (known_id(device.DeviceID)) return true;
        break;
    }
    // Some systems expose an instance ID (ROOT\\DISPLAY\\nnnn) instead.
    // Resolve the *actual* adapter interface, never just any installed VDD.
    DISPLAYCONFIG_ADAPTER_NAME name{};
    name.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME;
    name.header.size = sizeof(name);
    name.header.adapterId = adapter;
    if (DisplayConfigGetDeviceInfo(&name.header) != ERROR_SUCCESS) return false;
    Devices devices;
    SP_DEVICE_INTERFACE_DATA iface{};
    iface.cbSize = sizeof(iface);
    if (devices.list == INVALID_HANDLE_VALUE ||
        !SetupDiOpenDeviceInterfaceW(devices.list, name.adapterDevicePath, 0, &iface)) return false;
    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    DWORD bytes = 0;
    // The size query also fills DeviceInfoData for this interface.
    if (SetupDiGetDeviceInterfaceDetailW(devices.list, &iface, nullptr, 0, &bytes, &dev) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    wchar_t ids[1026]{};
    DWORD type = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(devices.list, &dev, SPDRP_HARDWAREID, &type,
        reinterpret_cast<BYTE*>(ids), 1024 * sizeof(wchar_t), &bytes) || type != REG_MULTI_SZ) return false;
    for (const auto* id = ids; *id; id += wcslen(id) + 1) {
        if (known_id(id)) return true;
    }
    return false;
}

// A virtual path cloned to a physical output is NOT private. Refuse unknown
// topology, duplicated sources and ambiguous on-screen geometry.
bool dedicated_virtual(const wchar_t* source) {
    UINT32 count = 0, modes = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &count, &modes) != ERROR_SUCCESS ||
        count == 0 || count > 128 || modes == 0 || modes > 512) return false;
    std::vector<DISPLAYCONFIG_PATH_INFO> paths(count);
    std::vector<DISPLAYCONFIG_MODE_INFO> mode_info(modes);
    if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &count, paths.data(), &modes, mode_info.data(), nullptr) != ERROR_SUCCESS) return false;
    unsigned matches = 0;
    bool is_virtual = false;
    for (UINT32 i = 0; i < count; ++i) {
        const auto& path = paths[i];
        DISPLAYCONFIG_SOURCE_DEVICE_NAME name{};
        name.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
        name.header.size = sizeof(name);
        name.header.adapterId = path.sourceInfo.adapterId;
        name.header.id = path.sourceInfo.id;
        if (DisplayConfigGetDeviceInfo(&name.header) != ERROR_SUCCESS) return false;
        if (_wcsicmp(name.viewGdiDeviceName, source) != 0) continue;
        ++matches;
        is_virtual = path.targetInfo.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INDIRECT_VIRTUAL ||
                     known_virtual_adapter(source, path.targetInfo.adapterId);
    }
    return matches == 1 && is_virtual;
}

constexpr wchar_t curtain_class[] = L"NestLink.LocalPrivacyCurtain.3";
constexpr int stop_key = 0x4E4C;
LRESULT CALLBACK curtain_proc(HWND window, UINT message, WPARAM w, LPARAM l) {
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        RECT rect{};
        GetClientRect(window, &rect);
        FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(244, 244, 250));
        const int size = static_cast<int>(GetDpiForWindow(window));
        HFONT font = CreateFontW(-MulDiv(15, size, 72), 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
        auto previous = font ? SelectObject(dc, font) : nullptr;
        const bool zh = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
        RECT title = rect;
        title.bottom = rect.bottom / 2 - 8;
        DrawTextW(dc, zh ? L"NestLink  |  远程会话正在使用隐私屏" : L"NestLink  |  Private screen session active", -1, &title, DT_CENTER | DT_BOTTOM | DT_SINGLELINE);
        rect.top = rect.bottom / 2 + 8;
        SetTextColor(dc, RGB(191, 183, 252));
        DrawTextW(dc, zh ? L"点击此屏幕或按 Ctrl + Shift + F11 结束共享" : L"Click here or press Ctrl + Shift + F11 to stop sharing", -1, &rect, DT_CENTER | DT_TOP | DT_WORDBREAK);
        if (previous) SelectObject(dc, previous);
        if (font) DeleteObject(font);
        EndPaint(window, &paint);
        return 0;
    }
    case WM_CLOSE: case WM_LBUTTONDOWN: case WM_DISPLAYCHANGE: case WM_DPICHANGED:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

struct Curtains {
    std::vector<HWND> windows;
    std::vector<RECT> bounds;
    bool registered = false;
    ~Curtains() {
        if (registered) UnregisterHotKey(nullptr, stop_key);
        for (auto window : windows) DestroyWindow(window);
    }
};
} // namespace

extern "C" int nl_is_virtual_source(const wchar_t* name) noexcept {
    try { return name && dedicated_virtual(name) ? 1 : 0; }
    catch (...) { return 0; }
}

// All window operations run on one dedicated thread. A failed or partial
// creation rolls back every owned window before the caller can send a frame.
extern "C" void* nl_curtain_open(const RECT* bounds, size_t count) noexcept {
    try {
        if (!bounds || count == 0 || count > 63) return nullptr;
        WNDCLASSW cls{};
        cls.lpfnWndProc = curtain_proc;
        cls.hInstance = GetModuleHandleW(nullptr);
        cls.lpszClassName = curtain_class;
        cls.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
        cls.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        if (!RegisterClassW(&cls) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
        auto owner = std::make_unique<Curtains>();
        owner->windows.reserve(count);
        owner->bounds.assign(bounds, bounds + count);
        owner->registered = RegisterHotKey(nullptr, stop_key, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_F11) != FALSE;
        if (!owner->registered) return nullptr;
        for (size_t i = 0; i < count; ++i) {
            const RECT& b = bounds[i];
            HWND window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, curtain_class,
                L"NestLink - Privacy screen", WS_POPUP, b.left, b.top, b.right - b.left, b.bottom - b.top,
                nullptr, nullptr, cls.hInstance, nullptr);
            if (!window) return nullptr;
            owner->windows.push_back(window);
            ShowWindow(window, SW_SHOWNOACTIVATE);
            UpdateWindow(window);
            RECT actual{};
            if (!IsWindowVisible(window) || !GetWindowRect(window, &actual) || !EqualRect(&b, &actual)) return nullptr;
        }
        return owner.release();
    } catch (...) { return nullptr; }
}
extern "C" int nl_curtain_tick(void* handle) noexcept {
    if (!handle) return 0;
    MSG message{};
    for (unsigned i = 0; i < 128 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++i) {
        if (message.message == WM_QUIT || message.message == WM_HOTKEY) return 0;
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    auto* owner = static_cast<Curtains*>(handle);
    for (size_t i = 0; i < owner->windows.size(); ++i) {
        const HWND window = owner->windows[i];
        RECT actual{};
        DWORD cloaked = 0;
        if (!IsWindowVisible(window) || IsIconic(window) ||
            !(GetWindowLongPtrW(window, GWL_EXSTYLE) & WS_EX_TOPMOST) ||
            !GetWindowRect(window, &actual) || !EqualRect(&owner->bounds[i], &actual) ||
            FAILED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) || cloaked) return 0;
    }
    return 1;
}
extern "C" void nl_curtain_close(void* handle) noexcept {
    delete static_cast<Curtains*>(handle);
}
