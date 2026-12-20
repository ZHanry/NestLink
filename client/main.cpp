#include "ui.hpp"

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, LPWSTR, int show) {
    using namespace nl::win;
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    Com com(COINIT_APARTMENTTHREADED);
    int count = 0;
    auto args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args)
        return 1;
    std::unique_ptr<LPWSTR, decltype(&LocalFree)> command(args, LocalFree);
    if (count == 5 && wstring_view(args[1]) == L"--adapter")
        return installed() ? adapter_main(args[2], args[3], args[4]) : 1;
    bool startup = count == 2 && wstring_view(args[1]) == L"--tray";
    if (count != 1 && !startup)
        return 1;
    if (elevated()) {
        MessageBoxW(nullptr, L"请用普通用户权限打开 NestLink。组网时会单独请求网卡授权。", L"NestLink",
                    MB_ICONINFORMATION);
        return 1;
    }
    Handle single(CreateMutexW(nullptr, FALSE, LR"(Local\NestLink.Native.Desktop)"));
    if (!single || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (auto window = FindWindowW(window_class, nullptr); window && !startup)
            PostMessageW(window, bring_message, 0, 0);
        return 0;
    }
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    Window app;
    auto window = app.create(instance);
    if (!window) {
        MessageBoxW(nullptr, L"无法打开窗口，请检查 Windows 显示组件。", L"NestLink", MB_ICONERROR);
        return 1;
    }
    if (!startup || !app.can_hide())
        ShowWindow(window, show);
    UpdateWindow(window);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    WSACleanup();
    return static_cast<int>(msg.wParam);
}
