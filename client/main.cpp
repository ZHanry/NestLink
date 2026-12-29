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
    if (count == 4 && wstring_view(args[1]) == L"--session-settings")
        return settings_main(args[2], args[3]);
    if (count == 2 && wstring_view(args[1]) == L"--install-display")
        return driver_setup(true);
    if (count == 2 && wstring_view(args[1]) == L"--remove-display")
        return driver_setup(false);
    if (count == 2 && wstring_view(args[1]) == L"--service")
        return installed() ? service_main() : 1;
    if (count == 4 && wstring_view(args[1]) == L"--console")
        return installed() ? console_main(args[2], args[3]) : 1;
    if (count == 2 &&
        (wstring_view(args[1]) == L"--install-service" || wstring_view(args[1]) == L"--stop-service" ||
         wstring_view(args[1]) == L"--remove-service"))
        return installed() && elevated() ? service_setup(args[1]) : 1;
    bool startup = count == 2 && wstring_view(args[1]) == L"--tray";
    if (count != 1 && !startup)
        return 1;

    // Explorer and the drop target need the same integrity level. Explicit
    // administrator launches are still supported by Windows.
    struct Ole {
        HRESULT result{OleInitialize(nullptr)};

        ~Ole() {
            if (SUCCEEDED(result))
                OleUninitialize();
        }
    } ole;
    Handle single(CreateMutexW(nullptr, FALSE, LR"(Local\NestLink.Native.Desktop)"));
    if (!single || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (auto window = FindWindowW(window_class, nullptr); window && !startup) {
            if (!PostMessageW(window, bring_message, 0, 0) || elevated())
                MessageBoxW(nullptr, L"NestLink 已在运行。切换权限前，请先从托盘退出，再重新启动。",
                            L"NestLink", MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    }
    recover_settings();
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES};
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
        if (app.translate(msg))
            continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    WSACleanup();
    return static_cast<int>(msg.wParam);
}
