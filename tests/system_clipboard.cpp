// Run in its own process. A desktop alone would still share WinSta0's clipboard.
// Every clipboard call (including reads) is after the noninteractive station check.
#include "clipboard.hpp"
#include <shlobj.h>
#include <iostream>

using namespace nl;
using namespace nl::win;
namespace {
bool isolated_station() {
    const auto name = L"NestLink-Test-" + random_name();
    auto station = CreateWindowStationW(name.c_str(), 0, MAXIMUM_ALLOWED, nullptr);
    if (!station) {
        std::cerr << "CreateWindowStationW " << GetLastError() << "\n";
        return false;
    }
    if (!SetProcessWindowStation(station)) {
        std::cerr << "SetProcessWindowStation " << GetLastError() << "\n";
        return false;
    }
    auto desk = CreateDesktopW(L"Clipboard", nullptr, nullptr, 0, MAXIMUM_ALLOWED, nullptr);
    if (!desk) {
        std::cerr << "CreateDesktopW " << GetLastError() << "\n";
        return false;
    }
    if (!SetThreadDesktop(desk)) {
        std::cerr << "SetThreadDesktop " << GetLastError() << "\n";
        return false;
    }
    auto current = GetProcessWindowStation();
    wchar_t actual[256]{};
    DWORD count{};
    USEROBJECTFLAGS flags{};
    return current && GetUserObjectInformationW(current, UOI_NAME, actual, sizeof(actual), &count) &&
           actual == name && _wcsicmp(actual, L"WinSta0") &&
           GetUserObjectInformationW(current, UOI_FLAGS, &flags, sizeof(flags), &count) &&
           !(flags.dwFlags & WSF_VISIBLE);
}

constexpr wchar_t sample[] = L"NestLink 复制\r\n😺";
constexpr wchar_t paths[] = L"C:\\Test\\first.bin\0C:\\Test\\第二个.txt\0";
int rendered{}, updates{};

bool give(UINT type, const void* contents, size_t bytes) {
    auto storage = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!storage)
        return false;
    if (auto p = GlobalLock(storage)) {
        memcpy(p, contents, bytes);
        GlobalUnlock(storage);
        if (SetClipboardData(type, storage))
            return true;
    }
    GlobalFree(storage);
    return false;
}

bool supply(UINT format) {
    if (format == CF_UNICODETEXT)
        return give(format, sample, sizeof(sample));
    if (format != CF_HDROP)
        return false;
    struct List {
        DROPFILES header{sizeof(DROPFILES), {}, FALSE, TRUE};
        wchar_t data[std::size(paths)]{};
    } list;
    memcpy(list.data, paths, sizeof(paths));
    return give(format, &list, sizeof(list));
}

LRESULT CALLBACK callback(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    if (message == WM_RENDERFORMAT) {
        rendered += supply(static_cast<UINT>(wp));
        return 0;
    }
    if (message == WM_CLIPBOARDUPDATE) {
        ++updates;
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

void copy(HWND source, UINT format, bool delayed = false, const wchar_t* marker = nullptr, DWORD value = 0) {
    check(OpenClipboard(source) && EmptyClipboard(), "test copy");
    if (delayed)
        SetClipboardData(format, nullptr);
    else
        check(supply(format), "immediate format");
    if (marker)
        check(give(RegisterClipboardFormatW(marker), &value, sizeof(value)), "clipboard marker");
    check(CloseClipboard(), "close source");
}

void run() {
    WNDCLASSW wc{};
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpfnWndProc = callback;
    wc.lpszClassName = L"NestLinkClipboardTest";
    check(RegisterClassW(&wc) != 0, "register class");
    auto window = [&] {
        return CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    };
    auto owner = window(), source = window();
    check(owner && source, "message-only window");
    auto port = system_clipboard(owner);
    check(port->listen(true), "listen");
    ClipboardContent documents{{}, {L"C:\\Test\\first.bin", L"C:\\Test\\第二个.txt"}};
    for (bool delayed : {false, true}) {
        for (UINT format : {CF_UNICODETEXT, CF_HDROP}) {
            copy(source, format, delayed);
            auto at = port->sequence();
            ClipboardContent content;
            check(port->read(content, at) == ClipResult::ok && at == port->sequence(), "rendered sequence");
            check(format == CF_UNICODETEXT ? content.text == utf8(sample) : content.files == documents.files,
                  "Win32 native format");
            check(port->write(content, at, [] { return false; }) == ClipResult::ignored &&
                      GetClipboardOwner() == source, "permission at commit");
            auto wrong = at - 1;
            check(port->write(content, wrong, [] { return true; }) == ClipResult::ignored &&
                      GetClipboardOwner() == source, "sequence at commit");
            check(port->write(content, at, [] { return true; }) == ClipResult::ok && at == port->sequence(),
                  "Win32 write");
            ClipboardContent echo;
            check(port->owns_copy() && port->read(echo, at) == ClipResult::ignored, "reflected write");
            check(OpenClipboard(source) && IsClipboardFormatAvailable(RegisterClipboardFormatW(
                      L"ExcludeClipboardContentFromMonitorProcessing")), "history exclusion");
            if (format == CF_HDROP) {
                auto drop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
                check(drop && DragQueryFileW(drop, 0xffffffff, nullptr, 0) == 2, "Explorer file count");
                for (UINT i = 0; i < 2; ++i) {
                    wchar_t file[MAX_PATH]{};
                    check(DragQueryFileW(drop, i, file, MAX_PATH) && file == documents.files[i], "Explorer file path");
                }
                auto effect = GetClipboardData(RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT));
                auto mode = static_cast<const DWORD*>(GlobalLock(effect));
                check(mode && *mode == DROPEFFECT_COPY, "Explorer copy only");
                GlobalUnlock(effect);
            } else {
                auto text = GetClipboardData(CF_UNICODETEXT);
                auto data = static_cast<const wchar_t*>(GlobalLock(text));
                check(data && wstring_view(data) == sample, "native Unicode text");
                GlobalUnlock(text);
            }
            CloseClipboard();
        }
    }
    check(rendered == 2, "delayed render callbacks");
    for (auto marker : {L"ExcludeClipboardContentFromMonitorProcessing", L"Clipboard Viewer Ignore",
                        L"CanIncludeInClipboardHistory", L"CanUploadToCloudClipboard", L"NestLink.Received",
                        CFSTR_PREFERREDDROPEFFECT}) {
        auto cut = !wcscmp(marker, CFSTR_PREFERREDDROPEFFECT);
        copy(source, cut ? CF_HDROP : CF_UNICODETEXT, false, marker, cut ? DROPEFFECT_MOVE : 0);
        auto at = port->sequence();
        ClipboardContent content;
        check(!port->owns_copy() && port->read(content, at) == ClipResult::ignored && content.text.empty() && content.files.empty(),
              "privacy marker or cut");
    }
    MSG msg{};
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
        DispatchMessageW(&msg);
    check(updates && port->listen(false), "clipboard listener");
    DestroyWindow(source);
    DestroyWindow(owner);
    std::cout << "PASS private noninteractive window station, clipboard updates, real delayed text + HDROP, "
                 "Unicode and Explorer copy, sensitive markers, cut, stale writes and echo\n";
}
} // namespace

int main() {
    try {
        if (!isolated_station()) {
            std::cerr << "SKIP no isolated window station, error " << GetLastError() << "\n";
            return 77;
        }
        run();
    } catch (const std::exception& error) {
        std::cerr << error.what() << " (Win32 " << GetLastError() << ")\n";
        return 1;
    }
}
