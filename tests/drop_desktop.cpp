#include "drop_folder.hpp"
#include "file_folder.hpp"
#include "hosted.hpp"
#include <commctrl.h>
#include <oleacc.h>
#include <shlobj.h>
#include <iostream>
#include <optional>

using namespace nl::win;

namespace {
using WindowPtr = std::unique_ptr<std::remove_pointer_t<HWND>, decltype(&DestroyWindow)>;

void private_list() {
    using enum DropHit;
    static_assert(combine_hits(item, background) == item && combine_hits(background, item) == item);
    static_assert(combine_hits(item, unknown) == item && combine_hits(unknown, item) == item);
    static_assert(combine_hits(unknown, background) == background &&
                  combine_hits(background, unknown) == background);
    static_assert(combine_hits(unknown, unknown) == unknown);
    WindowPtr view(CreateWindowExW(WS_EX_NOACTIVATE, L"STATIC", L"", WS_POPUP, 20, 30, 400, 300, nullptr,
                                   nullptr, nullptr, nullptr),
                   DestroyWindow);
    auto add_list = [&] {
        return CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_ICON, 0, 0, 400, 300,
                               view.get(), nullptr, nullptr, nullptr);
    };
    check(bool(view), "desktop view fixture");
    ShowWindow(view.get(), SW_SHOWNOACTIVATE);
    POINT blank{380, 280};
    check(ClientToScreen(view.get(), &blank), "screen coordinates");
    check(desktop_hit(view.get(), view.get(), blank) == unknown, "missing list");
    auto list = add_list();
    check(list && desktop_hit(view.get(), list, blank) == background, "empty list");
    wchar_t text[] = L"test.txt";
    LVITEMW row{};
    row.mask = LVIF_TEXT;
    row.pszText = text;
    check(ListView_InsertItem(list, &row) == 0, "file icon");
    ListView_SetItemPosition(list, 0, 40, 40);
    RECT label{};
    check(ListView_GetItemRect(list, 0, &label, LVIR_LABEL) && !IsRectEmpty(&label), "label");
    POINT icon{(label.left + label.right) / 2, (label.top + label.bottom) / 2};
    check(ClientToScreen(list, &icon), "icon coordinates");
    check(desktop_hit(view.get(), list, icon) == item, "file label misidentified as background");
    check(desktop_hit(view.get(), list, blank) == background, "visible list background");
    check(desktop_hit(view.get(), list, {0, 0}) == unknown, "outside list");
    check(desktop_hit(view.get(), view.get(), blank) == unknown, "visible icons ignored");
    check(desktop_hit(view.get(), GetDesktopWindow(), blank) == unknown, "unrelated control");
    check(drop_folder(blank).empty(), "ordinary list treated as the Explorer desktop");
    ShowWindow(list, SW_HIDE);
    check(desktop_hit(view.get(), view.get(), icon) == background, "hidden icons still intercepted drop");
    check(desktop_hit(view.get(), list, blank) == unknown, "stale hit");
    auto second = add_list();
    check(second && desktop_hit(view.get(), view.get(), blank) == unknown, "multiple lists");
    DestroyWindow(second);
    ShowWindow(view.get(), SW_HIDE);
    check(desktop_hit(view.get(), view.get(), blank) == unknown, "invisible view");
    std::cout << "PASS private desktop list, icon veto, blank, hidden icons, stale and ambiguous hits\n";
}

bool sample_name(IAccessible* object, long id, const wstring& name) {
    VARIANT child{};
    child.vt = VT_I4;
    child.lVal = id;
    BSTR label{};
    const auto result = object->get_accName(child, &label);
    std::unique_ptr<wchar_t, decltype(&SysFreeString)> release(label, SysFreeString);
    return result == S_OK && label && (label == name || label == name + L".txt");
}

bool hits_sample(IAccessible* list, POINT at, const wstring& name) {
    VARIANT hit{};
    bool same = false;
    if (list->accHitTest(at.x, at.y, &hit) == S_OK) {
        if (hit.vt == VT_I4 && hit.lVal > 0)
            same = sample_name(list, hit.lVal, name);
        else if (hit.vt == VT_DISPATCH && hit.pdispVal) {
            ComPtr<IAccessible> object;
            same = SUCCEEDED(hit.pdispVal->QueryInterface(IID_PPV_ARGS(&object))) &&
                   sample_name(object.Get(), CHILDID_SELF, name);
        }
    }
    VariantClear(&hit);
    return same;
}

// Keep failure logs independent of actual window titles, paths and application names.
const char* point_kind(POINT at, HWND view, HWND list) {
    if (!MonitorFromPoint(at, MONITOR_DEFAULTTONULL))
        return "offscreen";
    const auto hit = WindowFromPhysicalPoint(at);
    if (!hit || hit == list || hit == view)
        return !hit ? "none" : hit == list ? "list" : "view";
    const auto root = GetAncestor(hit, GA_ROOT);
    if (root == GetAncestor(view, GA_ROOT))
        return "desktop-other";
    wchar_t raw[64]{};
    GetClassNameW(root, raw, 64);
    constexpr std::pair<wstring_view, const char*> known[]{
        {L"ConsoleWindowClass", "console"}, {L"CASCADIA_HOSTING_WINDOW_CLASS", "terminal"},
        {L"Shell_TrayWnd", "taskbar"},      {L"Shell_SecondaryTrayWnd", "taskbar"},
        {L"CabinetWClass", "folder"},       {L"#32770", "dialog"}};
    for (const auto& [match, kind] : known)
        if (raw == match)
            return kind;
    return "other";
}

// A terminal on the hosted runner can cover the entire first column
// of desktop icons. Only minimize a terminal that covers our own sample,
// then restore its placement. Never guess that a covered point is a hit.
struct TerminalCover {
    HWND window{};
    WINDOWPLACEMENT placement{sizeof(WINDOWPLACEMENT)};

    void uncover(HWND hit) {
        if (window || !hit)
            return;
        const auto root = GetAncestor(hit, GA_ROOT);
        wchar_t name[64]{};
        if (!GetClassNameW(root, name, 64) ||
            (wstring_view(name) != L"CASCADIA_HOSTING_WINDOW_CLASS" &&
             wstring_view(name) != L"ConsoleWindowClass") ||
            !GetWindowPlacement(root, &placement) || IsIconic(root))
            return;
        if (ShowWindowAsync(root, SW_SHOWMINNOACTIVE)) {
            window = root;
            std::cout << "Temporarily minimized the runner terminal covering the fixture\n";
        }
    }

    ~TerminalCover() {
        if (window && IsWindow(window))
            SetWindowPlacement(window, &placement);
    }
};

// Real Explorer on a disposable Windows runner. Do not send input, change
// Explorer preferences or rely on a particular wallpaper, locale or DPI.
void hosted_desktop() {
    HWND view{};
    EnumWindows(
        [](HWND root, LPARAM param) -> BOOL {
            wchar_t type[32]{};
            if (!GetClassNameW(root, type, 32) ||
                (wstring_view(type) != L"WorkerW" && wstring_view(type) != L"Progman"))
                return TRUE;
            DWORD shell{}, owner{};
            if (GetWindowThreadProcessId(GetShellWindow(), &shell) &&
                GetWindowThreadProcessId(root, &owner) && shell == owner) {
                auto child = FindWindowExW(root, nullptr, L"SHELLDLL_DefView", nullptr);
                if (child && IsWindowVisible(child)) {
                    *reinterpret_cast<HWND*>(param) = child;
                    return FALSE;
                }
            }
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&view));
    check(view, "Explorer desktop required");
    auto list = FindWindowExW(view, nullptr, WC_LISTVIEWW, nullptr);
    check(list && IsWindowVisible(list), "visible desktop icon list required");
    PWSTR raw{};
    hr(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &raw), "Desktop path");
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> hold(raw, CoTaskMemFree);
    const wstring desktop(raw);
    FileFolder local;
    check(local.open_shared({}, desktop), "safe local Desktop");
    RECT work{};
    check(SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0), "work area");
    std::optional<POINT> blank;
    for (int y = work.bottom - 40; y > work.top && !blank; y -= 80) {
        for (int x = work.right - 40; x > work.left; x -= 80) {
            if (WindowFromPhysicalPoint({x, y}) == list &&
                desktop_hit(view, list, {x, y}) == DropHit::background) {
                blank = POINT{x, y};
                break;
            }
        }
    }
    check(bool(blank), "no exposed desktop background point");
    check(drop_folder(*blank) == desktop, "unobscured real Desktop background");
    {
        WindowPtr cover(CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOPMOST, L"BUTTON", L"", WS_POPUP,
                                        blank->x - 10, blank->y - 10, 20, 20, nullptr, nullptr, nullptr,
                                        nullptr),
                        DestroyWindow);
        check(bool(cover), "cover window");
        ShowWindow(cover.get(), SW_SHOWNOACTIVATE);
        check(WindowFromPhysicalPoint(*blank) == cover.get() && drop_folder(*blank).empty(),
              "obscured Desktop accepted");
    }
    std::cout << "PASS Explorer desktop background and covering window\n";
    // Let Explorer observe a normal, closed file. A handle marked for
    // deletion can prevent the shell from opening or publishing its icon.
    const auto name = L"NL" + random_name().substr(0, 10);
    const auto path = join_file(desktop, name + L".txt");
    Handle sample(
        CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    check(bool(sample), "create disposable desktop icon");

    struct RemoveSample {
        const wstring& path;

        ~RemoveSample() { DeleteFileW(path.c_str()); }
    } cleanup{path};

    sample.reset();
    SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, path.c_str(), nullptr);
    std::optional<POINT> icon;
    TerminalCover cover;
    bool children{}, labels{}, named{}, positioned{}, exposed{};
    RECT box{};
    ComPtr<IAccessible> accessible;
    const auto start = Clock::now();
    do {
        long count{};
        hr(AccessibleObjectFromWindow(list, DWORD(OBJID_CLIENT), IID_PPV_ARGS(&accessible)),
           "desktop list");
        hr(accessible->get_accChildCount(&count), "desktop item count");
        children |= count > 0;
        for (long i = 1; i <= count; ++i) {
            VARIANT child{};
            child.vt = VT_I4;
            child.lVal = i;
            BSTR label{};
            if (accessible->get_accName(child, &label) != S_OK || !label)
                continue;
            std::unique_ptr<wchar_t, decltype(&SysFreeString)> release(label, SysFreeString);
            labels = true;
            if (label != name && label != name + L".txt")
                continue;
            named = true;
            long x{}, y{}, w{}, h{};
            if (accessible->accLocation(&x, &y, &w, &h, child) != S_OK || w <= 0 || h <= 0)
                continue;
            positioned = true;
            box = {x, y, x + w, y + h};
            // The middle of the combined image + text box may be empty.
            // Require a hit on this child, not a neighbouring item.
            for (int band : {2, 4, 6, 1, 3, 5, 7}) {
                POINT at{x + w / 2, y + h * band / 8};
                if (const auto hit = WindowFromPhysicalPoint(at); hit != list) {
                    cover.uncover(hit);
                    continue;
                }
                exposed = true;
                if (hits_sample(accessible.Get(), at, name)) {
                    icon = at;
                    break;
                }
            }
            if (icon)
                break;
        }
        if (!icon)
            std::this_thread::sleep_for(100ms);
    } while (!icon && Clock::now() - start < 12s);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
    std::cout << "Desktop fixture children=" << children << " labels=" << labels << " named=" << named
              << " positioned=" << positioned << " exposed=" << exposed << " hit=" << bool(icon)
              << " elapsed_ms=" << ms << std::endl;
    if (positioned && !icon) {
        const auto w = box.right - box.left, h = box.bottom - box.top;
        std::cout << "Desktop fixture relative=" << box.left - work.left << ',' << box.top - work.top
                  << " box=" << w << 'x' << h << " work=" << work.right - work.left << 'x'
                  << work.bottom - work.top << " dpi=" << GetDpiForWindow(list) << " bands=";
        for (int band = 1; band < 8; ++band)
            std::cout << point_kind({box.left + w / 2, box.top + h * band / 8}, view, list)
                      << (band < 7 ? "," : "\n");
    }
    check(bool(icon), "could not identify a visible point on the disposable file icon");
    check(desktop_hit(view, list, *icon) == DropHit::item, "file icon classified as background or unknown");
    const auto destination = drop_folder(*icon);
    check(destination != desktop, "file icon became Desktop");
    check(destination.empty(), "file icon became another folder");
    check(WindowFromPhysicalPoint(*icon) == list && hits_sample(accessible.Get(), *icon, name),
          "file icon changed during rejection check");
    {
        struct Restore {
            HWND list;

            ~Restore() { ShowWindow(list, SW_SHOWNOACTIVATE); }
        } restore{list};

        ShowWindow(list, SW_HIDE);
        check(!IsWindowVisible(list), "real icon list not hidden");
        check(WindowFromPhysicalPoint(*icon) == view, "hidden list did not expose DefView");
        check(drop_folder(*icon) == desktop, "hidden list did not resolve to Desktop");
    }
    check(WindowFromPhysicalPoint(*icon) == list && hits_sample(accessible.Get(), *icon, name),
          "file icon was not restored");
    check(drop_folder(*icon).empty(), "restored file icon accepted as a folder");
    std::cout << "PASS Explorer desktop, covered point, real file icon, hidden and restored list\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        const bool isolated = argc == 2 && wstring_view(argv[1]) == L"--isolated";
        check(isolated || (argc == 2 && wstring_view(argv[1]) == L"--hosted-drop" && test::hosted_runner()),
              "real shell checks require the manual hosted Windows runner");
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        std::unique_ptr<std::remove_pointer_t<HDESK>, decltype(&CloseDesktop)> desk(nullptr, CloseDesktop);
        if (isolated) {
            desk.reset(CreateDesktopW((L"NestLinkDrop" + random_name()).c_str(), nullptr, nullptr, 0,
                                      GENERIC_ALL, nullptr));
            check(desk && SetThreadDesktop(desk.get()), "private drop desktop");
        }
        Com com(COINIT_APARTMENTTHREADED);
        hr(com.result, "COM");
        INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES};
        check(InitCommonControlsEx(&controls), "list controls");
        check(drop_folder({LONG_MIN, LONG_MIN}).empty(), "offscreen drop");
        if (isolated)
            private_list();
        else
            hosted_desktop();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << " (Win32 " << GetLastError() << ")\n";
        return 1;
    }
}
