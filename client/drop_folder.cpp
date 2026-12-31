#include "drop_folder.hpp"
#include "file_folder.hpp"
#include <shlobj.h>
#include <exdisp.h>
#include <oleacc.h>
#include <uiautomationclient.h>

namespace nl::win {
namespace {
wstring class_name(HWND window) {
    wchar_t name[64]{};
    return GetClassNameW(window, name, 64) ? name : L"";
}

bool same_user(HANDLE process) {
    auto user = [](HANDLE owner, TOKEN_USER* storage, DWORD size) {
        HANDLE raw{};
        if (!OpenProcessToken(owner, TOKEN_QUERY, &raw))
            return false;
        Handle token(raw);
        DWORD used{};
        return GetTokenInformation(token.value, TokenUser, storage, size, &used) != FALSE;
    };
    TOKEN_USER mine[1 + SECURITY_MAX_SID_SIZE / sizeof(TOKEN_USER)]{}, theirs[std::size(mine)]{};
    return user(GetCurrentProcess(), mine, sizeof(mine)) && user(process, theirs, sizeof(theirs)) &&
           EqualSid(mine->User.Sid, theirs->User.Sid);
}

bool explorer(DWORD pid) {
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t executable[MAX_PATH]{}, windows[MAX_PATH]{};
    DWORD size = MAX_PATH;
    const UINT length = GetWindowsDirectoryW(windows, MAX_PATH);
    return length && length < MAX_PATH && process &&
           QueryFullProcessImageNameW(process.value, 0, executable, &size) &&
           !_wcsicmp(executable, join_file(windows, L"explorer.exe").c_str()) && same_user(process.value);
}

bool owns_point(HWND view, HWND hit) {
    return view && IsWindowVisible(view) && (view == hit || IsChild(view, hit));
}

bool desktop_view(HWND view, HWND root, DWORD pid) {
    // WorkerW may host the active view while GetShellWindow returns Progman.
    DWORD shell{}, owner{};
    return GetWindowThreadProcessId(GetShellWindow(), &shell) && shell == pid &&
           GetWindowThreadProcessId(view, &owner) && owner == pid && GetParent(view) == root &&
           class_name(view) == L"SHELLDLL_DefView";
}

// Ask the desktop list itself. UI Automation can expose only the enclosing
// pane on a blank point. A failed call or an arbitrary client object is not
// evidence of blank space.
DropHit list_hit(HWND list, POINT at) {
    DWORD_PTR ignored{};
    if (!SendMessageTimeoutW(list, WM_NULL, 0, 0, SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT, 250, &ignored))
        return DropHit::unknown;
    ComPtr<IAccessible> accessible;
    if (AccessibleObjectFromWindow(list, DWORD(OBJID_CLIENT), IID_PPV_ARGS(&accessible)) != S_OK ||
        !accessible)
        return DropHit::unknown;
    VARIANT self{}, role{}, found{};
    self.vt = VT_I4;
    self.lVal = CHILDID_SELF;
    const bool is_list =
        accessible->get_accRole(self, &role) == S_OK && role.vt == VT_I4 && role.lVal == ROLE_SYSTEM_LIST;
    VariantClear(&role);
    if (!is_list)
        return DropHit::unknown;
    auto result = DropHit::unknown;
    if (accessible->accHitTest(at.x, at.y, &found) == S_OK) {
        if (found.vt == VT_I4 && found.lVal >= 0)
            result = found.lVal == CHILDID_SELF ? DropHit::background : DropHit::item;
        else if (found.vt == VT_DISPATCH && found.pdispVal)
            result = DropHit::item;
    }
    VariantClear(&found);
    return result;
}

// Explorer tabs may have the same top-level HWND. Only the active shell
// view containing the hit child can supply the folder and the item index.
ComPtr<IShellView> shell_view(HWND hit, HWND root, bool desktop) {
    ComPtr<IShellWindows> windows;
    if (FAILED(CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&windows))))
        return {};
    long count = 1;
    if (!desktop && FAILED(windows->get_Count(&count)))
        return {};
    for (long i = 0; i < count; ++i) {
        ComPtr<IDispatch> dispatch;
        VARIANT index{};
        index.vt = VT_I4;
        if (desktop) {
            long handle{};
            VARIANT empty{};
            index.lVal = CSIDL_DESKTOP;
            if (windows->FindWindowSW(&index, &empty, SWC_DESKTOP, &handle, SWFO_NEEDDISPATCH, &dispatch) !=
                S_OK)
                return {};
        } else {
            index.lVal = i;
            ComPtr<IWebBrowserApp> app;
            SHANDLE_PTR hwnd{};
            if (windows->Item(index, &dispatch) != S_OK || !dispatch || FAILED(dispatch.As(&app)) ||
                FAILED(app->get_HWND(&hwnd)) || reinterpret_cast<HWND>(hwnd) != root)
                continue;
        }
        ComPtr<IServiceProvider> services;
        ComPtr<IShellBrowser> browser;
        ComPtr<IShellView> view;
        HWND child{};
        if (dispatch && SUCCEEDED(dispatch.As(&services)) &&
            SUCCEEDED(services->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&browser))) &&
            SUCCEEDED(browser->QueryActiveShellView(&view)) && view && SUCCEEDED(view->GetWindow(&child)) &&
            owns_point(child, hit))
            return view;
    }
    return {};
}

wstring folder_of(IFolderView2* view, bool desktop) {
    if (desktop) {
        PWSTR path{};
        if (FAILED(SHGetKnownFolderPath(FOLDERID_Desktop, KF_FLAG_DONT_VERIFY, nullptr, &path)))
            return {};
        std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> hold(path, CoTaskMemFree);
        return path;
    }
    ComPtr<IPersistFolder2> folder;
    PIDLIST_ABSOLUTE pidl{};
    if (FAILED(view->GetFolder(IID_PPV_ARGS(&folder))) || folder->GetCurFolder(&pidl) != S_OK || !pidl)
        return {};
    ComPtr<IShellItem> item;
    const auto result = SHCreateItemFromIDList(pidl, IID_PPV_ARGS(&item));
    ILFree(pidl);
    return SUCCEEDED(result) ? drop_folder_path(item.Get()) : wstring{};
}

ComPtr<IShellItem> named_item(IFolderView2* view, int index, wstring_view label) {
    ComPtr<IShellItem> item;
    PWSTR name{};
    if (index < 0 || FAILED(view->GetItem(index, IID_PPV_ARGS(&item))) || !item ||
        FAILED(item->GetDisplayName(SIGDN_NORMALDISPLAY, &name)) || !name)
        return {};
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> hold(name, CoTaskMemFree);
    if (label != name)
        return {};
    return item;
}

ComPtr<IShellItem> item_at(IFolderView2* view, IUIAutomationElement* row, HWND list, wstring_view label) {
    // The desktop's ListView provider can report both PositionInSet and
    // ChildId as zero. Match its on-screen rectangle to the shell's own
    // visible object positions. Icon origins can be just above their label.
    RECT bounds{};
    if (FAILED(row->get_CurrentBoundingRectangle(&bounds)) || IsRectEmpty(&bounds))
        return {};
    MapWindowPoints(HWND_DESKTOP, list, reinterpret_cast<POINT*>(&bounds), 2);
    const int edge = MulDiv(5, GetDpiForWindow(list), 96);
    bounds.left -= edge;
    bounds.top -= edge;
    ComPtr<IShellItem> found;
    int last = -1;
    const auto until = Clock::now() + 750ms;
    while (Clock::now() < until) {
        int index = -1;
        auto next = view->GetVisibleItem(last, FALSE, &index);
        if (next == S_FALSE || (next == S_OK && index == -1))
            return found;
        if (next != S_OK || index <= last)
            return {};
        last = index;
        PITEMID_CHILD pidl{};
        if (view->Item(index, &pidl) != S_OK || !pidl)
            return {};
        POINT position{};
        const auto result = view->GetItemPosition(pidl, &position);
        ILFree(pidl);
        if (result != S_OK)
            return {};
        if (PtInRect(&bounds, position)) {
            if (auto item = named_item(view, index, label)) {
                if (found)
                    return {}; // ambiguous overlapping icons
                found = std::move(item);
            }
        }
    }
    return {};
}

// DirectUI restarts PositionInSet at 1 in each group. IFolderView2 instead
// numbers all rows in display order. Count complete preceding groups using
// a row's SizeOfSet, including rows that are currently scrolled out of view.
int view_position(IUIAutomationTreeWalker* walker, IUIAutomationElement* row) {
    ComPtr<IUIAutomationElement4> element;
    ComPtr<IUIAutomationElement> parent;
    CONTROLTYPEID type{};
    int position{};
    if (FAILED(row->QueryInterface(IID_PPV_ARGS(&element))) ||
        FAILED(element->get_CurrentPositionInSet(&position)) || position <= 0 ||
        FAILED(walker->GetParentElement(row, &parent)) || !parent ||
        FAILED(parent->get_CurrentControlType(&type)))
        return 0;
    if (type != UIA_GroupControlTypeId)
        return position;
    const auto until = Clock::now() + 500ms;
    while (Clock::now() < until) {
        ComPtr<IUIAutomationElement> group;
        if (FAILED(walker->GetPreviousSiblingElement(parent.Get(), &group)))
            return 0;
        if (!group)
            return position;
        if (FAILED(group->get_CurrentControlType(&type)))
            return 0;
        if (type != UIA_GroupControlTypeId)
            return type == UIA_HeaderControlTypeId ? position : 0;
        ComPtr<IUIAutomationElement> child;
        if (FAILED(walker->GetFirstChildElement(group.Get(), &child)))
            return 0;
        int size{};
        while (child && Clock::now() < until) {
            if (FAILED(child->get_CurrentControlType(&type)))
                return 0;
            if (type == UIA_ListItemControlTypeId || type == UIA_DataItemControlTypeId) {
                if (FAILED(child.As(&element)) || FAILED(element->get_CurrentSizeOfSet(&size)))
                    return 0;
                break;
            }
            ComPtr<IUIAutomationElement> next;
            if (FAILED(walker->GetNextSiblingElement(child.Get(), &next)))
                return 0;
            child = std::move(next);
        }
        if (size <= 0 || position > INT_MAX - size)
            return 0;
        position += size;
        parent = std::move(group);
    }
    return 0;
}

wstring item_folder(IFolderView2* view, IUIAutomationTreeWalker* walker, IUIAutomationElement* row,
                    HWND hit) {
    // Use the actual shell item, never append the accessible label to a
    // path. Extensions may be hidden and labels may be localized.
    BSTR raw{};
    if (FAILED(row->get_CurrentName(&raw)) || !raw)
        return {};
    std::unique_ptr<wchar_t, decltype(&SysFreeString)> hold(raw, SysFreeString);
    const wstring_view label(raw, SysStringLen(raw));
    int position = view_position(walker, row);
    auto item = named_item(view, position - 1, label);
    // A grouped view may report a group-relative position. Try the other
    // provider and then geometry even if the first index was nonzero.
    ComPtr<IUIAutomationLegacyIAccessiblePattern> legacy;
    if (!item &&
        SUCCEEDED(row->GetCurrentPatternAs(UIA_LegacyIAccessiblePatternId, IID_PPV_ARGS(&legacy))) &&
        legacy && SUCCEEDED(legacy->get_CurrentChildId(&position)) && position > 0)
        item = named_item(view, position - 1, label);
    if (!item)
        item = item_at(view, row, hit, label);
    return drop_folder_path(item.Get());
}

DropHit target(IUIAutomation* automation, IFolderView2* view, POINT point, DWORD pid, HWND hit,
               wstring& item) {
    ComPtr<IUIAutomationElement> node;
    ComPtr<IUIAutomationTreeWalker> walker;
    if (!automation || FAILED(automation->ElementFromPoint(point, &node)) ||
        FAILED(automation->get_ControlViewWalker(&walker)) || !walker)
        return {};
    bool group{};
    for (int depth = 0; node && depth < 6; ++depth) {
        CONTROLTYPEID type{};
        int process{};
        if (FAILED(node->get_CurrentProcessId(&process)) || DWORD(process) != pid ||
            FAILED(node->get_CurrentControlType(&type)))
            return {};
        if (type == UIA_ListItemControlTypeId || type == UIA_DataItemControlTypeId) {
            item = item_folder(view, walker.Get(), node.Get(), hit);
            return DropHit::item;
        }
        if (type == UIA_ListControlTypeId || type == UIA_DataGridControlTypeId) {
            int count{};
            if (!depth || group || (view->ItemCount(SVGIO_ALLVIEW, &count) == S_OK && !count))
                return DropHit::background;
            return {};
        }
        group |= type == UIA_GroupControlTypeId;
        // Explorer exposes the text cells of a details row as Edit nodes
        // within DirectUI. Only their enclosing shell item can be a target.
        if (type != UIA_GroupControlTypeId && type != UIA_TextControlTypeId &&
            type != UIA_ImageControlTypeId && type != UIA_CustomControlTypeId &&
            type != UIA_PaneControlTypeId &&
            !(type == UIA_EditControlTypeId && class_name(hit) == L"DirectUIHWND"))
            return {};
        ComPtr<IUIAutomationElement> parent;
        if (FAILED(walker->GetParentElement(node.Get(), &parent)))
            return {};
        node = std::move(parent);
    }
    return {};
}
} // namespace

DropHit desktop_hit(HWND view, HWND hit, POINT physical) {
    if (!view || !IsWindowVisible(view))
        return DropHit::unknown;
    const auto list = FindWindowExW(view, nullptr, L"SysListView32", nullptr);
    if (!list || FindWindowExW(view, list, L"SysListView32", nullptr))
        return DropHit::unknown;
    // With "Show desktop icons" off, DefView itself receives the hit.
    const bool visible = IsWindowVisible(list) != FALSE;
    if (hit != (visible ? list : view))
        return DropHit::unknown;
    RECT bounds{};
    auto point = physical;
    if (!GetClientRect(hit, &bounds) || !ScreenToClient(hit, &point) || !PtInRect(&bounds, point))
        return DropHit::unknown;
    return visible ? list_hit(list, physical) : DropHit::background;
}

wstring drop_folder_path(IShellItem* item) {
    PWSTR path{};
    if (!item || FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) || !path)
        return {};
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> hold(path, CoTaskMemFree);
    FileFolder local;
    // ZIPs may advertise SFGAO_FOLDER. Require an actual local directory.
    return local.open_shared({}, path) ? wstring(path) : wstring{};
}

wstring drop_folder(POINT physical) {
    const auto hit = WindowFromPhysicalPoint(physical);
    const auto root = GetAncestor(hit, GA_ROOT);
    auto type = class_name(root);
    const bool desktop = type == L"Progman" || type == L"WorkerW";
    DWORD pid{};
    if ((!desktop && type != L"CabinetWClass" && type != L"ExploreWClass") ||
        !GetWindowThreadProcessId(hit, &pid) || !explorer(pid))
        return {};
    auto view = shell_view(hit, root, desktop);
    ComPtr<IFolderView2> folder;
    ComPtr<IUIAutomation2> automation;
    HWND child{};
    if (!view || FAILED(view.As(&folder)) || FAILED(view->GetWindow(&child)) || !owns_point(child, hit))
        return {};
    if (SUCCEEDED(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&automation)))) {
        automation->put_ConnectionTimeout(500);
        automation->put_TransactionTimeout(500);
    }
    auto current = folder_of(folder.Get(), desktop);
    if (!drive_path(current))
        return {};
    auto resolve = [&] {
        wstring item;
        auto seen = target(automation.Get(), folder.Get(), physical, pid, hit, item);
        if (desktop && seen != DropHit::item && desktop_view(child, root, pid))
            seen = combine_hits(seen, desktop_hit(child, hit, physical));
        // Either provider can veto a background drop. Only a validated
        // shell item from the active view can supply an icon's folder.
        return std::pair{seen, seen == DropHit::background ? current : std::move(item)};
    };
    auto destination = resolve();
    const auto& path = destination.second;
    HWND again{};
    FileFolder checked;
    if (!drive_path(path) || !checked.open_shared({}, path) ||
        current != folder_of(folder.Get(), desktop) || WindowFromPhysicalPoint(physical) != hit ||
        destination != resolve() || FAILED(view->GetWindow(&again)) || again != child ||
        !owns_point(child, hit) || WindowFromPhysicalPoint(physical) != hit)
        return {};
    return path;
}
} // namespace nl::win
