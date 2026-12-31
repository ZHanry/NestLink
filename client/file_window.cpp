#include "file_window.hpp"
#include <windowsx.h>
#include <commdlg.h>
#include <shlobj.h>
#include <uxtheme.h>

namespace nl::win {
using namespace palette;

namespace {
wstring short_size(uint64_t bytes) {
    constexpr auto units = std::array{L"B", L"KB", L"MB", L"GB", L"TB"};
    double n = double(bytes);
    size_t i{};
    while (n >= 1024 && i + 1 < units.size()) {
        n /= 1024;
        ++i;
    }
    wchar_t value[40]{};
    swprintf_s(value, i && n < 100 ? L"%.1f %s" : L"%.0f %s", n, units[i]);
    return value;
}

wstring modified_time(uint64_t ticks) {
    FILETIME utc{DWORD(ticks), DWORD(ticks >> 32)}, local{};
    SYSTEMTIME t{};
    if (!ticks || !FileTimeToLocalFileTime(&utc, &local) || !FileTimeToSystemTime(&local, &t))
        return L"—";
    wchar_t value[40]{};
    swprintf_s(value, L"%04u/%02u/%02u %02u:%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    return value;
}

wstring file_status(const FileJob& job) {
    switch (job.status) {
        case FileStatus::queued:
            return L"排队中";
        case FileStatus::waiting:
            return L"等待接收";
        case FileStatus::running:
            return job.percent == 100 ? L"正在保存…" : std::to_wstring(job.percent) + L"%";
        case FileStatus::done:
            return L"已完成";
        case FileStatus::failed:
            return job.error.empty() ? L"传输失败" : job.error;
        case FileStatus::canceled:
            return L"已取消";
    }
    return {};
}

wstring remote_label(wstring_view path) {
    return drive_path(path) ? wstring(path) : join_file(L"下载", path);
}

wstring caption_of(HWND window) {
    wstring result(GetWindowTextLengthW(window) + 1, L'\0');
    result.resize(GetWindowTextW(window, result.data(), int(result.size())));
    return result;
}

void title(HWND window, const wstring& text) {
    if (caption_of(window) != text)
        SetWindowTextW(window, text.c_str());
}

void cell(HWND list, int row, int column, const wstring& value) {
    LVITEMW item{};
    item.iSubItem = column;
    item.pszText = const_cast<wchar_t*>(value.c_str());
    SendMessageW(list, LVM_SETITEMTEXTW, row, reinterpret_cast<LPARAM>(&item));
}

void columns(HWND list, std::initializer_list<const wchar_t*> labels) {
    int index{};
    for (auto name : labels) {
        LVCOLUMNW column{LVCF_TEXT | LVCF_FMT};
        column.pszText = const_cast<wchar_t*>(name);
        column.fmt = wstring_view(name) == L"大小" ? LVCFMT_RIGHT : LVCFMT_LEFT;
        ListView_InsertColumn(list, index++, &column);
    }
}

void insert_row(HWND list, int row, const wstring& name, int icon = -1) {
    LVITEMW item{};
    item.mask = LVIF_TEXT | (icon >= 0 ? LVIF_IMAGE : 0);
    item.iItem = row;
    item.iImage = icon;
    item.pszText = const_cast<wchar_t*>(name.c_str());
    ListView_InsertItem(list, &item);
}

void select_all(HWND list, bool select) {
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    const int count = ListView_GetItemCount(list);
    for (int i = 0; i < count; ++i)
        ListView_SetCheckState(list, i, select);
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, nullptr, FALSE);
}
} // namespace

bool FileWindow::open(HWND parent, std::shared_ptr<FileSession> current, const wstring& local,
                      const wstring& peer, wstring message, bool activate) {
    if (!current || !current->alive())
        return false;
    if (window && current != session)
        close();
    if (!window) {
        session = std::move(current);
        local_name = local;
        peer_name = peer;
        hint = std::move(message);
        ticket = utf8(random_name());
        WNDCLASSEXW wc{sizeof(wc)};
        wc.style = CS_DBLCLKS;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(101));
        wc.lpfnWndProc = procedure;
        wc.lpszClassName = L"NestLink.Files";
        RegisterClassExW(&wc);
        MONITORINFO monitor{sizeof(monitor)};
        GetMonitorInfoW(MonitorFromWindow(parent, MONITOR_DEFAULTTOPRIMARY), &monitor);
        auto work = monitor.rcWork;
        dpi = parent ? GetDpiForWindow(parent) : GetDpiForSystem();
        RECT frame{0, 0, px(964), px(620)};
        AdjustWindowRectExForDpi(&frame, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
        const int w = std::min(frame.right - frame.left, work.right - work.left);
        const int h = std::min(frame.bottom - frame.top, work.bottom - work.top);
        if (!CreateWindowExW(0, wc.lpszClassName, L"文件传输  ·  NestLink",
                             WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, (work.left + work.right - w) / 2,
                             (work.top + work.bottom - h) / 2, w, h, nullptr, nullptr, wc.hInstance,
                             this)) {
            session.reset();
            return false;
        }
        session->browse(false);
        if (session->automatic())
            session->browse(true);
    }
    if (IsIconic(window))
        ShowWindow(window, activate ? SW_RESTORE : SW_SHOWNOACTIVATE);
    else
        ShowWindow(window, activate ? SW_SHOW : SW_SHOWNOACTIVATE);
    if (activate)
        SetForegroundWindow(window);
    else
        SetWindowPos(window, HWND_TOP, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE);
    return true;
}

void FileWindow::close() {
    if (window)
        DestroyWindow(window);
}

void FileWindow::initialize() {
    INITCOMMONCONTROLSEX classes{sizeof(classes), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&classes);
    tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP, 0, 0, 0, 0,
                          window, nullptr, GetModuleHandleW(nullptr), nullptr);
    auto child = [&](int id, const wchar_t* type, const wchar_t* text, DWORD style) {
        auto handle =
            CreateWindowExW(0, type, text, WS_CHILD | WS_TABSTOP | WS_VISIBLE | style, 0, 0, 0, 0, window,
                            reinterpret_cast<HMENU>(INT_PTR(id)), GetModuleHandleW(nullptr), nullptr);
        check(handle != nullptr, "file control");
        return handle;
    };
    auto button = [&](int id, const wchar_t* label) {
        auto ctrl = child(id, WC_BUTTONW, label, BS_OWNERDRAW);
        TOOLINFOW info{sizeof(info)};
        info.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        info.hwnd = window;
        info.uId = reinterpret_cast<UINT_PTR>(ctrl);
        info.lpszText = const_cast<wchar_t*>(label);
        SendMessageW(tip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&info));
    };
    auto table_view = [&](int id, bool checks) {
        auto list = child(id, WC_LISTVIEWW, L"",
                          LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS | LVS_SINGLESEL);
        SetWindowTheme(list, L"Explorer", nullptr);
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER |
                                                    LVS_EX_INFOTIP | (checks ? LVS_EX_CHECKBOXES : 0));
        ListView_SetTextColor(list, RGB(32, 33, 54));
        return list;
    };
    button(upload, L"发送到远端 →");
    button(download, L"← 取回到本机");
    for (int side : {0, 1}) {
        auto& pane = panes[side];
        const auto base = side ? remote_base : local_base;
        button(base + back, L"返回");
        button(base + up, L"上一级");
        button(base + refresh, L"刷新");
        button(base + make_folder, L"新建文件夹");
        pane.path = child(base + address, WC_COMBOBOXW, L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL);
        SendMessageW(pane.path, CB_LIMITTEXT, 2048, 0);
        SendMessageW(pane.path, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"下载"));
        pane.list = table_view(base + table, true);
        columns(pane.list, {L"名称", L"修改时间", L"类型", L"大小"});
    }
    button(choose, L"选择文件…");
    button(pause_queue, L"暂停排队");
    button(cancel_item, L"取消");
    button(retry_item, L"重试");
    button(cancel_all, L"全部取消");
    button(clear_queue, L"清除记录");
    queue = table_view(queue_id, false);
    columns(queue, {L"名称", L"状态", L"大小", L"发送位置", L"接收位置"});
    scale(GetDpiForWindow(window));
    drops.attach(window, {[this] { return session && session->alive() ? ticket : string{}; },
                          [this](DropState next) {
                              dragging = next;
                              if (next == DropState::ready)
                                  warning.clear();
                              else if (next == DropState::failed && warning.empty())
                                  warning = L"请拖入不超过 128 个本地文件";
                              InvalidateRect(window, nullptr, FALSE);
                          },
                          [this](const string& token, std::vector<wstring> files, POINTL) {
                              return token == ticket && add_files(std::move(files));
                          }});
    SetTimer(window, 1, 125, nullptr);
    update(true);
}

void FileWindow::dispose() {
    drops.reset();
    if (tip && IsWindow(tip))
        DestroyWindow(tip);
    tip = nullptr;
    if (font)
        DeleteObject(std::exchange(font, nullptr));
    if (icons)
        ImageList_Destroy(std::exchange(icons, nullptr));
    session.reset();
    state = {};
    for (auto& pane : panes)
        pane = {};
    queue_ids.clear();
    ticket.clear();
    warning.clear();
    splitting = changing = false;
    dragging = DropState::none;
    incoming_status.clear();
    window = queue = nullptr;
}

void FileWindow::scale(UINT value) {
    dpi = value;
    auto old = font;
    font =
        CreateFontW(-px(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    EnumChildWindows(
        window,
        [](HWND child, LPARAM object) -> BOOL {
            SendMessageW(child, WM_SETFONT, WPARAM(object), TRUE);
            return TRUE;
        },
        reinterpret_cast<LPARAM>(font));
    if (old)
        DeleteObject(old);
    auto before = icons;
    icons = ImageList_Create(px(18), px(30), ILC_COLOR32 | ILC_MASK, 2, 1);
    for (auto type : {SIID_DOCNOASSOC, SIID_FOLDER}) {
        SHSTOCKICONINFO info{sizeof(info)};
        if (SUCCEEDED(SHGetStockIconInfo(type, SHGSI_ICON | SHGSI_SMALLICON, &info))) {
            auto dc = CreateCompatibleDC(nullptr);
            BITMAPINFO spec{{sizeof(BITMAPINFOHEADER), px(18), -px(30), 1, 32, BI_RGB}};
            void* pixels{};
            auto bitmap = CreateDIBSection(dc, &spec, DIB_RGB_COLORS, &pixels, nullptr, 0);
            auto initial = SelectObject(dc, bitmap);
            if (pixels) {
                memset(pixels, 0, size_t(px(18)) * px(30) * 4);
                DrawIconEx(dc, px(1), px(7), info.hIcon, px(16), px(16), 0, nullptr, DI_NORMAL);
            }
            SelectObject(dc, initial);
            ImageList_Add(icons, bitmap, nullptr);
            DeleteObject(bitmap);
            DeleteDC(dc);
            DestroyIcon(info.hIcon);
        }
    }
    for (auto& pane : panes) {
        ListView_SetImageList(pane.list, icons, LVSIL_SMALL);
        SendMessageW(pane.path, CB_SETITEMHEIGHT, WPARAM(-1), px(23));
        SendMessageW(pane.path, CB_SETITEMHEIGHT, 0, px(25));
    }
    ListView_SetImageList(queue, icons, LVSIL_SMALL);
    if (before)
        ImageList_Destroy(before);
    layout();
}

void FileWindow::layout() {
    if (!queue)
        return;
    RECT bounds{};
    GetClientRect(window, &bounds);
    width = dip(bounds.right);
    height = dip(bounds.bottom);
    if (width < 1 || height < 1)
        return;
    auto place = [&](int id, float x, float y, float w, float h) {
        SetWindowPos(GetDlgItem(window, id), nullptr, px(x), px(y), std::max(1, px(x + w) - px(x)),
                     std::max(1, px(y + h) - px(y)), SWP_NOZORDER | SWP_NOACTIVATE);
    };
    auto widths = [&](HWND list, std::initializer_list<float> sizes) {
        int index = 0;
        for (auto w : sizes)
            ListView_SetColumnWidth(list, index++, px(w));
    };
    const auto qh = std::clamp(queue_height, 110.f, std::max(110.f, height - 295));
    queue_top = height - 16 - qh;
    const auto pw = (width - 44) / 2;
    place(upload, width / 2 - 145, 17, 139, 34);
    place(download, width / 2 + 6, 17, 139, 34);
    for (int side : {0, 1}) {
        auto& pane = panes[side];
        const auto base = side ? remote_base : local_base;
        const float x = side ? width / 2 + 6 : 16.f;
        pane.bounds = {x, 68, pw, queue_top - 80};
        const float step = pw < 370 ? 30.f : 34.f;
        for (int i = 0; i < 4; ++i)
            place(base + i, x + 8 + i * step, 75, step - 2, 31);
        place(base + address, x + 12 + 4 * step, 76, pw - 22 - 4 * step, 215);
        place(base + table, x + 2, 114, pw - 4, pane.bounds.bottom() - 144);
        const auto type = pw >= 430 ? 56.f : 0.f, time = pw >= 360 ? 120.f : 0.f;
        const float size = 76;
        widths(pane.list, {std::max(96.f, pw - 26 - size - type - time), time, type, size});
    }
    place(choose, 112, queue_top + 5, 92, 30);
    place(pause_queue, width - 405, queue_top + 5, 90, 30);
    place(retry_item, width - 313, queue_top + 5, 56, 30);
    place(cancel_item, width - 255, queue_top + 5, 58, 30);
    place(cancel_all, width - 195, queue_top + 5, 84, 30);
    place(clear_queue, width - 109, queue_top + 5, 84, 30);
    place(queue_id, 18, queue_top + 40, width - 36, qh - 43);
    const auto paths = std::max(100.f, (width - 56 - 190 - 152 - 78) / 2);
    widths(queue, {190, 152, 78, paths, paths});
    InvalidateRect(window, nullptr, FALSE);
}

void FileWindow::paint(HDC dc) {
    RECT rect{};
    GetClientRect(window, &rect);
    if (IsRectEmpty(&rect))
        return;
    canvas.begin(dc, rect, float(dpi));
    canvas.rect({0, 0, width, height}, backdrop);
    const auto name_width = width / 2 - 252;
    for (int side : {0, 1}) {
        const auto& pane = panes[side];
        const auto b = pane.bounds;
        const auto label = side ? L"远端" : L"本机";
        const auto accent = side ? green : purple;
        const auto badge = side ? mint : lavender;
        const float x = side ? width - 58 : 16;
        canvas.rect({x, 22, 42, 23}, badge, 6);
        canvas.text({x, 22, 42, 23}, label, 12, accent, true, Align::center);
        canvas.text({side ? width - 66 - name_width : 66, 12, name_width, 43},
                    side ? peer_name : local_name, 18, ink, true, side ? Align::right : Align::left);
        canvas.rect(b, white, 10);
        canvas.stroke(b, line, 10);
        canvas.rect({b.x + 1, 113, b.w - 2, 1}, line);
        canvas.rect({b.x + 1, b.bottom() - 29, b.w - 2, 1}, line);
        wstring status;
        auto data = pane.listing;
        const bool manual = side && session && !session->automatic();
        if (manual)
            status = L"由对方选择保存位置";
        else if (pane.creating)
            status = L"输入文件夹名称，按 Enter 创建，Esc 取消";
        else if (!data || data->loading)
            status = L"正在读取…";
        else if (!data->error.empty())
            status = data->error;
        else {
            status = (data->more ? L"显示前 " : L"共 ") + std::to_wstring(data->rows.size()) + L" 项";
            if (pane.checked)
                status += L"  ·  已选 " + std::to_wstring(pane.checked) + L" 项";
            if (data->more)
                status += L"  ·  可输入子目录";
            else if (pane.drives && !pane.checked)
                status += L"  ·  展开地址栏可切换磁盘";
        }
        canvas.text({b.x + 11, b.bottom() - 28, b.w - 22, 27}, status, 12,
                    data && !data->error.empty() ? red : muted);
    }
    auto q = Box{16, queue_top, width - 32, height - queue_top - 16};
    canvas.rect(q, white, 10);
    canvas.stroke(q, line, 10);
    canvas.text({30, queue_top, 88, 40}, L"传输列表", 14, ink, true);
    const bool drag = dragging == DropState::ready;
    auto detail = drag                    ? L"松开以发送文件"
                  : !warning.empty()      ? warning
                  : !state.notice.empty() ? state.notice
                  : state.paused          ? L"当前文件完成后暂停"
                  : state.jobs.empty()    ? L"每个文件最大 128 MiB"
                                          : L"共 " + std::to_wstring(state.jobs.size()) + L" 项";
    canvas.text({218, queue_top, std::max(0.f, width - 632), 40}, detail, 12,
                drag                                        ? purple
                : !warning.empty() || !state.notice.empty() ? red
                                                            : muted);
    canvas.rect({17, queue_top + 39, width - 34, 1}, line);
    if (drag)
        canvas.stroke({4, 4, width - 8, height - 8}, purple, 10, 2);
    canvas.end();
}

void FileWindow::paint_button(const DRAWITEMSTRUCT& info) {
    const auto id = int(info.CtlID);
    const bool disabled = info.itemState & ODS_DISABLED, pressed = info.itemState & ODS_SELECTED;
    auto bounds = Box{0, 0, dip(info.rcItem.right), dip(info.rcItem.bottom)};
    auto w = bounds.w, h = bounds.h;
    const bool primary = id == upload || id == download;
    const auto color = disabled ? 0xa3a6b7 : primary ? white : pressed ? purple_dark : mid;
    control.begin(info.hDC, info.rcItem, float(dpi));
    control.rect(bounds, primary ? backdrop : white);
    if (primary)
        control.rect(bounds, disabled ? line : pressed ? purple_dark : purple, 8);
    else if (pressed || info.itemState & ODS_HOTLIGHT)
        control.rect(bounds, lavender, 6);
    if (id >= local_base) {
        auto tool = (id - local_base) % 10;
        const float x = w / 2 - 8, y = h / 2 - 8;
        if (tool == back || tool == refresh)
            control.icon(tool == back ? Icon::back : Icon::refresh, x, y, 16, color, 1.5f);
        else if (tool == up) {
            control.poly({{x + 2, y + 8}, {x + 8, y + 2}, {x + 14, y + 8}}, color, 1.5f);
            control.line(x + 8, y + 2, x + 8, y + 15, color, 1.5f);
        } else {
            control.stroke({x, y + 4, 16, 11}, color, 2, 1.4f);
            control.line(x + 2, y + 2, x + 6, y + 2, color, 1.5f);
            control.circle(x + 14, y + 13, 6, disabled ? muted : purple);
            control.icon(Icon::add, x + 10, y + 9, 8, white, 1.5f);
        }
    } else {
        control.text(bounds, caption_of(info.hwndItem), primary ? 13.5f : 12.5f, color, primary,
                     Align::center);
    }
    if ((info.itemState & ODS_FOCUS) && !(info.itemState & ODS_NOFOCUSRECT))
        control.stroke(bounds.inset(2), primary ? white : purple, 5, 1.3f);
    control.end();
}

void FileWindow::address_text(int side) {
    auto& pane = panes[side];
    if (pane.creating || pane.editing)
        return;
    auto path = pane.listing ? pane.listing->path : wstring{};
    const bool was_changing = std::exchange(changing, true);
    title(pane.path, side ? remote_label(path) : path);
    changing = was_changing;
}

void FileWindow::refresh_table(int side) {
    auto& pane = panes[side];
    auto list = pane.list;
    changing = true;
    if (pane.drives != state.drives[side]) {
        pane.drives = state.drives[side];
        while (SendMessageW(pane.path, CB_GETCOUNT, 0, 0) > 1)
            SendMessageW(pane.path, CB_DELETESTRING, 1, 0);
        for (int d = 0; d < 26; ++d)
            if (pane.drives & (1u << d)) {
                wchar_t drive[]{wchar_t(L'A' + d), L':', L'\\', 0};
                SendMessageW(pane.path, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(drive));
            }
    }
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(list);
    pane.checked = 0;
    int row{};
    if (pane.listing && pane.listing->error.empty()) {
        for (const auto& item : pane.listing->rows) {
            insert_row(list, row, item.name, item.folder ? 1 : 0);
            cell(list, row, 1, modified_time(item.modified));
            auto ext = std::filesystem::path(item.name).extension().wstring();
            cell(list, row, 2, item.folder ? L"文件夹" : ext.empty() ? L"文件" : ext.substr(1));
            if (!item.folder)
                cell(list, row, 3, short_size(item.bytes));
            ++row;
        }
    }
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, nullptr, TRUE);
    changing = false;
    address_text(side);
}

void FileWindow::refresh_queue() {
    int index = ListView_GetNextItem(queue, -1, LVNI_SELECTED);
    string selected = index >= 0 && size_t(index) < queue_ids.size() ? queue_ids[index] : "";
    bool rebuild = queue_ids.size() != state.jobs.size();
    if (!rebuild)
        for (size_t i = 0; i < queue_ids.size(); ++i)
            rebuild |= queue_ids[i] != state.jobs[i].id;
    changing = true;
    SendMessageW(queue, WM_SETREDRAW, FALSE, 0);
    if (rebuild) {
        ListView_DeleteAllItems(queue);
        queue_ids.clear();
    }
    int row{};
    for (const auto& job : state.jobs) {
        if (rebuild) {
            queue_ids.push_back(job.id);
            insert_row(queue, row, job.name);
            if (job.id == selected)
                ListView_SetItemState(queue, row, LVIS_SELECTED | LVIS_FOCUSED,
                                      LVIS_SELECTED | LVIS_FOCUSED);
        } else
            cell(queue, row, 0, job.name);
        cell(queue, row, 1, file_status(job));
        cell(queue, row, 2, short_size(job.bytes));
        cell(queue, row, 3, job.pull ? L"远端 · " + remote_label(job.source) : job.source);
        auto target = job.pull               ? job.target
                      : session->automatic() ? L"远端 · " + remote_label(job.target)
                                             : L"对方选择";
        if (!job.saved_as.empty() && job.name != job.saved_as)
            target = join_file(target, job.saved_as);
        cell(queue, row, 4, target);
        ++row;
    }
    SendMessageW(queue, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(queue, nullptr, FALSE);
    changing = false;
}

void FileWindow::controls() {
    if (!queue || !session)
        return;
    auto enable = [&](int id, bool on) { EnableWindow(GetDlgItem(window, id), on); };
    const bool automatic = session->automatic();
    enable(choose, !automatic || panes[1].ready());
    for (int side : {0, 1}) {
        auto& p = panes[side];
        const auto base = side ? remote_base : local_base;
        const bool enabled = !side || automatic;
        enable(base + back, enabled && !p.history.empty());
        enable(base + up, enabled && p.listing && !p.listing->path.empty() &&
                              !(drive_path(p.listing->path) && p.listing->path.size() == 3));
        enable(base + refresh, enabled);
        enable(base + make_folder, enabled && p.ready());
        enable(base + address, enabled);
        enable(base + table, enabled);
        auto id = side ? download : upload;
        if (side && !incoming_status.empty()) {
            enable(id, true);
            title(GetDlgItem(window, id),
                  incoming_status == L"待接收" ? L"待接收…" : L"接收中 " + incoming_status);
            continue;
        }
        enable(id, p.checked && p.ready() && (!automatic || panes[!side].ready()) && (!side || automatic));
        wstring count = p.checked ? L" (" + std::to_wstring(p.checked) + L")" : L"";
        title(GetDlgItem(window, id), side ? L"← 取回到本机" + count : L"发送到远端" + count + L" →");
    }
    const int index = ListView_GetNextItem(queue, -1, LVNI_SELECTED);
    const bool selected = index >= 0 && size_t(index) < state.jobs.size();
    const auto phase = selected ? state.jobs[index].status : FileStatus::done;
    bool cancellable = false, complete = false, pending = false;
    for (const auto& job : state.jobs) {
        pending |= job.status == FileStatus::queued;
        if (job.status == FileStatus::queued || job.status == FileStatus::waiting ||
            job.status == FileStatus::running)
            cancellable = true;
        else
            complete = true;
    }
    enable(cancel_item,
           phase == FileStatus::queued || phase == FileStatus::waiting || phase == FileStatus::running);
    enable(retry_item, phase == FileStatus::failed || phase == FileStatus::canceled);
    enable(pause_queue, pending || state.paused);
    enable(clear_queue, complete);
    enable(cancel_all, cancellable);
    title(GetDlgItem(window, pause_queue), state.paused ? L"继续排队" : L"暂停排队");
    InvalidateRect(window, nullptr, FALSE);
}

void FileWindow::update(bool force) {
    if (!session || !session->alive()) {
        close();
        return;
    }
    if (!session->snapshot(state) && !force)
        return;
    for (int side : {0, 1}) {
        auto& p = panes[side];
        // The queue or a superseded directory may publish before the
        // worker reaches the latest navigation. Leave the new address up.
        if (p.requested != state.navigation[side])
            continue;
        if (force || p.listing != state.panes[side]) {
            p.listing = state.panes[side];
            refresh_table(side);
        }
    }
    refresh_queue();
    controls();
}

void FileWindow::browse(int side, wstring path, wstring create) {
    auto& p = panes[side];
    p.creating = p.editing = false;
    p.requested = ++navigation;
    auto loading = std::make_shared<FileListing>();
    loading->path = path;
    loading->loading = true;
    p.listing = std::move(loading);
    // Retire the previous list immediately, including Ctrl+Enter and drops.
    refresh_table(side);
    controls();
    session->browse(side != 0, std::move(path), std::move(create), p.requested);
}

void FileWindow::navigate(int side, wstring path, bool history) {
    if (side && !session->automatic())
        return;
    auto& p = panes[side];
    warning.clear();
    if (history && p.listing && path != p.listing->path && p.listing->error.empty()) {
        if (p.history.size() == 64)
            p.history.erase(p.history.begin());
        p.history.push_back(p.listing->path);
    }
    browse(side, std::move(path));
}

void FileWindow::submit(int side) {
    auto& p = panes[side];
    auto value = caption_of(p.path);
    if (p.creating && p.listing) {
        if (!valid_file_name(utf8(value))) {
            warning = L"请输入有效的文件夹名称";
            InvalidateRect(window, nullptr, FALSE);
            return;
        }
        p.creating = false;
        warning.clear();
        browse(side, p.listing->path, value);
    } else {
        std::replace(value.begin(), value.end(), L'/', L'\\');
        if (value == L"下载")
            value.clear();
        if (side && value.starts_with(L"下载\\"))
            value.erase(0, 3);
        const auto root = drive_path(value) ? 3u : 0u;
        while (value.size() > root && value.back() == L'\\')
            value.pop_back();
        navigate(side, std::move(value));
    }
    SetFocus(p.list);
}

void FileWindow::enter_folder(int side, int index) {
    auto& p = panes[side];
    if (p.listing && index >= 0 && size_t(index) < p.listing->rows.size()) {
        auto& item = p.listing->rows[index];
        if (item.folder)
            navigate(side, join_file(p.listing->path, item.name));
        else
            ListView_SetCheckState(p.list, index, !ListView_GetCheckState(p.list, index));
    }
}

void FileWindow::transfer(int side) {
    auto& p = panes[side];
    auto dest = panes[!side].listing;
    if (!p.ready() || (session->automatic() && !panes[!side].ready()) ||
        !IsWindowEnabled(GetDlgItem(window, side ? download : upload)))
        return;
    std::vector<FileJob> batch;
    for (size_t i = 0; i < p.listing->rows.size(); ++i) {
        if (!ListView_GetCheckState(p.list, int(i)))
            continue;
        auto& entry = p.listing->rows[i];
        if (!entry.folder)
            batch.push_back(
                {{}, side != 0, p.listing->path, dest ? dest->path : L"", entry.name, {}, entry.bytes});
    }
    if (batch.size() > task_limit) {
        warning = L"一次最多选择 128 个文件";
        InvalidateRect(window, nullptr, FALSE);
        return;
    }
    warning.clear();
    session->enqueue(std::move(batch));
    changing = true;
    select_all(p.list, false);
    p.checked = 0;
    changing = false;
    controls();
}

bool FileWindow::add_files(std::vector<wstring> paths, bool shortcut) {
    if (!window || !session || !session->alive() || paths.empty() || paths.size() > task_limit)
        return false;
    const auto& pane = panes[1];
    const auto destination = pane.listing;
    // The control-center shortcut explicitly targets Downloads on first
    // open. A drop in the file manager always needs a confirmed folder.
    const bool opening = shortcut && !pane.requested && !pane.creating && !pane.editing &&
                         (!destination || (destination->loading && destination->path.empty()));
    if (session->automatic() && !opening && !pane.ready()) {
        warning = L"请先打开可用的接收目录";
        InvalidateRect(window, nullptr, FALSE);
        return false;
    }
    std::vector<FileJob> batch;
    for (const auto& path : paths) {
        std::filesystem::path file(path);
        batch.push_back({{},
                         false,
                         file.parent_path().wstring(),
                         destination ? destination->path : L"",
                         file.filename().wstring()});
    }
    warning.clear();
    session->enqueue(std::move(batch));
    return true;
}

std::vector<wstring> select_local_files(HWND owner) {
    std::vector<wchar_t> buffer(65536);
    OPENFILENAMEW ofn{sizeof(ofn)};
    ofn.hwndOwner = owner;
    ofn.lpstrTitle = L"选择要发送的本地文件";
    ofn.lpstrFile = buffer.data();
    ofn.nMaxFile = DWORD(buffer.size());
    ofn.Flags = OFN_EXPLORER | OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR |
                OFN_DONTADDTORECENT | OFN_PATHMUSTEXIST | OFN_NODEREFERENCELINKS;
    if (!GetOpenFileNameW(&ofn))
        return {};
    std::vector<wstring> paths;
    wstring folder(buffer.data());
    auto first = buffer.data() + folder.size() + 1;
    if (!*first)
        paths.push_back(folder);
    else
        for (auto name = first; *name; name += wcslen(name) + 1)
            paths.push_back(join_file(folder, name));
    return paths;
}

void FileWindow::choose_files() {
    auto before = session;
    auto paths = select_local_files(window);
    if (paths.empty() || before != session || !window)
        return;
    warning.clear();
    if (!add_files(std::move(paths)) && warning.empty()) {
        warning = L"请检查接收目录或分批添加";
        InvalidateRect(window, nullptr, FALSE);
    }
}

void FileWindow::incoming(const wstring& label) {
    incoming_status = label;
    if (window) {
        controls();
        if (incoming_status == L"待接收")
            FlashWindow(window, TRUE);
    }
}

void FileWindow::command(int id) {
    if (!session || !session->alive())
        return;
    warning.clear();
    if (id == download && !incoming_status.empty() && receive)
        receive(window);
    else if (id == upload || id == download)
        transfer(id == download);
    else if (id == choose)
        choose_files();
    else if (id == pause_queue)
        session->pause(!state.paused);
    else if (id == clear_queue)
        session->clear();
    else if (id == cancel_all)
        session->cancel();
    else if (id == cancel_item || id == retry_item) {
        const auto index = ListView_GetNextItem(queue, -1, LVNI_SELECTED);
        if (index >= 0 && size_t(index) < state.jobs.size()) {
            const auto& selected = state.jobs[index].id;
            if (id == cancel_item)
                session->cancel(selected);
            else
                session->retry(selected);
        }
    } else if (id >= local_base) {
        int side = id >= remote_base;
        auto& p = panes[side];
        auto path = p.listing ? p.listing->path : wstring{};
        switch ((id - local_base) % 10) {
            case back:
                if (!p.history.empty()) {
                    auto to = std::move(p.history.back());
                    p.history.pop_back();
                    navigate(side, std::move(to), false);
                }
                break;
            case up:
                navigate(side, std::filesystem::path(path).parent_path().wstring());
                break;
            case refresh:
                navigate(side, std::move(path), false);
                break;
            case make_folder:
                p.creating = true;
                controls();
                SetWindowTextW(p.path, L"新建文件夹");
                SetFocus(p.path);
                SendMessageW(p.path, CB_SETEDITSEL, 0, MAKELPARAM(0, -1));
                InvalidateRect(window, nullptr, FALSE);
                break;
            case address:
                submit(side);
                break;
        }
    }
}

bool FileWindow::translate(MSG& msg) {
    if (!window || (msg.hwnd != window && !IsChild(window, msg.hwnd)))
        return false;
    if (msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) {
        auto code = msg.wParam;
        auto target = msg.hwnd;
        const bool ctrl = GetKeyState(VK_CONTROL) < 0, alt = GetKeyState(VK_MENU) < 0;
        for (int side : {0, 1}) {
            auto& p = panes[side];
            const auto base = side ? remote_base : local_base;
            if (target == p.path || IsChild(p.path, target)) {
                if (code == VK_RETURN) {
                    submit(side);
                    return true;
                }
                if (code == VK_ESCAPE) {
                    p.creating = p.editing = false;
                    address_text(side);
                    controls();
                    SetFocus(p.list);
                    InvalidateRect(window, nullptr, FALSE);
                    return true;
                }
            }
            if (target != p.list)
                continue;
            if (ctrl && code == 'A') {
                changing = true;
                bool on = !p.checked;
                SendMessageW(p.list, WM_SETREDRAW, FALSE, 0);
                p.checked = 0;
                if (p.listing)
                    for (size_t i = 0; i < p.listing->rows.size(); ++i) {
                        const bool chosen = on && !p.listing->rows[i].folder;
                        ListView_SetCheckState(p.list, int(i), chosen);
                        p.checked += chosen;
                    }
                SendMessageW(p.list, WM_SETREDRAW, TRUE, 0);
                InvalidateRect(p.list, nullptr, FALSE);
                changing = false;
                controls();
            } else if (ctrl && code == VK_RETURN)
                transfer(side);
            else if (code == VK_RETURN)
                enter_folder(side, ListView_GetNextItem(p.list, -1, LVNI_FOCUSED));
            else if (code == VK_F5)
                command(base + refresh);
            else if (code == VK_BACK || (alt && code == VK_UP))
                command(base + up);
            else
                continue;
            return true;
        }
        if (code == VK_ESCAPE) {
            SendMessageW(window, WM_CLOSE, 0, 0);
            return true;
        }
        if (target == queue && code == VK_DELETE) {
            command(cancel_item);
            return true;
        }
        if (code == VK_TAB) {
            SetFocus(GetNextDlgTabItem(window, GetFocus(), GetKeyState(VK_SHIFT) < 0));
            return true;
        }
        if (code == VK_RETURN && GetDlgCtrlID(target) != queue_id) {
            SendMessageW(target, BM_CLICK, 0, 0);
            return true;
        }
    }
    return false;
}

LRESULT FileWindow::notify(NMHDR* message) {
    if (!message || changing || !session)
        return 0;
    const bool jobs = message->hwndFrom == queue;
    const int side = message->hwndFrom == panes[1].list;
    auto& p = panes[side];
    if (!jobs && message->hwndFrom != p.list)
        return 0;
    if (message->code == LVN_GETEMPTYMARKUP && jobs) {
        auto empty = reinterpret_cast<NMLVEMPTYMARKUP*>(message);
        empty->dwFlags = EMF_CENTERED;
        wcsncpy_s(empty->szMarkup, L"勾选文件，或将本机文件拖入远控窗口", _TRUNCATE);
        return TRUE;
    }
    // Explorer-themed ListViews cache LVN_GETEMPTYMARKUP across zero-to-zero
    // updates. Paint the current snapshot, just as the status line does.
    if (!jobs && message->code == NM_CUSTOMDRAW && !ListView_GetItemCount(p.list)) {
        auto draw = reinterpret_cast<NMCUSTOMDRAW*>(message);
        if (draw->dwDrawStage == CDDS_PREPAINT)
            return CDRF_NOTIFYPOSTPAINT;
        if (draw->dwDrawStage == CDDS_POSTPAINT) {
            const bool manual = side && !session->automatic();
            const wstring text = manual                             ? hint
                                 : !p.listing || p.listing->loading ? L"正在读取…"
                                 : !p.listing->error.empty()        ? L"请返回上一级或刷新重试"
                                                                    : L"没有可显示的文件";
            RECT area{}, header{};
            GetClientRect(p.list, &area);
            if (GetWindowRect(ListView_GetHeader(p.list), &header))
                area.top += header.bottom - header.top;
            InflateRect(&area, -px(8), 0);
            const auto dc = draw->hdc;
            const auto saved = SaveDC(dc);
            SelectObject(dc, font);
            SetTextColor(dc, RGB(82, 85, 112));
            SetBkMode(dc, TRANSPARENT);
            DrawTextW(dc, text.c_str(), -1, &area,
                      DT_NOPREFIX | DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS);
            RestoreDC(dc, saved);
        }
        return CDRF_DODEFAULT;
    }
    if (!jobs && message->code == NM_DBLCLK) {
        auto item = reinterpret_cast<NMITEMACTIVATE*>(message);
        enter_folder(side, item->iItem);
    }
    if (message->code == LVN_ITEMCHANGING || message->code == LVN_ITEMCHANGED) {
        auto item = reinterpret_cast<NMLISTVIEW*>(message);
        if (jobs) {
            if (message->code == LVN_ITEMCHANGED && ((item->uOldState ^ item->uNewState) & LVIS_SELECTED))
                controls();
        } else if (p.listing && item->iItem >= 0 && size_t(item->iItem) < p.listing->rows.size() &&
                   ((item->uOldState ^ item->uNewState) & LVIS_STATEIMAGEMASK)) {
            if (message->code == LVN_ITEMCHANGING && p.listing->rows[item->iItem].folder)
                return TRUE;
            if (message->code == LVN_ITEMCHANGED) {
                auto checked = [](UINT s) { return (s & LVIS_STATEIMAGEMASK) == INDEXTOSTATEIMAGEMASK(2); };
                p.checked += int(checked(item->uNewState)) - int(checked(item->uOldState));
                controls();
            }
        }
    }
    if (jobs && message->code == NM_CUSTOMDRAW) {
        auto draw = reinterpret_cast<NMLVCUSTOMDRAW*>(message);
        auto row = draw->nmcd.dwItemSpec;
        switch (draw->nmcd.dwDrawStage) {
            case CDDS_PREPAINT:
                return CDRF_NOTIFYITEMDRAW;
            case CDDS_ITEMPREPAINT:
                return CDRF_NOTIFYSUBITEMDRAW;
            case CDDS_ITEMPREPAINT | CDDS_SUBITEM:
                if (draw->iSubItem == 1 && row < state.jobs.size()) {
                    auto phase = state.jobs[row].status;
                    draw->clrText = phase == FileStatus::failed    ? RGB(187, 46, 67)
                                    : phase == FileStatus::done    ? RGB(20, 130, 101)
                                    : phase == FileStatus::running ? RGB(106, 70, 216)
                                                                   : RGB(86, 89, 111);
                    return CDRF_NEWFONT | CDRF_NOTIFYPOSTPAINT;
                }
                draw->clrText = ListView_GetTextColor(queue);
                return CDRF_NEWFONT;
            case CDDS_ITEMPOSTPAINT | CDDS_SUBITEM:
                if (draw->iSubItem == 1 && row < state.jobs.size() &&
                    state.jobs[row].status == FileStatus::running) {
                    RECT bar{};
                    ListView_GetSubItemRect(queue, int(row), 1, LVIR_BOUNDS, &bar);
                    bar.top = bar.bottom - px(3);
                    bar.left += px(6);
                    bar.right = bar.left + (bar.right - bar.left - px(6)) * state.jobs[row].percent / 100;
                    SetDCBrushColor(draw->nmcd.hdc, RGB(106, 70, 216));
                    FillRect(draw->nmcd.hdc, &bar, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
                }
                break;
        }
    }
    return 0;
}

LRESULT CALLBACK FileWindow::procedure(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<FileWindow*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<FileWindow*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->window = wnd;
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self)
        return DefWindowProcW(wnd, msg, wp, lp);
    if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(wnd, GWLP_USERDATA, 0);
        self->dispose();
        return DefWindowProcW(wnd, msg, wp, lp);
    }
    try {
        return self->handle(msg, wp, lp);
    } catch (const std::exception&) {
        if (msg == WM_CREATE)
            return -1;
        PostMessageW(wnd, WM_CLOSE, 0, 0);
        return 0;
    }
}

LRESULT FileWindow::handle(UINT msg, WPARAM wp, LPARAM lp) {
    if (auto done = caption_press.handle(window, msg, wp, lp))
        return *done;
    auto divider = [&](int y) { return dip(y) >= queue_top - 12 && dip(y) < queue_top; };
    switch (msg) {
        case WM_CREATE:
            initialize();
            return 0;
        case WM_CLOSE: {
            auto current = session;
            if (finish && (!incoming_status.empty() || IsWindowEnabled(GetDlgItem(window, cancel_all))) &&
                MessageBoxW(window, L"还有文件未传完。结束连接并取消剩余任务？", L"文件传输",
                            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES)
                return 0;
            if (current != session || !window)
                return 0;
            auto on_close = finish;
            close();
            if (on_close)
                on_close();
            return 0;
        }
        case WM_DESTROY:
            KillTimer(window, 1);
            drops.reset();
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_PRINTCLIENT:
            paint(reinterpret_cast<HDC>(wp));
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            auto dc = BeginPaint(window, &ps);
            paint(dc);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_DRAWITEM:
            paint_button(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
            return TRUE;
        case WM_GETMINMAXINFO: {
            RECT size{0, 0, px(820), px(520)};
            AdjustWindowRectExForDpi(&size, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
            MONITORINFO monitor{sizeof(monitor)};
            GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTOPRIMARY), &monitor);
            const auto& area = monitor.rcWork;
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {
                std::min(size.right - size.left, area.right - area.left),
                std::min(size.bottom - size.top, area.bottom - area.top)};
            return 0;
        }
        case WM_SIZE:
            if (wp != SIZE_MINIMIZED)
                layout();
            return 0;
        case WM_DPICHANGED: {
            auto box = reinterpret_cast<RECT*>(lp);
            scale(HIWORD(wp));
            SetWindowPos(window, nullptr, box->left, box->top, box->right - box->left,
                         box->bottom - box->top, SWP_NOZORDER | SWP_NOACTIVATE);
            return 0;
        }
        case WM_SETCURSOR: {
            POINT point{};
            if (LOWORD(lp) == HTCLIENT && GetCursorPos(&point) && ScreenToClient(window, &point) &&
                divider(point.y)) {
                SetCursor(LoadCursorW(nullptr, IDC_SIZENS));
                return TRUE;
            }
            break;
        }
        case WM_LBUTTONDOWN:
            if (divider(GET_Y_LPARAM(lp))) {
                splitting = true;
                SetCapture(window);
            }
            return 0;
        case WM_MOUSEMOVE:
            if (splitting) {
                queue_height =
                    std::clamp(height - 22 - dip(GET_Y_LPARAM(lp)), 110.f, std::max(110.f, height - 295));
                layout();
            }
            return 0;
        case WM_LBUTTONUP:
            if (splitting)
                ReleaseCapture();
            return 0;
        case WM_CAPTURECHANGED:
            splitting = false;
            return 0;
        case WM_COMMAND: {
            auto id = LOWORD(wp);
            if (id == local_base + address || id == remote_base + address) {
                auto& p = panes[id >= remote_base];
                if (HIWORD(wp) == CBN_SELENDOK) {
                    p.creating = false;
                    p.editing = true;
                    controls();
                    PostMessageW(window, WM_APP + 1, id, 0);
                } else if (HIWORD(wp) == CBN_EDITCHANGE && !changing && !p.creating && !p.editing) {
                    p.editing = true;
                    controls();
                }
            } else if (HIWORD(wp) == BN_CLICKED)
                command(id);
            return 0;
        }
        case WM_APP + 1:
            command(int(wp));
            return 0;
        case WM_NOTIFY:
            return notify(reinterpret_cast<NMHDR*>(lp));
        case WM_TIMER:
            update();
            return 0;
    }
    return DefWindowProcW(window, msg, wp, lp);
}
} // namespace nl::win
