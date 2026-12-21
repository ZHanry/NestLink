
#include "runtime.hpp"
#include <commdlg.h>

namespace nl::win {
namespace {
wstring choose(HWND owner, const wstring& name = {}) {
    std::vector<wchar_t> path(32768);
    if (!name.empty())
        std::copy_n(name.data(), std::min<size_t>(name.size(), 192), path.data());
    OPENFILENAMEW dialog{sizeof(dialog)};
    dialog.hwndOwner = owner;
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = L"所有文件\0*.*\0";
    dialog.lpstrTitle = name.empty() ? L"选择发送的文件（最大 128 MB）" : L"另存为新文件（不覆盖已有文件）";
    dialog.Flags =
        OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (name.empty())
        dialog.Flags |= OFN_FILEMUSTEXIST;
    if (!(name.empty() ? GetOpenFileNameW(&dialog) : GetSaveFileNameW(&dialog)))
        return {};
    return path.data();
}

string clipboard_text(HWND owner) {
    if (!OpenClipboard(owner))
        return {};
    string text;
    if (auto value = GetClipboardData(CF_UNICODETEXT)) {
        auto size = GlobalSize(value) / sizeof(wchar_t);
        if (auto s = static_cast<const wchar_t*>(GlobalLock(value))) {
            auto length = wcsnlen_s(s, std::min<size_t>(size, text_limit + 1));
            if (length < size && length <= text_limit)
                text = utf8(wstring_view(s, length));
            GlobalUnlock(value);
        }
    }
    CloseClipboard();
    return text;
}
} // namespace

bool write_clipboard(HWND owner, const wstring& text) {
    auto size = (text.size() + 1) * sizeof(wchar_t);
    auto memory = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!memory)
        return false;
    if (auto dest = GlobalLock(memory)) {
        memcpy(dest, text.c_str(), size);
        GlobalUnlock(memory);
        if (OpenClipboard(owner)) {
            if (EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, memory))
                memory = nullptr;
            CloseClipboard();
        }
    }
    if (memory)
        GlobalFree(memory);
    return !memory;
}

wstring Runtime::transfer_label() const {
    if (!transfer)
        return L"传递";
    if (transfer->waiting())
        return transfer->incoming ? L"待接收" : L"等待接收";
    return std::to_wstring(transfer->percent()) + L"%";
}

void Runtime::finish_transfer(const string& reason, bool cancel) {
    if (!transfer)
        return;
    auto t = std::exchange(transfer, {});
    if (cancel)
        if (auto channel = remote.load())
            channel->tell({{"kind", "cancel"}, {"id", t->id}});
    notify({{"op", "transfer"}, {"status", reason}});
}

void Runtime::offer(std::shared_ptr<Transfer> pending) {
    auto channel = remote.load();
    if (!channel || !pending || transfer || !channel->tell(pending->description())) {
        error("transfer");
        return;
    }
    transfer = std::move(pending);
    notify({{"op", "transfer"}, {"status", "sent"}});
}

void Runtime::share_menu(HWND owner) {
    if (choosing || !verified || !direct_path || locked || blocked() || desktop == "console" ||
        !accessible_desktop())
        return;
    auto current = transfer;
    auto channel = remote.load();
    if (!channel)
        return;
    auto valid = [&] {
        return remote.load() == channel && current == transfer && verified && direct_path && !locked &&
               !blocked() && desktop != "console" && accessible_desktop();
    };
    choosing = true;
    control.reset();

    struct Reset {
        bool& flag;

        ~Reset() { flag = false; }
    } guard{choosing};

    auto menu = CreatePopupMenu();
    if (!menu)
        return;
    if (!current) {
        AppendMenuW(menu, MF_STRING, 1, L"发送剪贴板文字");
        AppendMenuW(menu, MF_STRING, 2, L"发送文件…");
    } else if (current->incoming && current->waiting()) {
        auto caption = current->clipboard ? L"写入剪贴板" : L"另存为…";
        auto title = current->clipboard ? wstring(L"收到文字") : L"收到文件  " + wide(current->name);
        title += L"  (" + std::to_wstring(current->size) + L" 字节)";
        AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, title.c_str());
        AppendMenuW(menu, MF_STRING, 3, caption);
        AppendMenuW(menu, MF_STRING, 4, L"拒绝");
    } else
        AppendMenuW(menu, MF_STRING, 4, L"取消传递");
    POINT pt{};
    GetCursorPos(&pt);
    auto choice =
        TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, owner, nullptr);
    DestroyMenu(menu);
    if (!choice || !valid())
        return;
    if (choice == 1) {
        auto content = clipboard_text(owner);
        if (!content.empty() && content.size() <= text_limit &&
            MessageBoxW(
                owner,
                (L"将当前剪贴板的文字发送给 " + wide(peer) + L"？请先确认其中没有密码等敏感信息。").c_str(),
                L"发送文字", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES &&
            valid())
            offer(Transfer::send_text(std::move(content)));
        else if (content.empty() || content.size() > text_limit)
            error("clipboard");
    } else if (choice == 2) {
        auto path = choose(owner);
        if (!path.empty() && valid())
            offer(Transfer::send_file(path));
    } else if (choice == 3 && current) {
        auto path = current->clipboard ? wstring{} : choose(owner, wide(current->name));
        if (!valid() || (path.empty() && !current->clipboard))
            return;
        if (!current->accept(path) || !channel->tell({{"kind", "accept"}, {"id", current->id}}))
            finish_transfer("failed", true);
        else
            notify({{"op", "transfer"}, {"status", "progress"}});
    } else if (choice == 4)
        finish_transfer("cancel", true);
}

void Runtime::exchange_event(const Json& j) {
    auto id = str(j, "id"), kind = str(j, "kind");
    auto channel = remote.load();
    if (!channel || !hex_id(id))
        return;
    if (kind == "offer") {
        if (transfer || choosing || locked || blocked() || desktop == "console" ||
            !(transfer = Transfer::offer(j))) {
            channel->tell({{"kind", "cancel"}, {"id", id}});
            return;
        }
        notify({{"op", "transfer"}, {"status", "offer"}});
        return;
    }
    if (!transfer || id != transfer->id)
        return;
    if (kind == "cancel") {
        finish_transfer("cancel");
        return;
    }
    int receipt = kind == "accept" ? -1 : number(j, "offset", -2);
    auto percent = transfer->percent();
    if (!transfer->reply(receipt, [&](string data) { return channel->send(data); }))
        finish_transfer("failed", true);
    else if (transfer->done())
        finish_transfer("done");
    else if (percent != transfer->percent() || receipt < 0)
        notify({{"op", "transfer"}, {"status", "progress"}});
}

void Runtime::exchange_data(string_view packet) {
    if (!transfer || !transfer->incoming || packet.substr(1, 16) != transfer->id)
        return;
    auto channel = remote.load();
    auto percent = transfer->percent();
    int n = transfer->receive(packet.substr(17));
    if (n < 0 || !channel ||
        (transfer->done() && transfer->clipboard && !write_clipboard(window, wide(transfer->contents())))) {
        finish_transfer("failed", true);
        return;
    }
    channel->tell({{"kind", "receipt"}, {"id", transfer->id}, {"offset", n}});
    if (transfer->done())
        finish_transfer("done");
    else if (percent != transfer->percent())
        notify({{"op", "transfer"}, {"status", "progress"}});
}
} // namespace nl::win
