
#include "runtime.hpp"
#include "transfer_menu.hpp"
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
    if (!transfer) {
        if (clip_grant.empty())
            return L"传递";
        if (!sharing_clipboard())
            return L"剪贴板关";
        if (Clock::now() < paste_notice)
            return L"未粘贴";
        auto stage = sync->status();
        if (stage == ClipboardSync::Status::sending || stage == ClipboardSync::Status::receiving)
            return std::to_wstring(sync->progress()) + L"%";
        if (stage == ClipboardSync::Status::ready)
            return L"可粘贴";
        if (stage == ClipboardSync::Status::skipped || stage == ClipboardSync::Status::failed)
            return L"未同步";
        return L"剪贴板开";
    }
    if (transfer->waiting())
        return transfer->incoming ? L"待接收" : L"等待接收";
    return std::to_wstring(transfer->percent()) + L"%";
}

void Runtime::finish_transfer(const string& reason, bool cancel) {
    if (!transfer)
        return;
    auto t = std::exchange(transfer, {});
    record(reason == "done" ? L"手动传输完成" : reason == "cancel" ? L"手动传输取消" : L"手动传输失败");
    if (t->id == manual_file) {
        if (files)
            files->manual_update(t->id, reason == "done"     ? FileStatus::done
                                        : reason == "cancel" ? FileStatus::canceled
                                                             : FileStatus::failed);
        manual_file.clear();
    }
    if (cancel)
        if (auto channel = remote.load())
            channel->tell({{"kind", "cancel"}, {"id", t->id}});
    notify({{"op", "transfer"}, {"status", reason}});
}

void Runtime::offer(std::shared_ptr<Transfer> pending) {
    auto channel = remote.load();
    if (!channel || !exchange_allowed() || !pending || transfer || !channel->tell(pending->description())) {
        error("transfer");
        return;
    }
    transfer = std::move(pending);
    notify({{"op", "transfer"}, {"status", "sent"}});
}

void Runtime::share_menu(HWND owner, wstring* queue) {
    if (choosing || !exchange_allowed() || (files_only && !file_ready))
        return;
    auto current = transfer;
    const auto ticket = file_ticket();
    auto channel = remote.load();
    if (!channel)
        return;
    auto valid = [&] {
        return remote.load() == channel && current == transfer && exchange_allowed();
    };
    choosing = true;
    control.reset();

    if (as_host)
        publish_settings();
    struct Reset {
        Runtime& runtime;
        ~Reset() {
            runtime.choosing = false;
            if (runtime.as_host)
                runtime.publish_settings();
        }
    } guard{*this};

    // Remote input stays suspended until after the last dialog and focus
    // restoration. Never disable the host's End and revoke controls.
    const TransferMenuFocus focus(owner);
    if (!focus.ready() || !IsWindow(owner) || !valid())
        return;
    const HWND dialog = as_host ? nullptr : owner;
    auto menu = CreatePopupMenu();
    if (!menu)
        return;
    const auto grant = clip_grant;
    const auto active = sync;
    if (!grant.empty()) {
        AppendMenuW(menu, MF_STRING | (profile.share_clipboard ? MF_CHECKED : 0), 5,
                    L"共享剪贴板（文字、截图和文件）");
        if (profile.share_clipboard && !sharing_clipboard())
            AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, clip_peer.empty() ? L"对方未开启共享" : L"本机剪贴板不可用");
        if (active && (active->status() == ClipboardSync::Status::sending ||
                       active->status() == ClipboardSync::Status::receiving))
            AppendMenuW(menu, MF_STRING, 6, L"取消本次复制");
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    }
    if (!current) {
        if (!files_only)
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
    if (IsWindow(owner))
        PostMessageW(owner, WM_NULL, 0, 0);
    // A transfer finishing while the menu is open cannot veto a local opt-out.
    if (choice == 5 && (profile.share_clipboard || (grant == clip_grant && !grant.empty() && exchange_allowed()))) {
        set_clipboard(!profile.share_clipboard);
        return;
    }
    if (!choice || !valid())
        return;
    if (choice == 1 && !files_only) {
        auto content = clipboard_text(owner);
        if (!content.empty() && content.size() <= text_limit &&
            MessageBoxW(
                dialog,
                (L"将当前剪贴板的文字发送给 " + wide(peer) + L"？请先确认其中没有密码等敏感信息。").c_str(),
                L"发送文字", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES &&
            valid())
            offer(Transfer::send_text(std::move(content)));
        else if (content.empty() || content.size() > text_limit)
            error("clipboard");
    } else if (choice == 2) {
        auto path = choose(dialog);
        if (path.empty() || !valid() || file_ticket() != ticket)
            return;
        if (queue && files && !files->alive())
            return;
        if (queue && sends_directly())
            *queue = std::move(path);
        else
            offer(Transfer::send_file(path));
    } else if (choice == 3 && current) {
        auto path = current->clipboard ? wstring{} : choose(dialog, wide(current->name));
        if (!valid() || (path.empty() && !current->clipboard))
            return;
        if (!current->accept(path) || !channel->tell({{"kind", "accept"}, {"id", current->id}}))
            finish_transfer("failed", true);
        else
            notify({{"op", "transfer"}, {"status", "progress"}});
    } else if (choice == 4)
        finish_transfer("cancel", true);
    else if (choice == 6 && active && active == sync)
        active->cancel();
}

void Runtime::exchange_event(const Json& j) {
    auto id = str(j, "id"), kind = str(j, "kind");
    auto channel = remote.load();
    if (!channel || !hex_id(id))
        return;
    if (!exchange_allowed()) {
        if (transfer)
            finish_transfer("cancel", true);
        if (kind == "offer")
            channel->tell({{"kind", "cancel"}, {"id", id}});
        return;
    }
    if (kind == "offer") {
        if ((files_only && str(j, "type") != "file") || transfer || choosing ||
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
    else if (percent != transfer->percent() || receipt < 0) {
        if (files && id == manual_file)
            files->manual_update(id, FileStatus::running, transfer->percent());
        notify({{"op", "transfer"}, {"status", "progress"}});
    }
}

void Runtime::exchange_data(string_view packet) {
    if (!transfer || !transfer->incoming || packet.substr(1, 16) != transfer->id)
        return;
    if (!exchange_allowed()) {
        finish_transfer("cancel", true);
        return;
    }
    auto channel = remote.load();
    auto percent = transfer->percent();
    int n = transfer->receive(packet.substr(17));
    if (n < 0 || !channel ||
        (transfer->done() && transfer->clipboard && (!exchange_allowed() || !write_clipboard(window, wide(transfer->contents()))))) {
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
