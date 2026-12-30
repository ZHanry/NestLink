#include "runtime.hpp"

namespace nl::win {
bool Runtime::host_folders() const {
    return as_host && call == CallState::hosting && profile.allow && (files_only || controlling) &&
           same_account() && !web_peer && !administrator && !peer_admin && hex_id(file_grant()) &&
           exchange_allowed();
}

string Runtime::file_ticket() const {
    if (call != CallState::viewing || web_peer || !file_ready || !exchange_allowed())
        return {};
    return sid + "-" + std::to_string(file_epoch);
}

wstring Runtime::file_hint() const {
    if (administrator)
        return L"管理员模式下请手动发送，无法从资源管理器拖入";
    if (peer_admin)
        return L"对方处于管理员模式，发送后由对方确认";
    if (!same_account() || (!files_only && !controlling))
        return L"发送后由对方确认，仅同账号获准操作后可浏览";
    if (!peer_folders)
        return L"当前无法访问“下载”，发送后由对方确认";
    return {};
}

void Runtime::stop_files(bool reset) {
    ++file_epoch;
    if (auto old = std::exchange(files, {}))
        old->stop();
    if (reset) {
        folder_grant.clear();
        file_ready = peer_folders = false;
        if (!as_host)
            peer_admin = false;
    }
    if (transfer && transfer->id == manual_file)
        finish_transfer("cancel", true);
    manual_file.clear();
}

void Runtime::manual_file_offer(uint64_t epoch, const string& id, std::shared_ptr<Transfer> item) {
    if (!files || epoch != file_epoch || files->automatic())
        return;
    if (!item) {
        if (transfer && transfer->id == id && id == manual_file)
            finish_transfer("cancel", true);
        return;
    }
    if (!transfer && !choosing && files->alive() && !file_ticket().empty() && id == item->id) {
        manual_file = id;
        offer(std::move(item));
        if (transfer && transfer->id == id)
            return;
        manual_file.clear();
    }
    files->manual_update(id, FileStatus::failed);
}

std::shared_ptr<FileSession> Runtime::start_files(bool automatic) {
    if (files)
        return files;
    auto channel = remote.load();
    if (!channel || channel->active_round() != direct_round)
        return {};
    auto round = direct_round;
    files = std::make_shared<FileSession>(
        as_host, automatic ? file_grant() : "", download_path,
        [channel, round](string_view packet) { return channel->try_send(packet, round); },
        [channel, round] {
            return channel->direct() && channel->active_round() == round && accessible_desktop();
        },
        [this, epoch = file_epoch](string id, std::shared_ptr<Transfer> item) {
            post([this, epoch, id = std::move(id), item = std::move(item)]() mutable {
                manual_file_offer(epoch, id, std::move(item));
            });
        });
    record(automatic ? L"已打开授权文件目录" : L"已打开手动传输窗口");
    tasks.start([current = files] { current->run(); });
    return files;
}

// The window and the Send File shortcut use the same authorization.
bool Runtime::sends_directly() const {
    return !file_ticket().empty() && peer_folders && !peer_admin && !administrator && same_account() &&
           (files_only || controlling) && hex_id(file_grant()) &&
           (!files || (files->automatic() && files->alive()));
}

std::shared_ptr<FileSession> Runtime::open_files() {
    if (file_ticket().empty())
        return {};
    return start_files(sends_directly());
}

void Runtime::file_packet(string packet) {
    if (!hex_id(file_grant()) || packet.compare(1, 16, file_grant()) || (!files_only && !controlling) ||
        !same_account() || web_peer || !exchange_allowed())
        return;
    if (as_host) {
        if (!host_folders())
            return;
        if (!files && !start_files(true))
            return;
    }
    if (files && files->automatic())
        files->receive(std::move(packet));
}

FileActivity Runtime::file_activity() const {
    return files ? files->activity() : FileActivity::idle;
}

// This mode has a separate session context and grant. Even a valid folder
// ticket cannot be submitted as a keyboard, desktop or clipboard grant.
void Runtime::file_command(const Json& j) {
    const auto kind = str(j, "kind");
    if (!same_account() || !exchange_allowed())
        return;
    if (kind == "hello" && call == CallState::hosting && profile.allow && flag(j, "filesOnly")) {
        if (file_ready)
            return;
        auto channel = remote.load();
        if (!channel || channel->active_round() != direct_round)
            return;
        peer_admin = flag(j, "admin");
        if (!web_peer && !administrator && !peer_admin)
            folder_grant = utf8(random_name()).substr(0, 16);
        file_ready = true;
        record(L"文件会话已就绪");
        if (!channel->tell({{"kind", "rights"},
                            {"filesOnly", true},
                            {"control", false},
                            {"admin", administrator},
                            {"folders", host_folders()},
                            {"fileGrant", folder_grant}},
                           direct_round))
            channel->interrupt(direct_round);
        return;
    }
    if (kind == "rights" && call == CallState::viewing && !file_ready && flag(j, "filesOnly")) {
        if (flag(j, "control") || flag(j, "locked") || !str(j, "grant").empty()) {
            end();
            error("identity");
            return;
        }
        hello_count = 0;
        peer_admin = flag(j, "admin");
        peer_folders =
            !administrator && !peer_admin && !web_peer && flag(j, "folders") && hex_id(str(j, "fileGrant"));
        if (peer_folders)
            folder_grant = str(j, "fileGrant");
        file_ready = true;
        record(L"文件会话已就绪");
        notify({{"op", "open_files"}});
        return;
    }
    if (file_ready && (kind == "offer" || kind == "accept" || kind == "receipt" || kind == "cancel"))
        exchange_event(j);
}

void Runtime::request_files() {
    if (as_host && controlling && !web_peer && call == CallState::hosting && hex_id(input_grant) &&
        exchange_allowed()) {
        if (auto channel = remote.load())
            channel->tell({{"kind", "open_files"}, {"grant", input_grant}}, direct_round);
    }
}
} // namespace nl::win
