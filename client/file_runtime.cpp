#include "runtime.hpp"

namespace nl::win {
bool Runtime::host_folders() const {
    return as_host && call == CallState::hosting && profile.allow && profile.share_downloads &&
           controlling && same_account() && !web_peer && !administrator && hex_id(input_grant) &&
           exchange_allowed();
}

void Runtime::set_downloads(bool enabled) {
    if (profile.share_downloads == enabled)
        return;
    profile.share_downloads = enabled;
    if (as_host) {
        stop_files();
        rights();
    }
    persist();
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
    if (!same_account() || !controlling)
        return L"发送后由对方确认，仅同账号获准操作后可浏览";
    if (!peer_folders)
        return L"对方未开放“下载”，发送后由对方确认";
    return {};
}

void Runtime::stop_files(bool reset) {
    ++file_epoch;
    if (auto old = std::exchange(files, {}))
        old->stop();
    if (reset)
        file_ready = peer_folders = peer_admin = false;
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
        as_host, automatic ? input_grant : "", download_path,
        [channel, round](string_view packet) { return channel->try_send(packet, round); },
        [channel, round] {
            return channel->direct() && channel->active_round() == round && accessible_desktop();
        },
        [this, epoch = file_epoch](string id, std::shared_ptr<Transfer> item) {
            post([this, epoch, id = std::move(id), item = std::move(item)]() mutable {
                manual_file_offer(epoch, id, std::move(item));
            });
        });
    tasks.start([current = files] { current->run(); });
    return files;
}

std::shared_ptr<FileSession> Runtime::open_files() {
    if (file_ticket().empty())
        return {};
    return start_files(peer_folders && !administrator && same_account() && controlling &&
                       hex_id(input_grant));
}

void Runtime::file_packet(string packet) {
    if (!hex_id(input_grant) || packet.compare(1, 16, input_grant) || !controlling || !same_account() ||
        web_peer || !exchange_allowed())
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

void Runtime::request_files() {
    if (as_host && controlling && !web_peer && call == CallState::hosting && hex_id(input_grant) &&
        exchange_allowed()) {
        if (auto channel = remote.load())
            channel->tell({{"kind", "open_files"}, {"grant", input_grant}}, direct_round);
    }
}
} // namespace nl::win
