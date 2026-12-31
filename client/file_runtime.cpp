#include "runtime.hpp"
#include "drop_folder.hpp"

namespace nl::win {
bool Runtime::host_folders() const {
    return as_host && call == CallState::hosting && profile.allow && (files_only || controlling) &&
           same_account() && !web_peer && hex_id(file_grant()) && exchange_allowed();
}

string Runtime::file_ticket() const {
    if (call != CallState::viewing || web_peer || !file_ready || !exchange_allowed())
        return {};
    return sid + "-" + std::to_string(file_epoch);
}

// Bind the drag to a single desktop grant and display. Do not change the
// ticket every frame, but send the actual shown frame at release.
string Runtime::drop_ticket() const {
    if (files_only || !verified || !sends_directly() || waiting_display || !shown_frame ||
        !displays.revision || !placement.id.empty())
        return {};
    return file_ticket() + "-" + std::to_string(screen) + "-" + std::to_string(displays.revision);
}

bool Runtime::locate_drop(POINT point, std::function<void(wstring)> deliver) {
    auto channel = remote.load();
    if (!channel || drop_ticket().empty() || !deliver)
        return false;
    const auto id = utf8(random_name()).substr(0, 16);
    if (!channel->tell({{"kind", "dropPoint"},
                        {"id", id},
                        {"grant", input_grant},
                        {"x", point.x},
                        {"y", point.y},
                        {"screen", screen},
                        {"revision", displays.revision},
                        {"frame", shown_frame}},
                       direct_round))
        return false;
    placement.id = id;
    placement.deadline = Clock::now() + 8s;
    placement.deliver = std::move(deliver);
    placement.monitor = screen;
    placement.revision = displays.revision;
    return true;
}

void Runtime::drop_command(const Json& j) {
    const auto id = str(j, "id");
    if (files_only || !controlling || !same_account() || !hex_id(id) || !hex_id(input_grant) ||
        str(j, "grant") != input_grant || web_peer || !exchange_allowed())
        return;
    if (str(j, "kind") == "dropFolder") {
        if (call != CallState::viewing || id != placement.id || !placement.deliver)
            return;
        auto lookup = std::exchange(placement, {});
        auto path = wide(str(j, "path"));
        if (Clock::now() >= lookup.deadline || lookup.monitor != screen ||
            lookup.revision != displays.revision || drop_ticket().empty() || !drive_path(path) ||
            !shared_folder(path))
            path.clear();
        lookup.deliver(std::move(path));
        return;
    }
    if (!host_folders() || !host || console || blocked() || !placement.id.empty())
        return;
    const auto x = number(j, "x", -1), y = number(j, "y", -1);
    if (x < 0 || x > 65535 || y < 0 || y > 65535)
        return;
    const auto index = number(j, "screen", -1), revision = number(j, "revision"),
               shown = number(j, "frame");
    auto area = host->input_area(index, revision, shown);
    placement.id = id;
    placement.monitor = index;
    placement.revision = revision;
    placement.frame = shown;
    placement.deadline = Clock::now() + 6s;
    if (!area || IsRectEmpty(&*area))
        return;
    placement.area = *area;
    POINT physical{area->left + MulDiv(x, area->right - area->left - 1, 65535),
                   area->top + MulDiv(y, area->bottom - area->top - 1, 65535)};
    // Explorer can be unresponsive. At most one outstanding shell call,
    // with no Runtime references, blocking joins or access to a later grant.
    static std::atomic<bool> resolving{};
    if (resolving.exchange(true))
        return;
    try {
        std::packaged_task<wstring()> resolve([physical] {
            struct Release {
                ~Release() { resolving = false; }
            } release;
            Com com(COINIT_APARTMENTTHREADED);
            if (SUCCEEDED(com.result) && accessible_desktop())
                return drop_folder(physical);
            return wstring{};
        });
        placement.result = resolve.get_future();
        std::thread(std::move(resolve)).detach();
    } catch (...) {
        resolving = false;
        placement.result = {};
    }
}

void Runtime::poll_drop() {
    if (placement.id.empty())
        return;
    const bool expired = Clock::now() >= placement.deadline;
    if (placement.deliver) {
        if (expired) {
            auto lookup = std::exchange(placement, {});
            lookup.deliver({});
        }
        return;
    }
    if (!expired && placement.result.valid() && placement.result.wait_for(0s) != std::future_status::ready)
        return;
    auto lookup = std::exchange(placement, {});
    auto channel = remote.load();
    if (!channel || !host_folders() || !host || blocked() || console || files_only)
        return;
    auto area = host->input_area(lookup.monitor, lookup.revision, lookup.frame);
    wstring path;
    if (!expired && area && EqualRect(&lookup.area, &*area) && lookup.result.valid()) {
        try {
            path = lookup.result.get();
        } catch (...) {
        }
    }
    if (!drive_path(path) || !shared_folder(path))
        path.clear();
    channel->tell({{"kind", "dropFolder"}, {"id", lookup.id}, {"grant", input_grant}, {"path", utf8(path)}},
                  direct_round);
}

wstring Runtime::file_hint() const {
    if (!same_account() || (!files_only && !controlling))
        return L"发送后由对方确认，仅同账号获准操作后可浏览";
    if (!peer_folders)
        return L"对方未开放目录，发送后由对方确认";
    return {};
}

void Runtime::stop_files(bool reset) {
    placement = {};
    ++file_epoch;
    if (auto old = std::exchange(files, {}))
        old->stop();
    if (reset) {
        folder_grant.clear();
        file_ready = peer_folders = false;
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
            return channel->connected() && channel->active_round() == round && accessible_desktop();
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
    return !file_ticket().empty() && peer_folders && same_account() && (files_only || controlling) &&
           hex_id(file_grant()) && (!files || (files->automatic() && files->alive()));
}

std::shared_ptr<FileSession> Runtime::open_files() {
    if (file_ticket().empty() || (files && !files->alive()))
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
        if (!web_peer)
            folder_grant = utf8(random_name()).substr(0, 16);
        file_ready = true;
        record(L"文件会话已就绪");
        if (!channel->tell({{"kind", "rights"},
                            {"filesOnly", true},
                            {"control", false},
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
        peer_folders = !web_peer && flag(j, "folders") && hex_id(str(j, "fileGrant"));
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
