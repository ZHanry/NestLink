#include "runtime.hpp"

namespace nl::win {
bool Runtime::exchange_allowed() const {
    auto channel = remote.load();
    return verified && direct_path && channel && channel->direct() && !locked && !blocked() &&
           desktop.empty() && desktop_status().empty();
}

void Runtime::set_clipboard(bool enabled) {
    if (profile.share_clipboard == enabled)
        return;
    profile.share_clipboard = enabled;
    update_clipboard();
    persist();
    notify({{"op", "clipboard"}});
}

void Runtime::clipboard_changed() {
    if (sync)
        sync->changed();
}

void Runtime::reset_paste() {
    if (paste_input.empty())
        return;
    paste_input.clear();
    send_input({{"kind", "reset"}});
}

void Runtime::pause_clipboard() {
    if (auto active = std::exchange(sync, {})) {
        active->stop();
        clipboard->listen(false);
    }
    reset_paste();
    paste_notice = {};
}

void Runtime::stop_clipboard() {
    pause_clipboard();
    clip_grant.clear();
    clip_local.clear();
    clip_peer.clear();
    clip_announce = false;
    clip_retry = {};
}

void Runtime::update_clipboard() {
    auto channel = remote.load();
    // Each input grant is a distinct authorization. Each side can opt out
    // independently, and a fresh opt-in invalidates packets from before it.
    if (!clipboard || !verified || !direct_path || !channel || !channel->direct() || !same_account() ||
        web_peer || !controlling || !hex_id(input_grant) || locked || !desktop.empty() ||
        (call != CallState::hosting && call != CallState::viewing)) {
        stop_clipboard();
        return;
    }
    if (clip_grant != input_grant) {
        stop_clipboard();
        clip_grant = input_grant;
        clip_announce = true;
    }
    if (sync && !sync->alive()) {
        pause_clipboard();
        clip_local.clear();
        clip_announce = true;
    }
    const bool enabled = profile.share_clipboard && !blocked() && desktop_status().empty();
    if (!enabled || clip_peer.empty())
        pause_clipboard();
    clip_retry = Clock::now() + 1s;
    if (enabled != !clip_local.empty()) {
        clip_local = enabled ? utf8(random_name()).substr(0, 16) : "";
        clip_announce = true;
    }
    auto announce_state = [&] {
        clip_announce = !channel->try_send(
            "J" + Json{{"kind", "clip_state"}, {"grant", clip_grant}, {"token", clip_local}}.dump());
    };
    if (clip_announce)
        announce_state();
    if (clip_announce || sync || !enabled || clip_peer.empty())
        return;
    if (!clipboard->listen(true)) {
        clip_local.clear();
        announce_state();
        return;
    }
    sync = std::make_shared<ClipboardSync>(
        clipboard, clip_local, clip_peer, call == CallState::viewing,
        [channel](string_view data) { return channel->try_send(data); },
        [channel] {
            return channel->direct() && accessible_desktop() && local_station() == Station::normal;
        });
    tasks.start([active = sync] { active->run(); });
}

void Runtime::receive_clipboard(const Json& j) {
    if (clip_grant.empty() || clip_grant != input_grant || str(j, "grant") != clip_grant ||
        !j.contains("token") || !j["token"].is_string())
        return;
    auto token = str(j, "token");
    if ((!token.empty() && !hex_id(token)) || token == clip_peer)
        return;
    pause_clipboard();
    clip_peer = std::move(token);
    update_clipboard();
}

void Runtime::input(Json command) {
    // Queue the paste and subsequent input *before* assigning key sequence
    // numbers. A stalled file copy must not paste a previous clipboard or
    // release Ctrl before its V reaches the other desktop.
    if (!paste_input.empty() && (str(command, "kind") == "reset" || paste_input.size() >= 128)) {
        reset_paste();
        return;
    }
    const bool paste = flag(command, "paste");
    if (paste) {
        // Repeat suppression belongs only to a synchronized clipboard.
        // An ordinary remote key chord retains the keyboard's repeat rate.
        if (sync && flag(command, "repeat"))
            return;
        command.erase("paste");
        command.erase("repeat");
    }
    if (paste_input.empty() && sync && paste) {
        paste_sequence = clipboard->sequence();
        sync->changed();
        if (sync->paste(paste_sequence) != ClipboardSync::Paste::ready) {
            paste_deadline = Clock::now() + 1200ms;
            paste_input.push_back(std::move(command));
            return;
        }
    }
    if (paste_input.empty())
        send_input(std::move(command));
    else if (str(command, "kind") == "move" && str(paste_input.back(), "kind") == "move")
        paste_input.back() = std::move(command);
    else
        paste_input.push_back(std::move(command));
}

void Runtime::tick_clipboard() {
    if (clip_announce || (sync && !sync->alive()) ||
        (!clip_grant.empty() && profile.share_clipboard && clip_local.empty() && Clock::now() >= clip_retry))
        update_clipboard();
    if (!paste_input.empty()) {
        const auto result = sync ? sync->paste(paste_sequence) : ClipboardSync::Paste::blocked;
        const bool expired = Clock::now() >= paste_deadline;
        if (!sync || !exchange_allowed()) {
            reset_paste();
        } else if (result != ClipboardSync::Paste::pending || expired) {
            const bool deliver = result == ClipboardSync::Paste::ready && !expired;
            if (!deliver)
                paste_notice = Clock::now() + 2200ms;
            auto queue = std::exchange(paste_input, {});
            for (auto it = queue.begin(); it != queue.end(); ++it) {
                if (!deliver) {
                    // Preserve releases and modifiers still held for the next
                    // shortcut. Don't replay typing or a completed Alt tap.
                    const auto kind = str(*it, "kind");
                    if (kind != "key" && kind != "button")
                        continue;
                    if (flag(*it, "down")) {
                        const int key = kind == "key" ? number(*it, "key") : 0;
                        // WM_KEY uses generic modifiers. The foreground
                        // shortcut path also distinguishes the physical sides.
                        const bool modifier = (key >= VK_SHIFT && key <= VK_MENU) ||
                                              (key >= VK_LSHIFT && key <= VK_RMENU) ||
                                              key == VK_LWIN || key == VK_RWIN;
                        if (!modifier)
                            continue;
                        if (std::any_of(std::next(it), queue.end(), [key](const Json& later) {
                                return str(later, "kind") == "key" && number(later, "key") == key;
                            }))
                            continue;
                    }
                }
                send_input(std::move(*it));
            }
        }
    }
    if (call == CallState::hosting || call == CallState::viewing) {
        auto label = transfer_label();
        if (last_share_label != label) {
            last_share_label = std::move(label);
            notify({{"op", "clipboard"}});
        }
    } else
        last_share_label.clear();
}
} // namespace nl::win
