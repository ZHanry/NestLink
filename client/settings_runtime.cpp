#include "runtime.hpp"

namespace nl::win {
bool Runtime::allow_settings() const {
    auto channel = remote.load();
    return can_configure(as_host && host && call == CallState::hosting && profile.allow && online() &&
                             verified && direct_round && channel && channel->connected() &&
                             channel->active_round() == direct_round,
                         same_account(), controlling, !blocked() && !console, choosing, input_grant);
}

void Runtime::change_settings(const Json& msg) {
    const auto channel = remote.load();
    if (call != CallState::viewing || !verified || !direct_round || !channel || !channel->connected() ||
        !session_settings.allowed || session_settings.busy || !same_account() || !controlling || locked ||
        !desktop.empty() || !hex_id(input_grant) || !displays.revision || settings_sequence >= INT_MAX)
        return;
    auto command = setting_request(msg, displays.modes, displays.scales);
    if (!command)
        return;
    (*command)["screen"] = screen;
    (*command)["revision"] = displays.revision;
    (*command)["grant"] = input_grant;
    (*command)["sequence"] = ++settings_sequence;
    session_settings.error.clear();
    session_settings.busy = channel->tell(*command, direct_round);
    if (!session_settings.busy)
        session_settings.error = "offline";
    else
        settings_timeout = Clock::now() + 20s;
    notify({{"op", "display"}});
}

void Runtime::retry_settings() {
    if (!settings_guard && !quitting)
        recovery_due = Clock::now() + 1s;
}

void Runtime::display_changed() {
    retry_settings();
    if (host && !blocked()) {
        control.reset();
        host->rescan();
    }
}

void Runtime::stop_settings(bool revoke) {
    if (settings_guard)
        std::exchange(settings_guard, {})->close(revoke);
    if (host &&
        (setting_hold || session_settings.shade || session_settings.super || session_settings.modified))
        host->configure_display(false, false);
    setting_hold = false;
    session_settings = {};
    confirm_after = -1;
    next_change = settings_timeout = settings_retry = {};
}

void Runtime::publish_settings() {
    auto channel = remote.load();
    if (!host || !channel || !channel->connected() || !verified || !direct_round)
        return;
    session_settings.allowed = allow_settings();
    if (!settings_guard) {
        session_settings.driver = session_settings.allowed && driver_present.value_or(false);
        if (session_settings.allowed && !driver_present && !driver_probe.valid()) {
            // One outstanding read, independent of this Runtime's lifetime.
            // A hung SetupAPI call must not delay shutdown or reconnect.
            try {
                std::packaged_task<bool()> probe(virtual_driver_present);
                driver_probe = probe.get_future();
                std::thread(std::move(probe)).detach();
            } catch (const std::system_error&) {
                driver_present = false;
            }
        }
    }
    auto outgoing = session_settings;
    outgoing.busy |= confirm_after >= 0;
    const bool sent = channel->send_stats("J" + outgoing.message().dump(), direct_round);
    if (!sent && settings_retry == Clock::time_point{})
        record(L"会话设置暂缓发送");
    if (sent && settings_retry != Clock::time_point{})
        record(L"已补发会话设置");
    settings_retry = sent ? Clock::time_point{} : Clock::now() + 250ms;
    notify({{"op", "topology"}});
}

// Enqueue the confirmation ahead of any subsequent setting. Until the
// viewer has decoded a post-change picture, keep the previous lease pending.
void Runtime::confirm_display() {
    if (driver_probe.valid() && driver_probe.wait_for(0ms) == std::future_status::ready) {
        try {
            driver_present = driver_probe.get();
        } catch (const std::exception&) {
            driver_present = false; // Retry on the next call.
        }
        if (!settings_guard && allow_settings())
            publish_settings();
    }
    if (settings_retry != Clock::time_point{} && Clock::now() >= settings_retry)
        publish_settings();
    if (settings_guard && host && confirm_after >= 0 && host->decoded_after(confirm_after) &&
        settings_guard->request({{"option", "decoded"}})) {
        confirm_after = -1;
        publish_settings();
    }
}

void Runtime::apply_settings(const Json& msg) {
    if (!allow_settings() || str(msg, "grant") != input_grant ||
        number(msg, "sequence") <= settings_sequence)
        return;
    settings_sequence = number(msg, "sequence");
    if (desktop_status() != local_desktop) {
        desktop_changed();
        return;
    }
    auto target = host->selected_output(number(msg, "screen"), number(msg, "revision"));
    auto change = target ? setting_request(msg, target->modes, target->scales) : std::nullopt;
    const auto option = str(msg, "option");
    const bool busy = session_settings.busy || confirm_after >= 0 || Clock::now() < next_change;
    if (!change || busy || (option == "super" && !session_settings.driver && flag(msg, "value"))) {
        session_settings.error = !target ? "changed" : busy ? "busy" : "unsupported";
        publish_settings();
        return;
    }
    if (!settings_guard) {
        settings_guard = make_settings_link();
        tasks.start([this, active = settings_guard] {
            active->run([this, active](Json reply) {
                post([this, active, reply = std::move(reply)] { settings_reply(active, reply); });
            });
        });
    }
    if (option == "mode" || option == "scale") {
        // Keep PnP paths on this machine. A second inventory in the guard
        // must still find the exact same source and attached targets.
        (*change)["device"] = utf8(target->device);
        (*change)["identity"] = utf8(target->identity);
    }
    setting_hold = changes_display(option) || option == "shade";
    if (setting_hold) {
        control.reset();
        host->configure_display(true, session_settings.shade);
    }
    session_settings.busy = true;
    settings_timeout = Clock::now() + 18s;
    session_settings.error.clear();
    next_change = Clock::now() + 60ms;
    if (!settings_guard->request(std::move(*change))) {
        if (setting_hold)
            host->configure_display(false, session_settings.shade);
        setting_hold = session_settings.busy = false;
        session_settings.error = "busy";
    }
    publish_settings();
}

void Runtime::settings_reply(const std::shared_ptr<SettingsLink>& active, const Json& reply) {
    if (flag(reply, "restoreFailed"))
        error("settings_restore");
    if ((flag(reply, "deferred") || flag(reply, "restoreFailed") || flag(reply, "closed")) &&
        settings_guard != active)
        retry_settings();
    if (flag(reply, "lockFailed"))
        error("settings_lock");
    if (settings_guard != active || !host)
        return;
    if (flag(reply, "emergency")) {
        end();
        return;
    }
    if (flag(reply, "finished")) {
        stop_settings(true);
        retry_settings();
        publish_settings();
        return;
    }
    if (flag(reply, "closed")) {
        stop_settings(true);
        retry_settings();
        session_settings.error = "guard";
        publish_settings();
        return;
    }
    const bool was_shaded = session_settings.shade;
    const bool was_super = session_settings.super;
    const bool completed = flag(reply, "reply");
    const bool pending = !completed && session_settings.busy;
    session_settings = SessionSettings::read(reply);
    session_settings.busy = pending;
    if (pending && settings_timeout == Clock::time_point{})
        session_settings.error = "slow";
    const bool moved = was_shaded != session_settings.shade || was_super != session_settings.super ||
                       flag(reply, "rollback");
    if (moved || (completed && setting_hold)) {
        const bool holding = pending && setting_hold && settings_timeout != Clock::time_point{};
        const int serial = host->configure_display(holding, session_settings.shade);
        if (flag(reply, "rollback") || was_super != session_settings.super)
            confirm_after = -1;
        if (!holding && (flag(reply, "confirm") || confirm_after >= 0))
            confirm_after = serial;
    }
    if (completed) {
        setting_hold = false;
        settings_timeout = {};
    }
    publish_settings();
}
} // namespace nl::win
