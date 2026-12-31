
#include "runtime.hpp"

namespace nl::win {
// Decode on a single MTA worker, never on the WebSocket reader, ICE callback,
// or the UI thread. A slow viewer asks for a new IDR instead of queuing seconds
// of old desktop data.
struct Runtime::Playback {
    std::mutex mutex;
    std::condition_variable ready;
    struct Packet {
        Clock::time_point arrived;
        string data;
    };
    std::deque<Packet> packets;
    Picture spare;
    size_t queued{};
    bool stopped{};

    void put(string data) {
        std::lock_guard lock(mutex);
        if (stopped)
            return;
        // A retransmission can release an entire window in one burst.
        // Keep its compressed references, with an independent byte bound.
        if (packets.size() >= max_video_window || queued + data.size() > link_queue_bytes) {
            packets.clear();
            queued = 0;
        }
        queued += data.size();
        packets.push_back({Clock::now(), std::move(data)});
        ready.notify_one();
    }

    void stop() {
        std::lock_guard lock(mutex);
        stopped = true;
        packets.clear();
        ready.notify_one();
    }
};

void Runtime::play_video(const std::shared_ptr<Playback>& video, uint64_t epoch) {
    Com com;
    std::optional<VideoDecoder> decoder;
    const auto unsupported = [&] {
        post([this, epoch, video] {
            if (epoch == media_epoch && playback.load() == video) {
                end("hevc_decoder");
                error("hevc_decoder");
            }
        });
    };
    // Activate off the UI thread, before requesting a stream or input grant.
    try {
        decoder.emplace();
    } catch (const Failure&) {
        unsupported();
        return;
    }
    post([this, epoch, video] {
        if (epoch != media_epoch || playback.load() != video || !verified || call != CallState::viewing)
            return;
        send_hello();
    });
    int accepted = 0, errors = 0, failures = 0, good_deltas = 0;
    std::shared_ptr<Picture> latest;
    Clock::time_point next_request{};
    auto repeat = 500ms;
    auto repair = [&] {
        next_request = Clock::now() + repeat;
        repeat = std::min(2000ms, repeat * 2);
        post([this, epoch, video] {
            if (epoch == media_epoch && playback.load() == video && verified && !locked)
                if (auto channel = remote.load())
                    channel->tell({{"kind", "keyframe"}});
        });
    };
    for (;;) {
        Playback::Packet received;
        Picture spare;
        {
            std::unique_lock lock(video->mutex);
            auto ready = [&] { return video->stopped || !video->packets.empty(); };
            if (next_request == Clock::time_point{})
                video->ready.wait(lock, ready);
            else if (!video->ready.wait_until(lock, next_request, ready)) {
                // No new frame will arrive on an unchanged desktop if a
                // previous request was throttled or lost during recovery.
                lock.unlock();
                repair();
                continue;
            }
            if (video->stopped)
                return;
            received = std::move(video->packets.front());
            video->packets.pop_front();
            video->queued -= received.data.size();
            spare = std::move(video->spare);
        }
        const auto& packet = received.data;
        auto view = VideoFrame::parse(packet);
        if (view && view->serial <= accepted)
            continue;
        if (next_request != Clock::time_point{} && view && !view->key) {
            // A delta cannot repair a missing reference.
            if (Clock::now() >= next_request)
                repair();
            continue;
        }
        try {
            check(view.has_value(), "frame");
            // A large picture may occupy the entire transport window.
            // Report complete delivery before a slow codec starts. The
            // separate 'seen' below still requires a displayed picture.
            if (packet.size() >= 96 * 1024)
                post([this, epoch, video, serial = view->serial] {
                    if (epoch == media_epoch && playback.load() == video && verified &&
                        call == CallState::viewing && !locked)
                        if (auto channel = remote.load())
                            channel->tell({{"kind", "delivered"}, {"frame", serial}}, path_round);
                });
            if (!decoder)
                decoder.emplace();
            auto decoded = std::make_shared<Picture>(decoder->decode(*view, std::move(spare)));
            accepted = view->serial;
            next_request = {};
            repeat = 500ms;
            errors = 0;
            if (!view->key && ++good_deltas >= 30)
                failures = 0;
            // Decode every video reference, but keep just the latest pending
            // picture. Older callbacks remain in order with rights/display
            // messages, without occupying the UI mailbox with stale pixels.
            // A cumulative "seen" for the newest frame frees all older ones.
            if (post(
                    [this, epoch, video, arrived = received.arrived, serial = accepted, monitor = view->monitor,
                     hardware = view->hardware, bytes = packet.size(), pending = std::weak_ptr(decoded)] {
                        if (epoch != media_epoch || playback.load() != video ||
                            call != CallState::viewing || !verified)
                            return;
                        video_bytes += bytes;
                        auto picture = pending.lock();
                        if (!picture)
                            return;
                        if (serial > last_frame && !locked) {
                            last_frame = serial;
                            waiting_display = false;
                            if (screen != monitor) {
                                screen = monitor;
                                notify({{"op", "display"}});
                            }
                            hardware_video = hardware;
                            video_width = picture->width;
                            video_height = picture->height;
                            ++received_frames;
                            frame(std::move(*picture));
                            if (!saw_frame) {
                                saw_frame = true;
                                record(L"首帧已显示");
                            }
                            shown_frame = serial;
                            // The native viewer swaps back its previous pixels. They
                            // are writable again only after the UI has finished.
                            if (!picture->bgra.empty()) {
                                std::lock_guard lock(video->mutex);
                                video->spare = std::move(*picture);
                            }
                            if (auto channel = remote.load()) {
                                const auto held = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    Clock::now() - arrived);
                                channel->tell({{"kind", "seen"}, {"frame", serial}, {"heldMs", held.count()}},
                                              path_round);
                            }
                        }
                    },
                    sizeof(std::weak_ptr<Picture>)))
                latest = std::move(decoded);
        } catch (const std::exception&) {
            decoder.reset();
            // A broken delta or IDR is repairable. A decoder that fails on
            // every delta must not cycle through successful IDRs forever.
            const auto now = Clock::now();
            if (!view || view->key || view->serial == accepted + 1) {
                good_deltas = 0;
                if (((!view || view->key) && ++errors >= 3) || ++failures >= 5) {
                    unsupported();
                    return;
                }
            }
            if (Clock::now() >= next_request)
                repair();
        }
    }
}

void Runtime::send_hello() {
    auto channel = remote.load();
    if (!verified || call != CallState::viewing || !channel || !path_round ||
        channel->active_round() != path_round)
        return;
    Json request{{"kind", "hello"}, {"filesOnly", files_only}};
    if (!files_only)
        request.update({{"pointerShapes", true},
                        {"edgePadding", true},
                        {"fps", preferred_fps},
                        {"mbps", preferred_mbps},
                        {"peerIp", channel->selected_ips().second}});
    if (!channel->tell(request, path_round)) {
        channel->interrupt(path_round);
        return;
    }
    // A direct message can precede the peer's UI notification of a new path.
    // A duplicate hello is harmless. It must never renew an existing grant.
    ++hello_count;
    record(hello_count == 1 ? L"已发送会话请求" : L"重发会话请求");
    hello_retry = Clock::now() + (hello_count == 1 ? 1s : 3s);
}

void Runtime::stop_media() {
    ++media_epoch;
    if (auto channel = remote.exchange(nullptr))
        channel->stop();
    verified = false;
    last_phase.clear();
    proof_deadline = {};
    pause_media();
}

void Runtime::pause_media() {
    ++path_epoch;
    stop_settings(false);
    displays = {};
    screen = 0;
    screen_count = 1;
    settings_sequence = 0;
    stop_files();
    stop_clipboard();
    if (auto active = playback.exchange(nullptr))
        active->stop();
    transfer.reset();
    if (console)
        console->stop();
    console.reset();
    if (console_retry != Clock::time_point{}) {
        // The active capture published "service". Once it has stopped no
        // retry timer remains to update the device list for the next call.
        console_retry = {};
        if (online() && profile.allow && !quitting)
            announce();
    }
    console_failures = 0;
    if (host)
        host->stop();
    host.reset();
    control.reset();
    path_round = 0;
    saw_frame = false;
    hello_retry = {};
    hello_count = 0;
    input_grant.clear();
    curtain_ticket.clear();
    if (lock_reason == "curtain")
        lock_reason = "waiting";
    curtain.tick(0, Clock::now());
    rights_first = input_sequence = last_frame = shown_frame = 0;
    waiting_display = false;
    received_frames = frame_rate = kbps = 0;
    video_bytes = 0;
    hardware_video = false;
    video_width = video_height = 0;
    observed_ip.clear();
    sampled = Clock::now();
}

void Runtime::clear_call() {
    if (call != CallState::idle) {
        if (remote.load())
            record_path();
        record(L"会话结束");
    }
    stop_media();
    reset_admission();
    if (auto guest = std::exchange(visit, {}))
        guest->session->stop();
    curtain.reset();
    direct_session.reset();
    auto previous = std::exchange(call, CallState::idle);
    if (previous != CallState::idle && !quitting)
        notify({{"op", "call_closed"}});
    sid.clear();
    peer.clear();
    peer_id.clear();
    peer_key.clear();
    desktop.clear();
    lock_reason.clear();
    peer_user.clear();
    local_nonce.clear();
    files_only = web_peer = as_host = temporary = controlling = resumed = locked = false;
    screen = 0;
    screen_count = 1;
}

void Runtime::disconnect_call() {
    if (call == CallState::recovering)
        return;
    if (visit || profile.anonymous || admission.password || files_only || (call != CallState::hosting && call != CallState::viewing) || !verified) {
        clear_call();
        return;
    }
    stop_media();
    call = CallState::recovering;
    call_timeout = Clock::now() + 90s;
    resumed = true;
    notify({{"op", "recovering"}});
}

void Runtime::suspend() {
    if (online())
        disconnected("disconnect");
}

string Runtime::desktop_status() const {
    auto current = local_station();
    if (current == Station::offline)
        return "offline";
    if (current == Station::locked)
        return "locked";
    if (!accessible_desktop())
        return "secure";
    if (host && host->unavailable())
        return "display";
    return {};
}

void Runtime::announce() {
    tell({{"op", "allow"},
          {"enabled", profile.allow},
          {"locked", blocked()},
          {"desktop", local_desktop},
          {"lockState", lock_state()}});
}

void Runtime::desktop_changed() {
    const auto previous = local_desktop;
    local_desktop = desktop_status();
    if (local_desktop != previous)
        record(local_desktop.empty()        ? L"已回到用户桌面"
               : local_desktop == "locked"  ? L"Windows 已锁屏"
               : local_desktop == "display" ? L"等待显示设备"
                                            : L"桌面暂不可用");
    if (local_desktop.empty()) {
        curtain.reset();
        retry_settings();
    }
    if (local_desktop != "locked") {
        console_failures = 0;
        console_retry = {};
    }
    refresh_console();
    announce();
    if (files_only && blocked()) {
        end();
        return;
    }
    if (blocked()) {
        // UAC and a transient display outage suspend the grant. Neither
        // is a local revocation of the already armed disconnect lock.
        // A local Windows lock ends display/audio changes, but the same
        // authorized call can resume after sign-in. Keep its disconnect
        // lock armed until an explicit revoke or the end of this call.
        if (local_desktop == "offline" || (local_desktop == "locked" && !session_settings.lock))
            stop_settings(true);
        else if (local_desktop == "locked" && host && setting_hold)
            host->configure_display(false, true); // sign-in never waits for the driver's reply
        stop_files(false);
    }
    if (blocked() && transfer)
        finish_transfer("cancel", true);
    if (blocked() && call == CallState::invited)
        answer(false);
    if (host)
        rights();
    else
        update_clipboard();
}

void Runtime::tick_call() {
    if (files && !files->alive()) {
        if (files_only) {
            end();
            return;
        }
        stop_files(false);
        if (as_host)
            rights();
    }
    if (transfer) {
        auto channel = remote.load();
        auto now = Clock::now();
        if (!exchange_allowed())
            finish_transfer("cancel", true);
        else if (now >= transfer->deadline)
            finish_transfer("timeout", true);
        else if (!channel || !transfer->retry(now, [&](string data) { return channel->send(data); }))
            finish_transfer("failed", true);
    }
    if (as_host && admission.password && !station.active(std::time(nullptr))) {
        if (call == CallState::proving)
            deny_password();
        else
            end();
        return;
    }
    if (online()) {
        if (local_desktop != desktop_status() || (permit && !permit->alive()) ||
            (prior_approval && !prior_approval->valid()))
            desktop_changed();
        else if (!permit && !attaching && profile.allow && (!blocked() || prior_approval) &&
                 Clock::now() >= permit_retry)
            refresh_console();
        // Only the current view can change permissions. A late failure from
        // a stopped helper must never interrupt a subsequent connection.
        if (host && console) {
            const auto stage = console->stage.load();
            if (stage == ConsoleStage::failed) {
                if (local_station() == Station::locked)
                    console_retry =
                        Clock::now() + std::chrono::seconds(1 << std::min(console_failures++, 3u));
                desktop_changed();
            } else if (stage == ConsoleStage::streaming) {
                console_failures = 0;
            } else if (stage == ConsoleStage::interrupted) {
                publish_rights(false);
            } else if (stage == ConsoleStage::ready) {
                if (can_open_console(same_account(), temporary, controlling, console_ready(),
                                     local_station()))
                    publish_rights(true);
                else
                    desktop_changed();
            }
        }
        if (host && console_retry != Clock::time_point{} && Clock::now() >= console_retry) {
            console_retry = {};
            announce();
            rights();
        }
    }
    confirm_display();
    if (call == CallState::hosting && host && settings_guard && session_settings.busy &&
        settings_timeout != Clock::time_point{} && Clock::now() >= settings_timeout) {
        // A driver call can take longer than its documented timeout. Keep
        // the guard (including any armed lock) and serialize further changes
        // until its reply. Resume on the GDI path with a fresh display map.
        settings_timeout = {};
        if (setting_hold) {
            control.reset();
            host->configure_display(false, true);
        }
        session_settings.error = "slow";
        publish_settings();
    }
    if (call == CallState::viewing && session_settings.busy && session_settings.error != "slow" &&
        Clock::now() >= settings_timeout) {
        session_settings.busy = false;
        session_settings.error = "timeout";
        notify({{"op", "display"}});
    }
    tick_curtain();
    if (auto channel = remote.load()) {
        channel->tick();
        if (!verified) {
            if (channel->authenticated()) {
                verified = true;
                record(L"端到端身份已核验");
                notify({{"op", "start"}, {"resumed", resumed}});
                if (remote.load() != channel)
                    return;
            } else if (Clock::now() >= proof_deadline) {
                end();
                error("crypto");
                return;
            }
        }
        auto now = Clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - sampled).count();
        if (verified && ms >= 1000) {
            if (!as_host) {
                frame_rate = int((received_frames * 1000LL + ms / 2) / ms);
                kbps = int(video_bytes * 8 / ms);
                channel->viewer_stats(frame_rate, kbps, hardware_video, video_width, video_height,
                                      preferred_fps, preferred_mbps);
                received_frames = 0;
                video_bytes = 0;
            }
            sampled = now;
            notify({{"op", "quality"}});
        }
        if (verified && channel->phase() != last_phase) {
            last_phase = channel->phase();
            record_path();
            if (last_phase == "direct" || last_phase == "relay" || last_phase == "failed" || last_phase == "retry" ||
                last_phase == "disabled") {
                auto info = channel->diagnostics();
                int generated = 0, received = 0, added = 0;
                bool mapped = false, paired = false, open = false;
                Json paths = Json::array();
                for (auto& path : info["paths"]) {
                    Json item = Json::object();
                    for (auto key :
                         {"slot",        "family",   "local4",      "local6",    "global6",   "remote4",
                          "remote6",     "skipped",  "added",       "checks",    "requests",  "responses",
                          "succeeded",   "sent",     "toMapped",    "datagrams", "otherPort", "unknown",
                          "rejected",    "denied",   "unreachable", "firstMs",   "lastMs",    "sameExit",
                          "socketMatch", "afterPeer"})
                        if (int value = number(path, key); value >= 0)
                            item[key] = value;
                    item["bound"] = flag(path, "bound");
                    item["pinned"] = flag(path, "pinned");
                    item["aligned"] = flag(path, "aligned");
                    item["checkFromStun"] = flag(path, "checkFromStun");
                    item["nearby"] = flag(path, "nearby");
                    item["mapped"] = number(path, "mapping") >= 0;
                    mapped |= flag(item, "mapped");
                    item["paired"] = flag(path, "nominated");
                    item["selected"] = flag(path, "selected");
                    item["open"] = flag(path, "open");
                    paths.push_back(std::move(item));
                    generated += number(path, "generated", 0);
                    received += number(path, "received", 0);
                    added += number(path, "added", 0);
                    paired |= flag(path, "nominated");
                    open |= flag(path, "open");
                }
                tell({{"op", "path"},
                      {"sid", sid},
                      {"stage", last_phase},
                      {"round", number(info, "round")},
                      {"reason", str(info, "reason")},
                      {"mapped", mapped},
                      {"family", last_phase == "direct" ? number(info, "family", 0) : 0},
                      {"generated", generated},
                      {"received", received},
                      {"added", added},
                      {"paths", std::move(paths)},
                      {"paired", paired},
                      {"open", open}});
            }
        }
        const int round = channel->connected() ? channel->active_round() : 0;
        if (path_round != round) {
            // Retire the previous media workers and grants even if a fast
            // replacement happened between two UI ticks.
            if (path_round) {
                // The standalone window and its queue belong to the original
                // file grant. Never leave an invisible call after losing it.
                if (files_only && file_ready) {
                    end();
                    error("disconnect");
                    return;
                }
                if (transfer)
                    finish_transfer("cancel");
                pause_media();
            }
            path_round = round;
            if (path_round && !as_host && files_only) {
                send_hello();
            } else if (path_round && !as_host) {
                // The viewer has verified its own nominated pair. Only now
                // request a fresh input grant and an independent first frame.
                auto video = std::make_shared<Playback>();
                playback.store(video);
                tasks.start([this, video, epoch = media_epoch.load()] { play_video(video, epoch); });
            }
            notify({{"op", "path"}});
        }
        // The viewer owns initial failure UI (including browser retry).
        // A host ending first would replace that error with a generic close.
        if (files_only && !as_host && !channel->awaiting_relay() &&
            (last_phase == "failed" || last_phase == "disabled" || last_phase == "relay_failed" ||
             last_phase == "relay_off")) {
            const auto error_code = last_phase.starts_with("relay") ? last_phase : "direct";
            end();
            error(error_code);
            return;
        }
        if (!as_host && path_round && hello_count && now >= hello_retry) {
            if (hello_count >= 4) {
                end();
                error("timeout");
                return;
            }
            send_hello();
        }
    }
}

void Runtime::allow(bool enabled) {
    profile.allow = enabled;
    const bool saved = profile.save();
    if (!enabled) {
        if (hosting()) {
            stop_settings(true);
            end();
        }
    }
    refresh_console();
    announce();
    if (enabled && profile.listening && !profile.anonymous)
        register_station();
    if (!saved)
        error("save_access");
}

void Runtime::ask(const string& id, const string& code, bool only) {
    if (call != CallState::idle || (only && !code.empty()))
        return;
    if ((admission.mode.empty() ? profile.route : admission.mode) == "relay" && !ice.relay_allowed) {
        error("relay_off");
        return;
    }
    local_nonce = utf8(random_name());
    if (tell({{"op", "ask"}, {"id", id}, {"code", code}, {"filesOnly", only}, {"nonce", local_nonce},
              {"access", admission.password ? "password" : code.empty() ? "" : "consent"}})) {
        files_only = only;
        record(only ? L"发起文件传输" : code.empty() ? L"发起远控" : L"发起临时协助");
        call = CallState::requesting;
        peer_id = id;
        temporary = !code.empty();
        call_timeout = Clock::now() + 38s;
    } else
        error("offline");
}

string Runtime::fingerprint() const {
    const auto& mine = visit ? visit->identity.public_key : profile.identity.public_key;
    if (peer_key.empty() || mine.empty())
        return {};
    auto fp = sha256(std::min(mine, peer_key) + std::max(mine, peer_key) + sid);
    return fp.substr(0, 4) + " " + fp.substr(4, 4) + " " + fp.substr(8, 4);
}

void Runtime::answer(bool allow_call, bool operate) {
    if (call != CallState::invited)
        return;
    operate = operate && !files_only;
    bool ok = allow_call && profile.allow &&
              (desktop_status().empty() ||
               can_open_console(same_account(), temporary, operate, console_ready(), local_station()));
    local_nonce = utf8(random_name());
    controlling = operate;
    if (tell({{"op", "answer"},
              {"sid", sid},
              {"accept", ok},
              {"filesOnly", files_only},
              {"control", operate},
              {"nonce", local_nonce}}) &&
        ok)
        call = CallState::accepting;
    else
        clear_call();
}

void Runtime::end(const string& reason) {
    if (!sid.empty())
        tell({{"op", "end"}, {"sid", sid}, {"reason", reason}});
    clear_call();
}

void Runtime::permission(bool enabled) {
    if (files_only || !as_host || (call != CallState::hosting && call != CallState::recovering))
        return;
    // A grant must apply to the current live route. Revocation is local
    // and remains available while reconnecting or waiting for the desktop.
    if (enabled) {
        const auto channel = remote.load();
        if (call != CallState::hosting || !verified || !host || !channel || !channel->connected() ||
            !path_round || channel->active_round() != path_round || blocked())
            return;
    }
    control.reset();
    controlling = enabled;
    if (!enabled)
        stop_settings(true);
    // Retire the old grant now. A lost route can prevent rights() from
    // publishing an update until after the next UI tick.
    input_grant.clear();
    stop_files();
    stop_clipboard();
    // When offline, resume carries the host's current permission instead.
    tell({{"op", "permission"}, {"sid", sid}, {"control", enabled}});
    rights();
}

void Runtime::rights() {
    // A route can disappear before pause_media(). Cancel queued sign-in
    // input locally even when we cannot publish the new permissions.
    if (console)
        console->stop();
    console.reset();
    auto channel = remote.load();
    if (!channel || !verified || !as_host || !host || !channel->connected())
        return;
    if (local_desktop == "locked" && console_retry == Clock::time_point{} &&
        can_open_console(same_account(), temporary, controlling, console_ready(), local_station()))
        console = std::make_shared<ConsoleView>(permit);
    publish_rights(false);
}

void Runtime::publish_rights(bool login) {
    auto channel = remote.load();
    if (!channel || !verified || !as_host || !host || !channel->connected())
        return;
    if (login)
        curtain.arrived();
    ++rights_serial;
    settings_sequence = 0;
    stop_files();
    stop_clipboard();
    // A delayed input from a previous grant (including before locking) must never
    // be applied after re-enabling control. Do not reuse the grant across suspension.
    control.reset();
    input_sequence = 0;
    const bool hidden = blocked() && !login;
    input_grant = controlling && !hidden ? utf8(random_name()).substr(0, 16) : "";
    // Keep the probe running while the viewer is covered. Both viewers
    // draw a local pointer when operating, view-only frames include one.
    const bool pause = hidden && !console && local_desktop != "display";
    int first = host->switch_source(pause, console, !input_grant.empty());
    const auto reason = console && !login ? "waiting" : lock_state();
    if (!channel->tell({{"kind", "rights"},
                        {"peerIp", channel->selected_ips().second},
                        {"grant", input_grant},
                        {"control", controlling},
                        {"folders", !hidden && !login && host_folders()},
                        {"locked", hidden},
                        {"desktop", login ? "console" : local_desktop},
                        {"lockState", temporary || !controlling ? "" : reason},
                        {"first", first}},
                       path_round)) {
        channel->interrupt(path_round);
        return;
    }
    host->announced();
    publish_settings();
    if (console) {
        // A pipe failure can race the rights message. Never overwrite it
        // with a successful acknowledgement from the UI thread.
        auto expected = login ? ConsoleStage::ready : ConsoleStage::interrupted;
        console->stage.compare_exchange_strong(expected,
                                               login ? ConsoleStage::starting : ConsoleStage::probing);
    }
    update_clipboard();
    notify({{"op", "rights"}});
}

// A curtain ticket permits one request to show Windows sign-in. It cannot
// authorize input, capture, clipboard, file transfers or another session.
uint64_t Runtime::curtain_scope() const {
    if (!console || console->stage != ConsoleStage::probing || !host || !as_host ||
        call != CallState::hosting || !verified || !path_round || local_desktop != "locked" ||
        !input_grant.empty() || choosing || !online())
        return 0;
    const auto channel = remote.load();
    return channel && channel->connected() && channel->active_round() == path_round &&
                   can_open_console(same_account(), temporary, controlling, console_ready(),
                                    local_station())
               ? rights_serial
               : 0;
}

void Runtime::tick_curtain() {
    const auto scope = curtain_scope();
    const auto change = curtain.tick(scope, Clock::now());
    // A new rights message implicitly withdraws the old ticket.
    if (!change || !scope)
        return;
    // Resolve the verified Windows clock locally. No frame or general
    // keystroke is available until the service confirms the logon surface.
    if (!change->empty() && curtain.automatic_pending()) {
        curtain.advance(curtain_scope(), Clock::now());
        return;
    }
    auto channel = remote.load();
    if (channel && !channel->tell({{"kind", "curtain"}, {"ticket", *change}}, path_round))
        channel->interrupt(path_round);
}

void Runtime::show_login() {
    auto channel = remote.load();
    if (curtain_ticket.empty() || !channel || !verified || !path_round || !channel->connected() ||
        call != CallState::viewing || !controlling || !locked || desktop != "locked" ||
        lock_reason != "curtain" || !input_grant.empty() || !same_account())
        return;
    const auto ticket = std::exchange(curtain_ticket, {});
    lock_reason = "waiting";
    if (!channel->tell({{"kind", "showLogin"}, {"ticket", ticket}}, path_round))
        channel->interrupt(path_round);
    notify({{"op", "rights"}});
}

void Runtime::send_input(Json command) {
    if (call == CallState::viewing && verified && path_round && controlling && !locked &&
        !input_grant.empty() && input_sequence < INT_MAX && input_event(command)) {
        command["screen"] = screen;
        command["revision"] = displays.revision;
        command["frame"] = shown_frame;
        command["grant"] = input_grant;
        command["sequence"] = ++input_sequence;
        if (auto channel = remote.load())
            channel->tell(command, path_round);
    }
}

void Runtime::select_screen(int index) {
    if (!files_only && call == CallState::viewing && verified && path_round && !locked &&
        desktop != "console" && index >= 0 && index < screen_count)
        if (auto channel = remote.load())
            channel->tell({{"kind", "select"}, {"screen", index}, {"revision", displays.revision}},
                          path_round);
}

void Runtime::set_video(int fps, int mbps) {
    if (files_only || !video_rate(fps) || !video_bitrate(mbps) || call != CallState::viewing || !verified ||
        !path_round || locked || !desktop.empty())
        return;
    if (auto channel = remote.load(); channel && channel->connected() &&
                                      channel->tell({{"kind", "video"}, {"fps", fps}, {"mbps", mbps}})) {
        preferred_fps = fps;
        preferred_mbps = mbps;
        notify({{"op", "display"}});
    }
}

void Runtime::remote_event(const Json& j) {
    auto op = str(j, "op"), id = str(j, "sid");
    if (op == "challenge" || op == "prove") {
        if (id == sid && admission.password)
            verify_admission(j);
        return;
    }
    if (op == "assist") {
        assist_info(j);
        notify({{"op", "assist"}});
        return;
    }
    if (!hex_id(id))
        return;
    if (op == "invite" || op == "waiting") {
        bool invitation = op == "invite";
        auto device = str(j, "id"), key = str(j, "publicKey"), user = str(j, "user");
        bool temp = flag(j, "temporary"), only = flag(j, "filesOnly");
        if ((invitation && (!profile.allow || call != CallState::idle || (profile.anonymous && !temp) ||
                            (temp && (!profile.listening || assist.link != guest::Link::online)))) ||
            (only && temp) ||
            (!invitation && only != files_only) ||
            (!invitation &&
             (call != CallState::requesting || temporary != temp || (!temp && device != peer_id))) ||
            !hex_id(device) || !hex_id(key, 130) || !key.starts_with("04") ||
            (!temp && user != profile.user)) {
            tell({{"op", "end"}, {"sid", id}});
            return;
        }
        peer_id = device;
        peer_key = key;
        peer_user = user;
        as_host = invitation;
        peer = str(j, "name");
        web_peer = flag(j, "web");
        temporary = temp;
        files_only = only;
        sid = id;
        call = invitation ? CallState::invited : CallState::waiting;
        call_timeout = Clock::now() + (invitation ? 32s : 38s);
        if (temp && invitation && str(j, "access") == "password") {
            host_challenge(j);
            return;
        }
        if (temp && str(j, "access") != (admission.password ? "password" : "consent")) {
            end();
            error("identity");
            return;
        }
        if (invitation) {
            // The hub authenticated this account and bound the public key at login.
            // Never auto-accept an assistance code, even from the same account.
            if (same_account()) {
                answer(true);
                return;
            }
            if (!desktop_status().empty()) {
                answer(false);
                return;
            }
        }
        notify(j);
    } else if (op == "suspended") {
        if (admission.password || profile.anonymous || visit) {
            end();
            return;
        }
        if (id != sid ||
            (call != CallState::hosting && call != CallState::viewing && call != CallState::recovering)) {
            tell({{"op", "end"}, {"sid", id}});
            return;
        }
        disconnect_call();
        if (call != CallState::recovering || (as_host && !profile.allow)) {
            tell({{"op", "end"}, {"sid", id}});
            return;
        }
        local_nonce = utf8(random_name());
        tell({{"op", "resume"}, {"sid", sid}, {"nonce", local_nonce}, {"control", controlling}});
    } else if (op == "start" && id == sid) {
        try {
            start_call(j);
        } catch (const std::exception&) {
            end();
            error("crypto");
        }
    } else if (op == "ended" && id == sid) {
        const bool interrupted = files_only && !as_host &&
                                 (transfer || file_activity() == FileActivity::sending ||
                                  file_activity() == FileActivity::receiving);
        clear_call();
        const auto reason = str(j, "reason");
        if (reason != "closed")
            error(reason);
        else if (interrupted)
            error("disconnect");
    }
}

void Runtime::start_call(const Json& j) {
    auto first = str(j, "viewerNonce"), second = str(j, "hostNonce");
    check(
        (call == CallState::recovering || call == (as_host ? CallState::accepting : CallState::waiting)) &&
            (!as_host || profile.allow) && str(j, "role") == (as_host ? "host" : "viewer") &&
            peer_id == str(j, "id") && peer_key == str(j, "publicKey") && peer_user == str(j, "user") &&
            files_only == flag(j, "filesOnly") &&
            (!files_only || (same_account() && !flag(j, "control"))) && web_peer == flag(j, "web") &&
            temporary == flag(j, "temporary") && hex_id(first, 32) && hex_id(second, 32) &&
            local_nonce == (as_host ? second : first),
        "identity");
    if (admission.password) {
        const auto& e = admission.proof;
        check(temporary && call != CallState::recovering && flag(j, "control") && e.sid == sid &&
                  e.viewer_nonce == first && e.host_nonce == second, "identity");
        if (as_host)
            check(controlling && !blocked() && profile.listening && station.active(std::time(nullptr)) &&
                      station.salt == e.salt && desktop_status().empty(), "identity");
        else
            check(verify_proof(visit ? visit->identity : profile.identity, e, admission.key, false,
                               str(j, "hostProof")), "identity");
        wipe_string(admission.key);
    }
    stop_media();
    auto epoch = media_epoch.load();
    const auto context = (files_only ? "call/files/" : "call/") + sid + "/" + first + "/" + second;
    const auto& identity = visit ? visit->identity : profile.identity;
    const auto& local_id = visit ? visit->id : profile.id;
    const auto session = visit ? visit->session : link;
    auto options = call_options();
    auto channel = std::make_shared<Channel>(
        identity, peer_key, context, local_id, peer_id,
        [session, prefix = "R" + sid](string packet) {
            return session->send(prefix + packet, true);
        },
        [this, epoch](string payload) { remote_data(epoch, std::move(payload)); },
        [session, prefix = "R" + sid](string packet) {
            return session->send(prefix + packet, true, true);
        });
    channel->set_relay([session, id = sid](const string& tag) {
        return session->tell({{"op", "relay"}, {"sid", id}, {"tag", tag}});
    });
    // Only an admitted call reaches here. Temporary invitations must have
    // passed answer() and the identity checks above, even for the same user.
    if ((same_account() || temporary) && !web_peer && profile.paired_udp && ice.policy != "system") {
        if (!direct_session)
            direct_session = std::make_shared<paired_udp::DirectSession>();
        channel->paired_retry(paired_udp::make_retry(tasks, direct_session, identity, peer_key,
                                                     context, local_id, peer_id));
    }
    record(wstring(as_host ? L"被控端" : L"控制端") +
           (files_only  ? L" · 文件传输"
            : temporary ? L" · 临时协助"
                        : L" · 同账号远控") +
           (web_peer ? L" · 网页" : L" · Windows") +
           (ice.policy == "auto"     ? L" · 自动"
            : ice.policy == "system" ? L" · 系统路由"
                                     : L" · 指定网卡") +
           (ice.smart && !web_peer ? L" · 增强探测开启" : L" · 常规探测"));
    proof_deadline = Clock::now() + 12s;
    remote.store(channel);
    call = as_host ? CallState::hosting : CallState::viewing;
    channel->begin(as_host, options);
    if (wake)
        wake();
}

void Runtime::remote_data(uint64_t epoch, string data) {
    auto path = path_epoch.load();
    if (data.empty() || epoch != media_epoch)
        return;
    if (data.front() == 'F' && data.size() >= 19 && data.size() <= max_text) {
        auto size = data.size();
        post(
            [this, epoch, path, data = std::move(data)]() mutable {
                if (epoch == media_epoch && path == path_epoch && verified && path_round)
                    file_packet(std::move(data));
            },
            size);
        return;
    }
    if (data.front() == 'C' && data.size() >= 38 && data.size() <= clipboard_packet) {
        auto size = data.size();
        post(
            [this, epoch, path, data = std::move(data)]() mutable {
                if (epoch == media_epoch && path == path_epoch && verified && path_round && controlling &&
                    !locked && !blocked() && desktop.empty() && sync && clip_grant == input_grant)
                    sync->receive(std::move(data));
            },
            size);
        return;
    }
    if (data.front() == 'B' && data.size() >= 21 && data.size() <= chunk + 21) {
        auto size = data.size();
        post(
            [this, epoch, path, data = std::move(data)] {
                if (epoch == media_epoch && path == path_epoch && path_round && verified)
                    exchange_data(data);
            },
            size);
        return;
    }
    if (data.front() == 'V') {
        if (auto video = playback.load())
            video->put(std::move(data));
    } else if (data.front() == 'J' && data.size() <= max_text) {
        auto j = parse(string_view(data).substr(1));
        if (!j.empty())
            post(
                [this, epoch, path, j = std::move(j)] {
                    if (epoch == media_epoch && path == path_epoch && path_round && verified)
                        remote_command(j);
                },
                data.size());
    }
}

void Runtime::begin_host(const Json& hello) {
    if (!profile.allow || !as_host || !verified || host || !path_round || call != CallState::hosting)
        return;
    auto channel = remote.load();
    if (!channel || !channel->connected() || channel->active_round() != path_round)
        return;
    local_desktop = desktop_status();
    driver_present.reset();
    record(L"已收到画面请求");
    host = std::make_shared<Host>(sid, path_round, flag(hello, "pointerShapes"), flag(hello, "edgePadding"));
    observed_ip = display_ip(str(hello, "peerIp"));
    host->request_video(number(hello, "fps"), number(hello, "mbps"));
    rights();
    tasks.start([this, active = host, channel] {
        active->stream(channel, [this, active](Json event) {
            post([this, active, event = std::move(event)] {
                if (host != active)
                    return;
                if (str(event, "op") == "display_delivery") {
                    record(flag(event, "pending") ? L"显示器列表暂缓发送" : L"已补发显示器列表");
                    return;
                }
                if (str(event, "op") == "topology") {
                    control.reset();
                    screen = number(event, "screen", 0);
                    notify(event);
                    return;
                }
                auto code = str(event, "code");
                if (code == "disconnect") {
                    disconnected(code);
                    return;
                }
                end(code == "hevc_encoder" ? code : "");
                error(code);
            });
        });
    });
}

void Runtime::remote_command(const Json& j) {
    auto kind = str(j, "kind");
    if (files_only) {
        file_command(j);
        return;
    }
    if (flag(j, "filesOnly"))
        return;
    if (call == CallState::hosting && kind == "hello") {
        begin_host(j);
        return;
    }
    if (call == CallState::viewing && kind == "rights") {
        hello_count = 0;
        record(flag(j, "locked")                ? L"对端已暂停桌面"
               : str(j, "desktop") == "console" ? L"切换到 Windows 登录"
                                                : L"已收到桌面权限");
        const bool changed_desktop = desktop != str(j, "desktop");
        if (changed_desktop)
            saw_frame = false;
        stop_files();
        stop_clipboard();
        curtain_ticket.clear();
        observed_ip = display_ip(str(j, "peerIp"));
        const bool was_locked = locked;
        controlling = flag(j, "control");
        locked = flag(j, "locked");
        desktop = str(j, "desktop");
        lock_reason = str(j, "lockState");
        if (lock_reason == "curtain")
            lock_reason = "waiting";
        const int first = number(j, "first");
        rights_first = first;
        if (first > last_frame)
            last_frame = first - 1;
        if (desktop == "console") {
            if (locked || !controlling || !same_account()) {
                end();
                error("identity");
                return;
            }
            screen = 0;
            screen_count = 1;
        }
        input_sequence = settings_sequence = 0;
        session_settings = {};
        if (locked || !desktop.empty()) {
            shown_frame = 0;
            displays = {};
            screen = 0;
            screen_count = 1;
            waiting_display = false;
        }
        input_grant = locked || !controlling ? "" : str(j, "grant");
        if (!locked && controlling && !hex_id(input_grant)) {
            end();
            error("crypto");
            return;
        }
        if (transfer && !exchange_allowed())
            finish_transfer("cancel", true);
        // On unlock the first IDR can race the rights notification. In
        // particular a static desktop may not produce a second frame.
        if ((was_locked || changed_desktop) && !locked && first <= last_frame)
            if (auto channel = remote.load())
                channel->tell({{"kind", "keyframe"}}, path_round);
        file_ready = !locked && desktop.empty();
        peer_folders = file_ready && same_account() && controlling && !web_peer && hex_id(input_grant) &&
                       flag(j, "folders");
        update_clipboard();
        notify({{"op", "rights"}});
        return;
    }
    if (!verified)
        return;
    if (kind == "curtain" && call == CallState::viewing) {
        const auto ticket = str(j, "ticket");
        if (locked && controlling && desktop == "locked" && same_account() && input_grant.empty() &&
            (lock_reason == "waiting" || lock_reason == "curtain") &&
            (ticket.empty() || hex_id(ticket, 32))) {
            curtain_ticket = ticket;
            lock_reason = ticket.empty() ? "waiting" : "curtain";
            notify({{"op", "rights"}});
        }
        return;
    }
    if (kind == "dropPoint" || kind == "dropFolder") {
        drop_command(j);
        return;
    }
    if (kind == "open_files") {
        if (call == CallState::viewing && controlling && hex_id(input_grant) &&
            input_grant == str(j, "grant") && !file_ticket().empty() && Clock::now() >= files_opened) {
            files_opened = Clock::now() + 2s;
            notify({{"op", "open_files"}});
        }
        return;
    }
    if (kind == "clip_state") {
        receive_clipboard(j);
        return;
    }
    if (kind == "offer" || kind == "accept" || kind == "receipt" || kind == "cancel") {
        exchange_event(j);
        return;
    }
    if (call == CallState::viewing && kind == "pointer") {
        if (controlling && !locked && desktop.empty() && number(j, "screen") == screen &&
            pointer_update(j)) {
            auto event = j;
            event["op"] = "pointer";
            notify(event);
        }
    } else if (call == CallState::viewing && kind == "settingsState") {
        session_settings = SessionSettings::read(j);
        if (session_settings.busy)
            settings_timeout = Clock::now() + 20s;
        session_settings.allowed &= same_account() && controlling && !locked && desktop.empty() && hex_id(input_grant);
        notify({{"op", "display"}});
    } else if (call == CallState::viewing && kind == "display") {
        auto list = DisplayList::parse(j);
        if (!list || list->revision < displays.revision ||
            ((locked || !desktop.empty()) && number(j, "first") < rights_first))
            return;
        if (list->revision != displays.revision || number(j, "screen") != screen) {
            reset_paste();
            // An IDR can beat the display message. Keep such a picture,
            // but never send input over a stale, same-index desktop.
            waiting_display = number(j, "first") > last_frame;
            if (waiting_display)
                shown_frame = 0;
        }
        displays = std::move(*list);
        screen_count = int(displays.monitors.size());
        auto first = number(j, "first");
        if (first <= 0 || first > last_frame) {
            screen = std::clamp(number(j, "screen"), 0, screen_count - 1);
            if (first > 0)
                last_frame = first - 1;
        }
        notify({{"op", "display"}});
    } else if (host && call == CallState::hosting) {
        if (kind == "showLogin") {
            curtain.use(str(j, "ticket"), curtain_scope(), Clock::now());
        } else if (kind == "delivered") {
            host->delivered(number(j, "frame"));
        } else if (kind == "seen") {
            host->ack(number(j, "frame"), number(j, "heldMs", 0));
            confirm_display();
        } else if (kind == "peerIp" && web_peer)
            observed_ip = display_ip(str(j, "peerIp"));
        else if (kind == "video")
            host->request_video(number(j, "fps"), number(j, "mbps"));
        else if (kind == "keyframe" && (!blocked() || console))
            host->keyframe();
        else if (kind == "settings")
            apply_settings(j);
        else if (kind == "select" && !blocked() && !session_settings.busy && confirm_after < 0) {
            if (host->select(number(j, "screen"), number(j, "revision")))
                control.reset();
        } else if (controlling && !choosing && (!blocked() || console) && input_event(j) &&
                   !input_grant.empty() && str(j, "grant") == input_grant &&
                   number(j, "sequence") > input_sequence) {
            const auto bounds = host->input_area(number(j, "screen"), number(j, "revision"), number(j, "frame"));
            if (!bounds) {
                if (!console)
                    control.reset();
                return;
            }
            // Release held keys if any event was skipped.
            const bool gap = number(j, "sequence") != input_sequence + 1;
            input_sequence = number(j, "sequence");
            if (desktop_status() != local_desktop) {
                desktop_changed();
                return;
            }
            if (console) {
                if (console_ready())
                    console->queue(j, gap);
                return;
            }
            if (gap)
                control.reset();
            if (!control.apply(j, *bounds)) {
                control.reset();
                if (!accessible_desktop())
                    desktop_changed();
                else {
                    permission(false);
                    error("input");
                }
                return;
            }
            host->on_input();
        }
    }
}

bool Runtime::console_ready() const {
    return signed_in() && profile.allow && permit && permit->alive();
}

string Runtime::lock_state() const {
    if (!profile.allow)
        return "off";
    if (local_desktop == "secure")
        return "system";
    if (console_ready())
        return console_retry == Clock::time_point{} ? "ready" : "service";
    // A first approval cannot be retried while locked. Only a previously
    // authorized Windows session can recover if the service restarts.
    if (prior_approval || (local_desktop != "locked" && (attaching || service_problem)))
        return "service";
    return "authorization";
}

void Runtime::drop_console() {
    ++permit_ticket;
    attaching = service_problem = false;
    prior_approval.reset();
    permit_retry = {};
    if (console)
        console->stop();
    console.reset();
    permit.reset();
}

void Runtime::refresh_console() {
    if (!signed_in() || !profile.allow || local_desktop == "offline") {
        drop_console();
        return;
    }
    if (permit && !permit->alive()) {
        auto previous = permit->approval;
        drop_console();
        if (previous && previous->valid())
            prior_approval = std::move(previous);
    }
    if (prior_approval && !prior_approval->valid())
        prior_approval.reset();
    if (!online() || attaching || permit || Clock::now() < permit_retry ||
        (blocked() && (local_desktop != "locked" || !prior_approval)))
        return;
    attaching = true;
    auto ticket = ++permit_ticket;
    tasks.start([this, ticket, previous = prior_approval] {
        std::shared_ptr<ConsolePermit> authorization;
        try {
            authorization = std::make_shared<ConsolePermit>(previous);
        } catch (const std::exception&) {
            // The service may still be starting. No new approval is issued while locked.
        }
        post([this, ticket, authorization] {
            if (ticket != permit_ticket)
                return;
            attaching = false;
            if (!signed_in() || !profile.allow || local_station() == Station::offline) {
                drop_console();
                return;
            }
            if (authorization && authorization->alive()) {
                permit = authorization;
                prior_approval.reset();
                service_problem = false;
                permit_retry = {};
                console_retry = {};
                notify({{"op", "console_ready"}});
                // A desktop transition can race the service reply. Process
                // both entering and leaving a blocked desktop, without
                // replacing an active input grant on an unchanged desktop.
                if (online()) {
                    if (blocked() || !desktop_status().empty())
                        desktop_changed();
                    else
                        announce();
                }
            } else {
                permit_retry = Clock::now() + 3s;
                if (!std::exchange(service_problem, true)) {
                    notify({{"op", "console_unavailable"}});
                    announce();
                }
            }
        });
    });
}
} // namespace nl::win
