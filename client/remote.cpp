
#include "runtime.hpp"

namespace nl::win {
// Decode on a single MTA worker, never on the WebSocket reader, ICE callback,
// or the UI thread. A slow viewer asks for a new IDR instead of queuing seconds
// of old desktop data.
struct Runtime::Playback {
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<string> packets;
    bool stopped{};

    void put(string data) {
        std::lock_guard lock(mutex);
        if (stopped)
            return;
        if (packets.size() >= 4)
            packets.clear();
        packets.push_back(std::move(data));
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
    // Activate the MFT while the first screen is being captured and encoded.
    // Frame dimensions are configured when its first IDR arrives.
    try {
        decoder.emplace();
    } catch (const Failure&) {
        // Retry in the normal frame error path below.
    }
    int accepted = 0, errors = 0;
    Clock::time_point next_request{};
    for (;;) {
        string packet;
        {
            std::unique_lock lock(video->mutex);
            video->ready.wait(lock, [&] { return video->stopped || !video->packets.empty(); });
            if (video->stopped)
                return;
            packet = std::move(video->packets.front());
            video->packets.pop_front();
        }
        auto view = VideoFrame::parse(packet);
        if (view && view->serial <= accepted)
            continue;
        try {
            check(view.has_value(), "frame");
            if (!decoder)
                decoder.emplace();
            auto picture = decoder->decode(*view);
            accepted = view->serial;
            errors = 0;
            auto weight = picture.bgra.size();
            post(
                [this, epoch, serial = accepted, monitor = view->monitor, hardware = view->hardware,
                 bytes = packet.size(), picture = std::move(picture)]() mutable {
                    if (epoch != media_epoch || call != CallState::viewing || !verified)
                        return;
                    if (serial > last_frame && !locked) {
                        last_frame = serial;
                        if (screen != monitor) {
                            screen = monitor;
                            notify({{"op", "display"}});
                        }
                        hardware_video = hardware;
                        video_bytes += bytes;
                        ++received_frames;
                        frame(std::move(picture));
                    }
                    if (auto channel = remote.load())
                        channel->tell({{"kind", "seen"}, {"frame", serial}});
                },
                weight);
        } catch (const std::exception&) {
            decoder.reset();
            if ((!view || view->key) && ++errors >= 3) {
                post([this, epoch] {
                    if (epoch == media_epoch) {
                        end();
                        error("codec");
                    }
                });
                return;
            }
            if (Clock::now() >= next_request) {
                next_request = Clock::now() + 500ms;
                post([this, epoch] {
                    if (epoch == media_epoch && verified && !locked)
                        if (auto channel = remote.load())
                            channel->tell({{"kind", "keyframe"}}, true);
                });
            }
        }
    }
}

void Runtime::stop_media() {
    ++media_epoch;
    if (auto active = playback.exchange(nullptr))
        active->stop();
    transfer.reset();
    stop_login();
    if (host)
        host->stop();
    host.reset();
    if (auto channel = remote.exchange(nullptr))
        channel->stop();
    control.reset();
    verified = direct_path = false;
    input_grant.clear();
    input_sequence = last_frame = 0;
    received_frames = frame_rate = kbps = 0;
    video_bytes = 0;
    hardware_video = false;
    sampled = Clock::now();
    proof_deadline = {};
}

void Runtime::clear_call() {
    stop_media();
    auto previous = std::exchange(call, CallState::idle);
    if (previous != CallState::idle && !quitting)
        notify({{"op", "call_closed"}});
    sid.clear();
    peer.clear();
    peer_id.clear();
    peer_key.clear();
    peer_user.clear();
    local_nonce.clear();
    web_peer = as_host = temporary = controlling = trusted_peer = save_grant = resumed = locked =
        lock_access = false;
    screen = 0;
    screen_count = 1;
}

void Runtime::disconnect_call() {
    if (call == CallState::recovering)
        return;
    if ((call != CallState::hosting && call != CallState::viewing) || !verified) {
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

void Runtime::announce() {
    tell({{"op", "allow"},
          {"enabled", profile.allow},
          {"locked", local_locked},
          {"lockAccess", profile.lock_access && rdp_enabled() && (!local_locked || workstation_locked())}});
}

void Runtime::desktop_changed() {
    local_locked = !accessible_desktop();
    announce();
    if (local_locked && transfer)
        finish_transfer("cancel", true);
    if (local_locked && call == CallState::invited)
        answer(false);
    if (host) {
        control.reset();
        host->pause(local_locked || authenticating());
        rights();
    }
}

void Runtime::tick_call() {
    if (!login_request.empty() && Clock::now() >= login_timeout) {
        login_request.clear();
        notify({{"op", "rights"}});
        error("rdp");
    }
    if (transfer) {
        auto channel = remote.load();
        auto now = Clock::now();
        if (now >= transfer->deadline)
            finish_transfer("timeout", true);
        else if (!channel || !transfer->retry(now, [&](string data) { return channel->send(data, true); }))
            finish_transfer("failed", true);
    }
    if (!assist_code.empty() && Clock::now() >= assist_deadline) {
        assist_code.clear();
        notify({{"op", "assist"}});
    }
    if (online() && local_locked == accessible_desktop())
        desktop_changed();
    if (auto channel = remote.load()) {
        if (!verified && Clock::now() >= proof_deadline) {
            end();
            error("crypto");
            return;
        }
        channel->tick();
        auto now = Clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - sampled).count();
        if (verified && ms >= 1000) {
            if (!as_host) {
                frame_rate = int((received_frames * 1000LL + ms / 2) / ms);
                kbps = int(video_bytes * 8 / ms);
                channel->viewer_stats(frame_rate, kbps, hardware_video);
                received_frames = 0;
                video_bytes = 0;
            }
            sampled = now;
            notify({{"op", "quality"}});
        }
        if (direct_path != channel->direct()) {
            direct_path = channel->direct();
            if (!direct_path)
                control.reset();
            notify({{"op", "path"}});
        }
    }
}

void Runtime::allow(bool enabled) {
    profile.allow = enabled;
    persist();
    if (!enabled) {
        assist_code.clear();
        if (hosting())
            end();
    }
    announce();
}

void Runtime::ask(const string& id, const string& code) {
    if (call != CallState::idle)
        return;
    local_nonce = utf8(random_name());
    if (tell({{"op", "ask"}, {"id", id}, {"code", code}, {"nonce", local_nonce}})) {
        call = CallState::requesting;
        peer_id = id;
        temporary = !code.empty();
        call_timeout = Clock::now() + 38s;
    } else
        error("offline");
}

string Runtime::fingerprint() const {
    if (peer_key.empty() || profile.identity.public_key.empty())
        return {};
    auto& mine = profile.identity.public_key;
    auto fp = sha256(std::min(mine, peer_key) + std::max(mine, peer_key) + sid);
    return fp.substr(0, 4) + " " + fp.substr(4, 4) + " " + fp.substr(8, 4);
}

void Runtime::answer(bool allow_call, bool operate, bool remember) {
    if (call != CallState::invited)
        return;
    bool ok = allow_call && profile.allow &&
              (accessible_desktop() ||
               (trusted_peer && operate && profile.lock_access && rdp_enabled() && workstation_locked()));
    local_nonce = utf8(random_name());
    controlling = operate;
    save_grant = ok && remember && can_trust();
    if (tell({{"op", "answer"},
              {"sid", sid},
              {"accept", ok},
              {"control", operate},
              {"nonce", local_nonce}}) &&
        ok)
        call = CallState::accepting;
    else
        clear_call();
}

void Runtime::end() {
    if (!sid.empty())
        tell({{"op", "end"}, {"sid", sid}});
    clear_call();
}

void Runtime::untrust(const string& id) {
    if (!profile.trusted.erase(id))
        return;
    if (hosting() && peer_id == id)
        end();
    persist();
    notify({{"op", "revoked"}});
}

void Runtime::permission(bool enabled) {
    if (!hosting() || !verified || local_locked)
        return;
    control.reset();
    controlling = enabled;
    if (!enabled && authenticating())
        stop_login();
    if (trusted_peer && !enabled) {
        profile.trusted[peer_id]["control"] = false;
        persist();
    }
    tell({{"op", "permission"}, {"sid", sid}, {"control", enabled}});
    rights();
}

void Runtime::rights() {
    auto channel = remote.load();
    if (!channel || !verified || !as_host)
        return;
    // A delayed input from a previous grant (including before locking) must never
    // be applied after re-enabling control. Do not reuse the grant across suspension.
    control.reset();
    input_sequence = 0;
    input_grant =
        controlling && !local_locked && !authenticating() ? utf8(random_name()).substr(0, 16) : "";
    channel->tell({{"kind", "rights"},
                   {"grant", input_grant},
                   {"control", controlling},
                   {"locked", local_locked || authenticating()},
                   {"unlock", may_unlock()}},
                  true);
    notify({{"op", "rights"}});
}

void Runtime::input(Json command) {
    if (call == CallState::viewing && verified && controlling && !locked && !input_grant.empty() &&
        input_sequence < INT_MAX && input_event(command)) {
        command["screen"] = screen;
        command["grant"] = input_grant;
        command["sequence"] = ++input_sequence;
        if (auto channel = remote.load())
            channel->tell(command);
    }
}

void Runtime::select_screen(int index) {
    if (call == CallState::viewing && verified && !locked && index >= 0 && index < screen_count)
        if (auto channel = remote.load())
            channel->tell({{"kind", "select"}, {"screen", index}});
}

void Runtime::remote_event(const Json& j) {
    auto op = str(j, "op"), id = str(j, "sid");
    if (op == "assist") {
        auto code = str(j, "code");
        assist_code = hex_id(code, 12) ? code : "";
        assist_deadline = Clock::now() + 300s;
        notify(j);
        return;
    }
    if (!hex_id(id))
        return;
    if (op == "invite" || op == "waiting") {
        bool invitation = op == "invite";
        auto device = str(j, "id"), key = str(j, "publicKey"), user = str(j, "user");
        bool temp = flag(j, "temporary");
        if ((invitation && (!profile.allow || call != CallState::idle)) ||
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
        sid = id;
        call = invitation ? CallState::invited : CallState::waiting;
        call_timeout = Clock::now() + (invitation ? 32s : 38s);
        if (invitation) {
            if (can_trust()) {
                if (auto grant = profile.saved_control(peer_id, peer_key, administrator)) {
                    trusted_peer = true;
                    answer(true, *grant);
                    return;
                }
            }
            if (!accessible_desktop()) {
                answer(false);
                return;
            }
        }
        notify(j);
    } else if (op == "suspended") {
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
        clear_call();
        auto reason = str(j, "reason");
        if (reason != "closed")
            error(reason);
    }
}

void Runtime::start_call(const Json& j) {
    auto first = str(j, "viewerNonce"), second = str(j, "hostNonce");
    check(
        (call == CallState::recovering || call == (as_host ? CallState::accepting : CallState::waiting)) &&
            (!as_host || profile.allow) && str(j, "role") == (as_host ? "host" : "viewer") &&
            peer_id == str(j, "id") && peer_key == str(j, "publicKey") && peer_user == str(j, "user") &&
            web_peer == flag(j, "web") && temporary == flag(j, "temporary") && hex_id(first, 32) &&
            hex_id(second, 32) && local_nonce == (as_host ? second : first),
        "identity");
    stop_media();
    auto epoch = media_epoch.load();
    auto channel = std::make_shared<Channel>(
        profile.identity, peer_key, "call/" + sid + "/" + first + "/" + second, profile.id, peer_id,
        [session = link, prefix = "R" + sid](string packet) {
            return session->send(prefix + packet, true);
        },
        [this, epoch](string payload) { remote_data(epoch, std::move(payload)); });
    proof_deadline = Clock::now() + 12s;
    remote.store(channel);
    call = as_host ? CallState::hosting : CallState::viewing;
    if (!as_host) {
        auto video = std::make_shared<Playback>();
        playback.store(video);
        tasks.start([this, video, epoch] { play_video(video, epoch); });
        channel->begin(false, ice);
        check(channel->tell({{"kind", "hello"}}, true), "disconnect");
    }
}

void Runtime::remote_data(uint64_t epoch, string data) {
    if (data.empty() || epoch != media_epoch)
        return;
    if (data.front() == 'B' && data.size() >= 21 && data.size() <= chunk + 21) {
        auto size = data.size();
        post(
            [this, epoch, data = std::move(data)] {
                if (epoch == media_epoch && verified)
                    exchange_data(data);
            },
            size);
        return;
    }
    if (data.front() == 'D') {
        if (auto active = logon.load())
            active->receive(data);
        return;
    }
    if (data.front() == 'V') {
        if (auto video = playback.load())
            video->put(std::move(data));
    } else if (data.front() == 'J' && data.size() <= max_text) {
        auto j = parse(string_view(data).substr(1));
        if (!j.empty())
            post(
                [this, epoch, j = std::move(j)] {
                    if (epoch == media_epoch)
                        remote_command(j);
                },
                data.size());
    }
}

void Runtime::begin_host() {
    if (!profile.allow || !as_host || verified || call != CallState::hosting)
        return;
    auto channel = remote.load();
    if (!channel)
        return;
    verified = true;
    if (save_grant && can_trust()) {
        save_grant = false;
        profile.trusted[peer_id] = {{"key", peer_key},
                                    {"control", controlling},
                                    {"name", peer},
                                    {"administrator", administrator && controlling}};
        trusted_peer = true;
        persist();
    }
    local_locked = !accessible_desktop();
    channel->begin(true, ice);
    host = std::make_shared<Host>(sid);
    host->pause(local_locked);
    notify({{"op", "start"}, {"resumed", resumed}});
    rights();
    tasks.start([this, active = host, channel] {
        active->stream(channel, [this, active](Json event) {
            post([this, active, event = std::move(event)] {
                if (host != active)
                    return;
                auto code = str(event, "code");
                if (code == "disconnect") {
                    disconnected(code);
                    return;
                }
                end();
                error(code);
            });
        });
    });
}

void Runtime::remote_command(const Json& j) {
    auto kind = str(j, "kind");
    if (call == CallState::hosting && kind == "hello") {
        begin_host();
        return;
    }
    if (call == CallState::viewing && kind == "rights") {
        bool starting = !verified;
        verified = true;
        controlling = flag(j, "control");
        locked = flag(j, "locked");
        lock_access = flag(j, "unlock");
        input_sequence = 0;
        input_grant = str(j, "grant");
        if (!locked && controlling && !hex_id(input_grant)) {
            end();
            error("crypto");
            return;
        }
        if (locked && transfer)
            finish_transfer("cancel", true);
        if (starting)
            notify({{"op", "start"}, {"resumed", resumed}});
        notify({{"op", "rights"}});
        return;
    }
    if (!verified)
        return;
    if (kind == "offer" || kind == "accept" || kind == "receipt" || kind == "cancel") {
        exchange_event(j);
        return;
    }
    if (kind == "windows") {
        windows_event(j);
        return;
    }
    if (call == CallState::viewing && kind == "display") {
        screen_count = std::clamp(number(j, "count"), 1, 16);
        auto first = number(j, "first");
        if (first <= 0 || first > last_frame) {
            screen = std::clamp(number(j, "screen"), 0, screen_count - 1);
            if (first > 0)
                last_frame = first - 1;
        }
        notify({{"op", "display"}});
    } else if (host && call == CallState::hosting) {
        if (kind == "seen")
            host->ack(number(j, "frame"));
        else if (kind == "keyframe" && !local_locked)
            host->keyframe();
        else if (kind == "select" && !local_locked) {
            control.reset();
            host->select(number(j, "screen"));
        } else if (controlling && !choosing && !local_locked && !authenticating() && input_event(j) &&
                   number(j, "screen") == host->monitor() && !input_grant.empty() &&
                   str(j, "grant") == input_grant && number(j, "sequence") > input_sequence) {
            // Direct and relayed packets may cross. Release held keys if any event was skipped.
            if (number(j, "sequence") != input_sequence + 1)
                control.reset();
            input_sequence = number(j, "sequence");
            if (!control.apply(j, host->bounds())) {
                control.reset();
                if (!accessible_desktop())
                    desktop_changed();
                else {
                    permission(false);
                    error("input");
                }
            }
        }
    }
}

bool Runtime::may_unlock() const {
    // Temporary permission to operate in this call cannot widen a saved view-only grant.
    auto grant = profile.trusted.find(peer_id);
    return call == CallState::hosting && verified && profile.allow && profile.lock_access && local_locked &&
           trusted_peer && controlling && can_trust() && grant != profile.trusted.end() &&
           flag(*grant, "control") && str(*grant, "key") == peer_key && !authenticating() &&
           workstation_locked() && rdp_enabled();
}

void Runtime::set_lock_access(bool enabled) {
    if (enabled && !rdp_enabled()) {
        error("rdp");
        return;
    }
    profile.lock_access = enabled;
    if (!enabled && authenticating())
        end();
    persist();
    announce();
    rights();
}

void Runtime::unlock() {
    auto channel = remote.load();
    if (call != CallState::viewing || !verified || !locked || !lock_access || !controlling ||
        !can_trust() || authenticating() || !channel)
        return;
    login_request = utf8(random_name()).substr(0, 16);
    login_timeout = Clock::now() + 12s;
    channel->tell({{"kind", "windows"}, {"action", "open"}, {"id", login_request}}, true);
    notify({{"op", "rights"}});
}

void Runtime::stop_login() {
    login_request.clear();
    if (auto active = logon.exchange(nullptr))
        active->stop();
}

void Runtime::bridge_login(const string& id) {
    auto channel = remote.load();
    auto active = std::make_shared<WindowsLogon>(channel, id);
    logon.store(active);
    login_request.clear();
    control.reset();
    if (host)
        host->pause(true);
    notify({{"op", "rights"}});
    tasks.start([this, active, viewer = !as_host] {
        bool opened = active->run(viewer);
        post([this, active, opened] {
            if (logon.load() != active)
                return;
            stop_login();
            if (auto path = remote.load())
                path->tell(
                    {{"kind", "windows"}, {"action", opened ? "close" : "failed"}, {"id", active->id}},
                    true);
            if (as_host)
                desktop_changed();
            notify({{"op", "rights"}});
            if (!opened && !as_host)
                error("rdp");
        });
    });
}

void Runtime::windows_event(const Json& j) {
    auto id = str(j, "id"), action = str(j, "action");
    if (!hex_id(id))
        return;
    auto channel = remote.load();
    if (action == "open" && as_host) {
        if (may_unlock())
            bridge_login(id);
        else if (channel)
            channel->tell({{"kind", "windows"}, {"action", "failed"}, {"id", id}}, true);
    } else if (action == "ready" && !as_host && login_request == id && locked && controlling &&
               can_trust()) {
        bridge_login(id);
    } else if (action == "close" || action == "failed") {
        auto active = logon.load();
        if (id != login_request && (!active || active->id != id))
            return;
        stop_login();
        if (as_host)
            desktop_changed();
        notify({{"op", "rights"}});
        if (action == "failed" && !as_host)
            error("rdp");
    }
}
} // namespace nl::win
