
#include "hub.hpp"
#include <iostream>

namespace nl {
namespace {
// Never print peer-provided text, SDP, names, addresses, tokens or session IDs.
// These are client observations, not proof of delivery or authorization.
void report_path(Call& call, const Device& device, const Json& message) {
    bool host = device.id == call.host;
    auto& previous = host ? call.host_path : call.viewer_path;
    auto stage = str(message, "stage");
    int round = number(message, "round");
    if (!call.live || call.suspended || previous.count >= 12 || round < 0 || round > 9999 ||
        (stage != "direct" && stage != "retry" && stage != "failed" && stage != "disabled" &&
         stage != "relaying" && stage != "relay") ||
        (previous.stage == stage && previous.round == round))
        return;
    previous = {previous.count + 1, stage, round};
    const auto reason = str(message, "reason");
    const char* failure = "none";
    for (auto name : {"ice", "sdp", "candidate", "channel", "heartbeat", "stalled", "queue", "send", "ack",
                      "network", "unsupported", "pair", "interface", "family", "timeout", "signaling"})
        if (stage != "direct" && stage != "relay" && reason == name)
            failure = name;
    auto count = [&](const char* key) { return std::clamp(number(message, key, 0), 0, 144); };
    std::clog << "NestLink path call=" << call.serial << " side="
              << (host         ? "host"
                  : device.web ? "browser"
                               : "viewer")
              << " round=" << round << " stage=" << stage << " reason=" << failure
              << " mapped=" << flag(message, "mapped") << " generated=" << count("generated")
              << " received=" << count("received") << " added=" << count("added")
              << " paired=" << flag(message, "paired") << " open=" << flag(message, "open");
    if (int family = number(message, "family"); stage == "direct" && (family == 4 || family == 6))
        std::clog << " family=" << family;
    if (auto paths = message.find("paths");
        paths != message.end() && paths->is_array() && paths->size() <= 3) {
        for (const auto& path : *paths) {
            int slot = number(path, "slot");
            if (slot < 0 || slot > 2)
                continue;
            auto value = [&](const char* key, int limit = 48) {
                int n = number(path, key);
                return n >= 0 && n <= limit ? n : -1;
            };
            int family = value("family", 6);
            std::clog << " [path=" << slot << " bind=" << (family == 4 || family == 6 ? family : 0)
                      << " local4=" << value("local4") << " local6=" << value("local6")
                      << " global6=" << value("global6") << " remote4=" << value("remote4")
                      << " remote6=" << value("remote6") << " skipped=" << value("skipped")
                      << " added=" << value("added") << " bound=" << flag(path, "bound")
                      << " mapped=" << flag(path, "mapped") << " checks=" << value("checks", 4096)
                      << " requests=" << value("requests", 4096)
                      << " responses=" << value("responses", 4096)
                      << " succeeded=" << value("succeeded", 4096) << " paired=" << flag(path, "paired")
                      << " open=" << flag(path, "open") << " selected=" << flag(path, "selected")
                      << " aligned=" << flag(path, "aligned");
            if (!device.web) {
                for (auto key : {"sent", "toMapped", "datagrams", "otherPort", "unknown", "rejected",
                                 "denied", "unreachable"})
                    std::clog << " " << key << "=" << value(key, 4096);
                std::clog << " firstMs=" << value("firstMs", 60000) << " lastMs=" << value("lastMs", 60000)
                          << " sameExit=" << value("sameExit", 1) << " nearby=" << flag(path, "nearby")
                          << " pinned=" << flag(path, "pinned")
                          << " socketMatch=" << value("socketMatch", 1)
                          << " afterPeer=" << value("afterPeer", 1)
                          << " checkFromStun=" << flag(path, "checkFromStun");
            }
            std::clog << "]";
        }
    }
    std::clog << std::endl;
}
} // namespace

std::shared_ptr<Call> Hub::pending(const string& device) const {
    for (const auto& [sid, c] : calls)
        if (c->host == device || c->viewer == device)
            return c;
    return {};
}

void Hub::end(std::shared_ptr<Call> c, const string& reason) {
    if (!c || !calls.erase(c->sid))
        return;
    c->reset_relay();
    db.rows("UPDATE access_log SET ended=?,reason=? WHERE sid=? AND ended IS NULL",
            {std::to_string(now()), reason, c->sid});
    for (auto& id : {c->viewer, c->host}) {
        if (auto p = online(id); p && p->call == c) {
            p->call.reset();
            p->tell({{"op", "ended"}, {"sid", c->sid}, {"reason", reason}});
        }
    }
    refresh(c->host_user);
    if (c->host_user != c->viewer_user)
        refresh(c->viewer_user);
}

void Hub::suspend(Peer& p) {
    auto c = p.call;
    if (!c)
        return;
    if (!c->live || c->files_only) {
        end(c, "disconnect");
        return;
    }
    p.call.reset();
    if (!c->suspended) {
        c->reset_relay();
        c->suspended = true;
        c->deadline = now() + 90;
        c->host_nonce.clear();
        c->viewer_nonce.clear();
        auto other = online(c->host == p.device.id ? c->viewer : c->host);
        if (other && other->call == c)
            other->tell({{"op", "suspended"}, {"sid", c->sid}});
    } else {
        (c->host == p.device.id ? c->host_nonce : c->viewer_nonce).clear();
    }
}

void Hub::start(Call& c) {
    auto host = online(c.host), viewer = online(c.viewer);
    require(host && viewer && host->call.get() == &c && viewer->call.get() == &c && host->allow &&
                c.deadline > now(),
            "offline");
    require(hex_id(c.host_nonce, 32) && hex_id(c.viewer_nonce, 32), "identity");
    if (!c.live)
        db.rows("UPDATE access_log SET accepted=?,control=?,reason='connected' WHERE sid=?",
                {std::to_string(now()), c.control ? "1" : "0", c.sid});
    c.live = true;
    c.suspended = false;
    c.reset_relay();
    if (start_relay && host->relay_capable && viewer->relay_capable)
        c.relay_epoch = random_hex();
    Json msg = {{"op", "start"},
                {"sid", c.sid},
                {"hostNonce", c.host_nonce},
                {"viewerNonce", c.viewer_nonce},
                {"control", c.control},
                {"filesOnly", c.files_only},
                {"temporary", c.temporary}};
    if (!c.relay_epoch.empty())
        msg["relayEpoch"] = c.relay_epoch;
    // The host installs its keys first. The viewer initiates the encrypted proof of possession.
    for (auto p : {host, viewer}) {
        const auto& other = p == host ? viewer->device : host->device;
        msg.update({{"role", p == host ? "host" : "viewer"},
                    {"id", other.id},
                    {"name", other.name},
                    {"user", other.user},
                    {"web", other.web},
                    {"publicKey", other.public_key}});
        p->tell(msg);
    }
}

void Hub::remote(Peer& p, const Json& j, const string& op) {
    const auto& d = p.device;
    if (op == "history") {
        auto before = std::to_string(std::max(0, number(j, "before", 0)));
        auto history = db.rows(R"(SELECT rowid AS cursor,host_user,viewer_user,host,viewer,host_name,
            viewer_name,web,temporary,files_only,requested,accepted,ended,control,reason FROM access_log
            WHERE (host_user=? OR viewer_user=?) AND (?='0' OR rowid<?)
            ORDER BY rowid DESC LIMIT 40)",
                               {d.user, d.user, before, before});
        p.tell({{"op", "history"}, {"entries", std::move(history)}});
        return;
    }
    if (op == "allow") {
        require(!d.web, "forbidden");
        auto previous = p.locked ? p.lock_state : "";
        p.allow = flag(j, "enabled");
        p.locked = flag(j, "locked");
        p.desktop = str(j, "desktop");
        if (!p.locked || (p.desktop != "secure" && p.desktop != "display" && p.desktop != "offline" &&
                          p.desktop != "locked"))
            p.desktop.clear();
        auto lock = str(j, "lockState");
        if (lock != "ready" && lock != "service" && lock != "authorization" && lock != "system")
            lock = "off";
        p.lock_state = p.allow ? lock : "off";
        if (p.locked && p.allow && p.lock_state != previous && p.lock_report <= now()) {
            p.lock_report = now() + 5;
            std::clog << "NestLink console desktop=" << (p.desktop.empty() ? "unknown" : p.desktop)
                      << " status=" << p.lock_state << std::endl;
        }
        if (p.locked && p.call && p.call->files_only)
            end(p.call, "locked");
        if (!p.allow) {
            p.assistance.clear();
            if (p.call && p.call->host == d.id)
                end(p.call, "disabled");
        }
        refresh(d.user);
        return;
    }
    if (op == "assist") {
        require(!d.web && p.allow, "disabled");
        auto code = flag(j, "enabled") ? random_hex(6) : "";
        p.assistance = code.empty() ? "" : digest(code);
        p.assist_until = code.empty() ? 0 : now() + 300;
        p.tell({{"op", "assist"}, {"code", code}, {"expires", p.assist_until}});
        return;
    }
    if (op == "ask") {
        auto id = str(j, "id"), code = str(j, "code");
        bool temporary = !code.empty();
        const bool files_only = flag(j, "filesOnly");
        require(!files_only || (!temporary && !p.locked), "forbidden");
        require(!p.call, "busy");
        require(hex_id(str(j, "nonce"), 32), "identity");
        Peer* host = nullptr;
        if (temporary) {
            require(hex_id(code, 12), "assist");
            auto hash = digest(code);
            for (const auto& [key, item] : peers)
                if (item->assist_until > now() && equal(item->assistance, hash)) {
                    host = item.get();
                    break;
                }
            require(host && host != &p, "assist");
        } else {
            host = online(id);
            require(host && host != &p && host->device.user == d.user && !host->device.web, "offline");
        }
        const auto& target = host->device;
        require(host->allow, "disabled");
        require(!host->call, "busy");
        if (host->locked) {
            require(!temporary && !files_only, "locked");
            require(host->desktop != "offline", "offline");
            require(host->desktop == "locked" && host->lock_state != "system", "lock_system");
            require(host->lock_state != "service", "lock_service");
            require(host->lock_state != "authorization", "lock_authorization");
            require(host->lock_state == "ready", "lock_off");
        }
        auto c = std::make_shared<Call>();
        c->sid = random_hex();
        c->serial = ++call_count;
        c->host = target.id;
        c->viewer = d.id;
        c->host_user = target.user;
        c->viewer_user = d.user;
        c->host_key = target.public_key;
        c->viewer_key = d.public_key;
        c->viewer_nonce = str(j, "nonce");
        c->temporary = temporary;
        c->files_only = files_only;
        c->deadline = now() + 35;
        db.rows(R"(INSERT INTO access_log(sid,host_user,viewer_user,host,viewer,host_name,viewer_name,web,
                 temporary,files_only,requested) VALUES(?,?,?,?,?,?,?,?,?,?,?))",
                {c->sid, target.user, d.user, target.id, d.id, target.name, d.name, d.web ? "1" : "0",
                 temporary ? "1" : "0", files_only ? "1" : "0", std::to_string(now())});
        if (temporary) {
            host->assistance.clear();
            host->tell({{"op", "assist"}, {"code", ""}, {"expires", 0}});
        }
        calls[c->sid] = p.call = host->call = c;
        host->tell({{"op", "invite"},
                    {"sid", c->sid},
                    {"name", d.name},
                    {"id", d.id},
                    {"user", d.user},
                    {"web", d.web},
                    {"filesOnly", files_only},
                    {"temporary", temporary},
                    {"publicKey", d.public_key},
                    {"nonce", c->viewer_nonce}});
        p.tell({{"op", "waiting"},
                {"sid", c->sid},
                {"id", target.id},
                {"name", target.name},
                {"user", target.user},
                {"publicKey", target.public_key},
                {"filesOnly", files_only},
                {"temporary", temporary}});
        refresh(target.user);
        if (d.user != target.user)
            refresh(d.user);
        return;
    }
    auto c = p.call;
    if (!c || c->sid != str(j, "sid"))
        return;
    const auto update_control = [&] {
        const bool enabled = flag(j, "control");
        // Fail closed if writing the audit row fails. A later retry must
        // update that row even when the in-memory permission is unchanged.
        c->control = false;
        db.rows("UPDATE access_log SET control=? WHERE sid=?", {enabled ? "1" : "0", c->sid});
        c->control = enabled;
    };
    if (op == "request_relay") {
        const int round = number(j, "round");
        if (!start_relay || !c->live || c->suspended || c->relay_epoch.empty() ||
            c->relay_epoch != str(j, "epoch") || round < direct_attempts || c->close_relay)
            return;
        auto& side = d.id == c->host ? c->host_relay : c->viewer_relay;
        if (round <= side)
            return;
        side = round;
        // 同一轮的两端均确认直连失败，才分配一次性中继凭证。
        if (c->host_relay == c->viewer_relay && !start_relay(c, round))
            end(c, "relay_busy");
        return;
    }
    if (op == "path")
        report_path(*c, d, j);
    else if (op == "end") {
        // A final data-channel message could race teardown. Only the
        // relevant endpoint can report its own fixed media error.
        const auto reason = str(j, "reason");
        const bool media = c->live && !c->suspended &&
                           (d.id == c->host ? reason == "hevc_encoder" : reason == "hevc_decoder");
        end(c, media ? reason : "closed");
    } else if (op == "answer") {
        require(c->host == d.id && !c->live, "forbidden");
        if (!flag(j, "accept") || !p.allow || c->deadline <= now() ||
            c->files_only != flag(j, "filesOnly") || (c->files_only && p.locked))
            end(c, "denied");
        else {
            c->control = !c->files_only && flag(j, "control");
            c->host_nonce = str(j, "nonce");
            start(*c);
        }
    } else if (op == "permission") {
        require(c->live && !c->files_only && c->host == d.id, "forbidden");
        update_control();
    } else if (op == "resume") {
        if (!c->live || !c->suspended)
            return;
        require(hex_id(str(j, "nonce"), 32), "invalid");
        if (c->deadline <= now() || (d.id == c->host && !p.allow)) {
            end(c, "timeout");
            return;
        }
        if (d.id == c->host) {
            c->host_nonce = str(j, "nonce");
            // The host may have revoked input locally while the signaling
            // connection was down. Preserve the original acceptance time.
            update_control();
        } else
            c->viewer_nonce = str(j, "nonce");
        if (!c->host_nonce.empty() && !c->viewer_nonce.empty())
            start(*c);
    }
}
} // namespace nl
