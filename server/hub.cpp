#include "hub.hpp"

namespace nl {
void Hub::update_stun(string address, bool v6) {
    auto& previous = v6 ? stun_address6 : stun_address;
    if (address == previous)
        return;
    previous = std::move(address);
    const Json update{{"op", "stun"}, {"stunAddress", stun_address}, {"stunAddress6", stun_address6}};
    for (const auto& [id, peer] : peers)
        peer->tell(update);
    for (const auto& [id, peer] : guests)
        if (peer->station)
            peer->tell(update);
}

Peer* Hub::online(const string& id) const {
    auto it = peers.find(id);
    if (it != peers.end())
        return it->second.get();
    auto visitor = guests.find(id);
    return visitor == guests.end() ? nullptr : visitor->second.get();
}

bool Hub::current(const Peer& peer) const {
    return online(peer.device.id) == &peer;
}

std::optional<Route> Hub::find_route(const string& host) const {
    auto suffix = ".tunnel." + domain;
    if (!host.ends_with(suffix))
        return {};
    auto it = routes.find(host.substr(0, host.size() - suffix.size()));
    if (it == routes.end() || !website(it->second.protocol) || !online(it->second.device))
        return {};
    return it->second;
}

void Hub::stop(const string& label) {
    auto it = routes.find(label);
    if (it == routes.end())
        return;
    auto id = it->second.id;
    routes.erase(it);
    if (stop_streams)
        stop_streams(id);
}

void Hub::attach(const std::shared_ptr<Peer>& peer, Device d) {
    if (auto previous = online(d.id)) {
        auto keep = peers.at(d.id);
        detach(*previous);
        keep->close();
    }
    peer->device = std::move(d);
    peers[peer->device.id] = peer;
    auto call = pending(peer->device.id);
    bool same_key = call && (peer->device.id == call->host ? call->host_key : call->viewer_key) ==
                                peer->device.public_key;
    bool resumable = same_key && call->suspended && call->deadline > now();
    // An offline peer might have missed an explicit end, revocation, or server restart.
    // State this before sending the first snapshot so it can close any stale viewer at once.
    peer->tell({{"op", "welcome"},
                {"id", peer->device.id},
                {"version", version},
                {"relayAllowed", relay_allowed},
                {"stunServer", stun_endpoint_name()},
                {"stunAddress", stun_address},
                {"stunAddress6", stun_address6},
                {"resume", resumable ? call->sid : ""}});
    if (resumable) {
        peer->call = call;
        peer->tell({{"op", "suspended"}, {"sid", call->sid}});
    } else if (call)
        end(call, same_key ? "timeout" : "revoked");
    presence(peer->device);
}

void Hub::detach(Peer& peer) {
    if (!current(peer))
        return;
    suspend(peer);
    release_station(peer);
    if (peer.guest) {
        guests.erase(peer.device.id);
        return;
    }
    auto device = peer.device;
    for (auto it = routes.begin(); it != routes.end();) {
        auto entry = it++;
        if (entry->second.device == peer.device.id)
            stop(entry->first);
    }
    leave(peer);
    peers.erase(device.id);
    presence(device);
}

void Hub::revoke(const string& id) {
    if (auto c = pending(id))
        end(c, "revoked");
    auto it = peers.find(id);
    if (it == peers.end())
        return;
    auto peer = it->second;
    detach(*peer);
    peer->close();
}

void Hub::sync(const string& user) {
    for (auto it = calls.begin(); it != calls.end();) {
        auto c = (it++)->second;
        if ((c->host_user == user || c->viewer_user == user) &&
            number(db.one("SELECT count(*) AS n FROM devices WHERE id IN (?,?) AND expires>?",
                          {c->host, c->viewer, std::to_string(now())}),
                   "n") != (c->guest ? 1 : 2))
            end(c, "revoked");
    }
    std::vector<string> stale;
    for (const auto& [id, p] : peers) {
        if (p->device.user == user &&
            db.one("SELECT id FROM devices WHERE id=? AND expires>?", {id, std::to_string(now())}).empty())
            stale.push_back(id);
    }
    for (const auto& id : stale)
        revoke(id);
    reconcile_networks();
    refresh(user);
}

// Called for every external connection to a mapped TCP port, so it must stay cheap when flooded.
// Only note the outcome here. The maintenance pass announces it once per check.
void Hub::arrived(const Route& route, bool allowed) {
    auto it = routes.find(route.label);
    if (it == routes.end())
        return;
    auto& r = it->second;
    if (r.id != route.id || r.revision != route.revision || !r.watching(route_clock()))
        return;
    r.arrival = allowed ? Arrival::allowed : Arrival::rejected;
}

void Hub::expire() {
    relays.expire();
    expire_assistance();
    auto t = route_clock();
    std::vector<string> changed;
    for (auto& [name, r] : routes) {
        bool update = r.unannounced && !r.watching(t);
        if (update)
            r.unannounced = false;
        if (r.requested > r.checked && r.requested + 50 <= t) {
            r.checked = t;
            r.status = 0;
            r.health = "timeout";
        } else if (r.checked && r.checked + 300 <= t && r.requested <= r.checked) {
            r.checked = r.requested = r.watch_until = 0;
            r.arrival = Arrival::none;
            r.health.clear();
        } else if (!update)
            continue;
        if (auto p = online(r.device);
            p && std::find(changed.begin(), changed.end(), p->device.user) == changed.end())
            changed.push_back(p->device.user);
    }
    for (auto& user : changed)
        refresh(user);
    t = now();
    std::vector<string> stale;
    for (const auto& [id, p] : peers) {
        if (t - p->last_seen > 35 || p->device.expires <= t)
            stale.push_back(id);
        else
            db.extend(p->device);
    }
    for (auto& id : stale) {
        auto peer = peers.at(id);
        if (peer->device.expires <= t)
            revoke(id);
        else {
            detach(*peer);
            peer->close();
        }
    }
    for (auto it = calls.begin(); it != calls.end();) {
        auto c = (it++)->second;
        if ((!c->live || c->suspended) && c->deadline <= t)
            end(c, "timeout");
    }
}

Json Hub::state(const Peer& peer) {
    const auto& d = peer.device;
    auto list = db.rows("SELECT d.id,d.name,COALESCE(n.note,'') AS note FROM devices d "
                        "LEFT JOIN device_notes n ON n.device=d.id "
                        "WHERE d.user=? AND d.web=0 ORDER BY d.rowid", {d.user});
    for (auto& device : list) {
        auto p = online(str(device, "id"));
        device["online"] = p != nullptr;
        device["allow"] = p && p->allow;
        device["busy"] = p && p->call;
        device["locked"] = p && p->locked;
        device["desktop"] = p ? p->desktop : "";
        device["lockState"] = p ? p->lock_state : "off";
        if (p && p->ready) {
            device["network"] = p->network;
            device["ip"] = format_ip(p->ip);
        }
    }
    auto groups = networks(d.user);
    auto tunnels = shares(d.user);
    return {{"op", "state"},
            {"user", d.user},
            {"me", d.id},
            {"admin", d.admin},
            {"relayAllowed", relay_allowed},
            {"domain", domain},
            {"devices", std::move(list)},
            {"networks", std::move(groups)},
            {"tunnels", std::move(tunnels)}};
}

void Hub::refresh(const string& user) {
    Json snapshot;
    for (const auto& [id, p] : peers) {
        if (p->device.user != user)
            continue;
        if (snapshot.is_null())
            snapshot = state(*p);
        snapshot["me"] = id;
        p->tell(snapshot);
    }
}

void Hub::message(Peer& p, string data, bool binary) {
    if (!current(p) || (p.guest && !p.station && !p.call))
        return; // A crossing ping must not preempt the final "ended" write.
    p.last_seen = now();
    if (binary) {
        if (p.guest && (!p.call || !data.starts_with('R')))
            return;
        if (!signal_packet(data))
            return;
        if (data.front() == 'R') {
            auto c = p.call;
            if (!c || !c->live || c->suspended || data.compare(1, sid_size, c->sid) != 0)
                return;
            auto target = online(p.device.id == c->host ? c->viewer : c->host);
            if (target && target->call == c)
                target->send(std::move(data), true);
        } else if (p.ready) {
            auto sid = data.substr(1, sid_size);
            auto it = p.links.find(sid);
            if (it == p.links.end() || !it->second.ready)
                return;
            auto target = online(it->second.device);
            if (target && target->ready && target->network == p.network && target->links.contains(sid))
                target->send(std::move(data), true);
        }
        return;
    }
    auto j = parse(data);
    if (p.guest) {
        const auto op = str(j, "op");
        const bool shared = op == "ping" || op == "end" || op == "path" || op == "relay";
        const bool host = p.station && (op == "allow" || op == "answer" || op == "challenge" ||
                                        op == "permission");
        if (!shared && !host && (p.station || op != "prove")) {
            p.close();
            return;
        }
    }
    try {
        action(p, j);
    } catch (const Rejected& e) {
        auto op = str(j, "op"), id = str(j, "id");
        if (op.size() > 40 || op.find_first_not_of("abcdefghijklmnopqrstuvwxyz_") != string::npos)
            op.clear();
        p.tell({{"op", "error"}, {"code", e.what()}, {"action", op}, {"id", hex_id(id) ? id : ""}});
    }
}

void Hub::action(Peer& p, const Json& j) {
    auto op = str(j, "op"), id = str(j, "id");
    const auto& d = p.device;
    if (op == "ping") {
        p.tell({{"op", "pong"}});
        return;
    }
    if (op == "relay") {
        relay(p, j);
        return;
    }
    if (op == "relay_policy") {
        require(d.admin, "forbidden");
        require(j.contains("enabled") && j["enabled"].is_boolean());
        const bool enabled = flag(j, "enabled");
        if (enabled != relay_allowed) {
            db.rows("INSERT OR REPLACE INTO relay_policy(id,enabled) VALUES(1,?)", {enabled ? "1" : "0"});
            relay_allowed = enabled;
            if (!enabled)
                relays.stop_all();
            for (const auto& [device, peer] : peers)
                peer->tell({{"op", "relay_policy"}, {"enabled", enabled}});
            for (const auto& [device, peer] : guests)
                if (peer->station || peer->call)
                    peer->tell({{"op", "relay_policy"}, {"enabled", enabled}});
        } else
            p.tell({{"op", "relay_policy"}, {"enabled", enabled}});
        return;
    }
    if (op == "logout") {
        db.logout(d.id);
        revoke(d.id);
        return;
    }
    if (op == "device_note") {
        require(hex_id(id) && j.contains("note") && j["note"].is_string());
        auto note = str(j, "note");
        require(device_note(note));
        require(!db.one("SELECT id FROM devices WHERE user=? AND id=? AND web=0", {d.user, id}).empty(),
                "missing");
        if (note.empty())
            db.rows("DELETE FROM device_notes WHERE device=?", {id});
        else
            db.rows("INSERT INTO device_notes(device,note) VALUES(?,?) "
                    "ON CONFLICT(device) DO UPDATE SET note=excluded.note", {id, note});
    } else if (op == "revoke") {
        require(!db.one("SELECT id FROM devices WHERE user=? AND id=? AND web=0", {d.user, id}).empty(),
                "missing");
        auto watchers = observers(id);
        db.rows("DELETE FROM devices WHERE user=? AND id=?", {d.user, id});
        revoke(id);
        reconcile_networks();
        for (const auto& row : watchers)
            if (auto account = str(row, "user"); account != d.user)
                refresh(account);
    } else if (op == "allow" || op == "ask" || op == "answer" || op == "end" || op == "resume" ||
               op == "permission" || op == "assist" || op == "history" || op == "path" ||
               op == "challenge" || op == "prove") {
        remote(p, j, op);
        return;
    } else if (op == "publish" || op == "unpublish" || op == "pause_route" || op == "enable" ||
               op == "check_route" || op == "route_health") {
        sharing(p, j, op);
        return;
    } else {
        network_action(p, j, op);
        return;
    }
    refresh(d.user);
}
} // namespace nl
