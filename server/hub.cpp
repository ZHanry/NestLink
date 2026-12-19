#include "hub.hpp"

namespace nl {
Peer* Hub::online(const string& id) const {
    auto it = peers.find(id);
    return it == peers.end() ? nullptr : it->second.get();
}

bool Hub::current(const Peer& peer) const {
    return online(peer.device.id) == &peer;
}

std::optional<Route> Hub::find_route(const string& host) const {
    auto suffix = ".tunnel." + domain;
    if (!host.ends_with(suffix))
        return {};
    auto it = routes.find(host.substr(0, host.size() - suffix.size()));
    if (it == routes.end() || !online(it->second.device))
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

void Hub::leave(Peer& peer) {
    peer.ready = false;
    peer.network = 0;
    peer.ip = {};
}

void Hub::end(Peer& peer, const string& reason) {
    auto call = peer.call;
    if (!call)
        return;
    for (auto& id : {call->viewer, call->host}) {
        auto p = online(id);
        if (p && p->call == call) {
            p->call.reset();
            p->tell({{"op", "ended"}, {"sid", call->sid}, {"reason", reason}});
        }
    }
}

void Hub::attach(const std::shared_ptr<Peer>& peer, Device d) {
    if (online(d.id))
        revoke(d.id);
    peer->device = std::move(d);
    peers[peer->device.id] = peer;
    peer->tell({{"op", "welcome"}, {"id", peer->device.id}, {"version", version}});
    refresh(peer->device.user);
}

void Hub::detach(Peer& peer) {
    if (!current(peer))
        return;
    end(peer, "disconnect");
    auto user = peer.device.user;
    for (auto it = routes.begin(); it != routes.end();) {
        auto entry = it++;
        if (entry->second.device == peer.device.id)
            stop(entry->first);
    }
    peers.erase(peer.device.id);
    refresh(user);
}

void Hub::revoke(const string& id) {
    auto it = peers.find(id);
    if (it == peers.end())
        return;
    auto peer = it->second;
    detach(*peer);
    peer->close();
}

void Hub::sync(const string& user) {
    std::vector<string> stale;
    for (const auto& [id, p] : peers) {
        if (p->device.user == user && db.one("SELECT id FROM devices WHERE id=?", {id}).empty())
            stale.push_back(id);
    }
    for (const auto& id : stale)
        revoke(id);
    refresh(user);
}

void Hub::expire() {
    auto t = now();
    std::vector<string> stale;
    for (const auto& [id, p] : peers) {
        if (t - p->last_seen > 35 || p->device.expires <= t)
            stale.push_back(id);
        else {
            db.extend(p->device);
            if (p->call && p->call->deadline <= t) {
                end(*p, "timeout");
                refresh(p->device.user);
            }
        }
    }
    for (auto& id : stale)
        revoke(id);
}

Json Hub::state(const Peer& peer) {
    const auto& d = peer.device;
    auto list = db.rows("SELECT id,name FROM devices WHERE user=? AND web=0 ORDER BY rowid", {d.user});
    for (auto& device : list) {
        auto p = online(str(device, "id"));
        device["online"] = p != nullptr;
        device["allow"] = p && p->allow;
        device["busy"] = p && p->call;
        if (p && p->ready) {
            device["network"] = p->network;
            device["ip"] = format_ip(p->ip);
        }
    }
    auto groups = db.rows("SELECT id,name FROM networks WHERE user=? ORDER BY id", {d.user});
    auto tunnels = db.rows(R"(SELECT routes.id AS id,device,label,port FROM routes JOIN devices
        ON devices.id=routes.device WHERE devices.user=? ORDER BY label)",
                           {d.user});
    for (auto& item : tunnels)
        item["active"] = routes.contains(str(item, "label"));
    return {{"op", "state"},
            {"user", d.user},
            {"me", d.id},
            {"admin", d.admin},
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
    if (!current(p))
        return;
    p.last_seen = now();
    if (binary) {
        if (data.empty())
            return;
        if (data.front() == 'F' && data.size() > 1 + sid_size && data.size() <= max_frame) {
            auto c = p.call;
            if (!c || !c->live || c->host != p.device.id || c->awaiting_frame_ack ||
                data.compare(1, sid_size, c->sid) != 0)
                return;
            if (auto target = online(c->viewer); target && target->call == c) {
                c->awaiting_frame_ack = true;
                target->send(std::move(data), true);
            }
        } else if (data.front() == 'P' && p.ready) {
            IP dst{};
            if (!packet(string_view(data).substr(1), p.ip, true, &dst))
                return;
            for (auto& [id, target] : peers) {
                if (target->ready && target->network == p.network && target->ip == dst &&
                    p.device.user == target->device.user) {
                    target->send(std::move(data), true);
                    return;
                }
            }
        }
        return;
    }
    auto j = parse(data);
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
    if (op == "logout") {
        db.rows("DELETE FROM devices WHERE id=?", {d.id});
        revoke(d.id);
        return;
    }
    if (op == "revoke") {
        require(!db.one("SELECT id FROM devices WHERE user=? AND id=? AND web=0", {d.user, id}).empty(),
                "missing");
        db.rows("DELETE FROM devices WHERE user=? AND id=?", {d.user, id});
        revoke(id);
    } else if (op == "allow") {
        require(!d.web);
        p.allow = flag(j, "enabled");
        if (!p.allow && p.call && p.call->host == d.id)
            end(p, "disabled");
    } else if (op == "ask") {
        auto host = online(id);
        require(host && host != &p && host->device.user == d.user && !host->device.web, "offline");
        require(host->allow, "disabled");
        require(!host->call && !p.call, "busy");
        auto c = std::make_shared<Call>(Call{random_hex(), id, d.id, now() + 35});
        host->call = p.call = c;
        host->tell({{"op", "invite"}, {"sid", c->sid}, {"name", d.name}, {"web", d.web}});
        p.tell({{"op", "waiting"}, {"sid", c->sid}, {"name", host->device.name}});
    } else if (op == "answer" || op == "end" || op == "input" || op == "seen") {
        auto c = p.call;
        if (!c || c->sid != str(j, "sid"))
            return;
        if (op == "end")
            end(p, "closed");
        else if (op == "answer") {
            require(c->host == d.id && !c->live);
            if (!flag(j, "accept") || !p.allow || c->deadline <= now())
                end(p, "denied");
            else {
                auto viewer = online(c->viewer);
                require(viewer && viewer->call == c, "offline");
                c->live = true;
                c->deadline = now() + 30;
                viewer->tell({{"op", "start"}, {"sid", c->sid}, {"role", "viewer"}, {"name", d.name}});
                p.tell({{"op", "start"}, {"sid", c->sid}, {"role", "host"}, {"name", viewer->device.name}});
            }
        } else {
            if (!c->live || d.id != c->viewer)
                return;
            auto host = online(c->host);
            if (!host || host->call != c)
                return;
            if (op == "seen") {
                if (!c->awaiting_frame_ack)
                    return;
                c->awaiting_frame_ack = false;
                c->deadline = now() + 30;
                host->tell({{"op", "seen"}, {"sid", c->sid}});
            } else if (input_event(j) && j.dump().size() <= 512)
                host->tell(j);
            return;
        }
    } else if (op == "unpublish") {
        auto row = db.one(
            "SELECT label FROM routes JOIN devices ON device=devices.id WHERE user=? AND routes.id=?",
            {d.user, id});
        require(!row.empty(), "missing");
        db.rows("DELETE FROM routes WHERE id=?", {id});
        stop(str(row, "label"));
    } else if (op == "delete_network") {
        auto net = number(j, "network");
        auto result = db.one("DELETE FROM networks WHERE id=? AND user=? RETURNING id",
                             {std::to_string(net), d.user});
        require(!result.empty(), "missing");
        for (auto& [key, peer] : peers)
            if (peer->network == net && peer->device.user == d.user) {
                leave(*peer);
                peer->tell({{"op", "left"}});
            }
    } else {
        require(!d.web, "forbidden");
        if (op == "publish") {
            auto label_name = str(j, "label");
            int port_number = number(j, "port");
            require(label(label_name) && port(port_number));
            auto count =
                db.one("SELECT COUNT(*) AS n FROM routes JOIN devices ON device=devices.id WHERE user=?",
                       {d.user});
            require(number(count, "n") < static_cast<int>(max_tunnels), "tunnel_limit");
            string route_id = random_hex();
            db.rows("INSERT INTO routes VALUES(?,?,?,?)",
                    {label_name, d.id, std::to_string(port_number), route_id});
            // The desktop must explicitly match the saved local target before accepting any streams.
            p.tell({{"op", "published"}, {"id", route_id}, {"label", label_name}, {"port", port_number}});
        } else if (op == "enable") {
            auto row = db.one("SELECT label,port FROM routes WHERE device=? AND id=?", {d.id, id});
            require(!row.empty() && number(row, "port") == number(j, "port") &&
                        str(row, "label") == str(j, "label"),
                    "missing");
            auto name = str(row, "label");
            routes[name] = {name, id, d.id, number(row, "port")};
        } else if (op == "create" || op == "join") {
            auto net = number(j, "network");
            if (op == "create") {
                auto name = str(j, "name");
                require(display_name(name));
                auto count = db.one("SELECT COUNT(*) AS n FROM networks WHERE user=?", {d.user});
                require(number(count, "n") < static_cast<int>(max_networks), "network_limit");
                net = number(
                    db.one("INSERT INTO networks(user,name) VALUES(?,?) RETURNING id", {d.user, name}),
                    "id");
            }
            require(net > 0 && !db.one("SELECT id FROM networks WHERE user=? AND id=?",
                                       {d.user, std::to_string(net)})
                                    .empty(),
                    "missing");
            auto ip = db.address(net, d.id);
            p.ready = false;
            p.network = net;
            p.ip = ip;
            p.tell({{"op", "assigned"}, {"network", net}, {"ip", format_ip(ip)}});
        } else if (op == "ready") {
            require(p.network && number(j, "network") == p.network && str(j, "ip") == format_ip(p.ip));
            p.ready = true;
        } else if (op == "leave") {
            leave(p);
        } else
            throw Rejected("invalid");
    }
    refresh(d.user);
}
} // namespace nl
