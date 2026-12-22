#include "hub.hpp"

namespace nl {
Json Hub::shares(const string& user) const {
    auto list = db.rows(R"(SELECT routes.id AS id,device,label,port,protocol,paused,revision,
                          length(source)>0 AS restricted FROM routes
                          JOIN devices ON devices.id=routes.device
                          WHERE devices.user=? ORDER BY label)",
                        {user});
    const auto t = route_clock();
    for (auto& item : list) {
        auto name = str(item, "label");
        auto it = routes.find(name);
        item["paused"] = number(item, "paused") == 1;
        item["restricted"] = number(item, "restricted") == 1;
        item["active"] = it != routes.end();
        if (!website(str(item, "protocol")))
            item["outside"] = decimal(string_view(name).substr(4));
        if (it == routes.end())
            continue;
        auto& r = it->second;
        const bool pending = r.requested > r.checked, fresh = r.checked && r.checked + 300 > t;
        if (fresh) {
            item["health"] = r.health;
            item["checked"] = r.checked;
            item["status"] = r.status;
        }
        if (pending && r.requested + 50 > t)
            item["health"] = "checking";
        // Reported beside the desktop's local probe, never merged into it.
        if (r.watch_until && (pending || fresh))
            item["ingress"] = string(r.ingress(t));
    }
    return list;
}

void Hub::sharing(Peer& peer, const Json& j, const string& op) {
    auto id = str(j, "id");
    const auto& d = peer.device;
    if (op == "publish") {
        require(!d.web, "forbidden");
        auto protocol = str(j, "protocol"), name = str(j, "label"), source = str(j, "source");
        int local = number(j, "port");
        bool open = flag(j, "public");
        require(!j.contains("guard") && !j.contains("access") && !j.contains("protected"), "protection");
        require(port(local) && (website(protocol) || protocol == "tcp" || protocol == "udp"));
        if (website(protocol)) {
            require(label(name));
            require(open && source.empty(), "protection");
        } else {
            auto outside = number(j, "outside");
            require(mapping_port(outside));
            name = protocol + ":" + std::to_string(outside);
            require(open ? source.empty() : source_address(source), "protection");
        }
        bool editing = !id.empty();
        string old;
        if (editing) {
            auto row = db.one("SELECT label,revision FROM routes WHERE id=? AND device=?", {id, d.id});
            require(!row.empty() && str(row, "revision") == str(j, "revision"), "missing");
            old = str(row, "label");
        } else {
            auto count =
                db.one("SELECT COUNT(*) AS n FROM routes JOIN devices ON device=devices.id WHERE user=?",
                       {d.user});
            require(number(count, "n") < static_cast<int>(max_tunnels), "tunnel_limit");
            id = random_hex();
        }
        auto revision = random_hex();
        if (editing) {
            db.rows("UPDATE routes SET label=?,port=?,protocol=?,source=?,revision=? WHERE id=?",
                    {name, std::to_string(local), protocol, source, revision, id});
            stop(old);
        } else {
            db.rows(
                "INSERT INTO routes(id,label,device,port,protocol,source,revision) VALUES(?,?,?,?,?,?,?)",
                {id, name, d.id, std::to_string(local), protocol, source, revision});
        }
        peer.tell({{"op", "published"},
                   {"id", id},
                   {"label", name},
                   {"port", local},
                   {"protocol", protocol},
                   {"revision", revision}});
    } else {
        auto row = db.one(R"(SELECT label,device,port,protocol,source,paused,revision FROM routes
            JOIN devices ON device=devices.id
            WHERE user=? AND routes.id=?)",
                          {d.user, id});
        require(!row.empty(), "missing");
        auto name = str(row, "label"), revision = str(row, "revision"), device = str(row, "device");
        if (op == "unpublish") {
            db.rows("DELETE FROM routes WHERE id=?", {id});
            stop(name);
        } else if (op == "pause_route") {
            require(j.contains("paused") && j["paused"].is_boolean() && str(j, "revision") == revision);
            bool pause = flag(j, "paused");
            db.rows("UPDATE routes SET paused=? WHERE id=?", {pause ? "1" : "0", id});
            if (pause)
                stop(name);
        } else if (op == "enable") {
            // Activation is a separate, local acknowledgement of an exact saved target.
            require(device == d.id && !d.web && !number(row, "paused") && str(j, "revision") == revision &&
                        str(j, "protocol") == str(row, "protocol") &&
                        number(j, "port") == number(row, "port") && str(j, "label") == name,
                    "missing");
            if (routes.contains(name))
                return;
            Route r{name,     id, device, number(row, "port"), str(row, "protocol"), str(row, "source"),
                    revision, {}};
            if (!website(r.protocol) && (!start_mapping || !start_mapping(r))) {
                db.rows("UPDATE routes SET paused=1 WHERE id=?", {id});
                refresh(d.user);
                throw Rejected("bind");
            }
            routes.emplace(name, std::move(r));
        } else {
            auto it = routes.find(name);
            require(it != routes.end(), "offline");
            auto& r = it->second;
            if (op == "check_route") {
                auto target = online(device);
                require(target, "offline");
                const auto t = route_clock();
                require(r.requested + 5 <= t && (r.requested <= r.checked || r.requested + 50 <= t) &&
                            !r.watching(t),
                        "limit");
                r.requested = t;
                if (r.protocol == "tcp") {
                    // The desktop can only probe its own side. A host or cloud firewall in front of
                    // this server shows up solely as the absence of real visitors.
                    r.watch_until = t + 15;
                    r.arrival = Arrival::none;
                    r.unannounced = true;
                }
                target->tell({{"op", "check_route"}, {"id", id}, {"revision", revision}});
            } else {
                require(device == d.id && str(j, "revision") == revision && r.requested > r.checked);
                auto health = str(j, "health");
                require(health == "http" || health == "connected" || health == "unreachable" ||
                        health == "refused" || health == "local_timeout" || health == "dns" ||
                        health == "certificate" || health == "gateway" || health == "timeout" ||
                        health == "udp");
                r.status = std::clamp(number(j, "status", 0), 0, 599);
                r.health = health;
                r.checked = route_clock();
            }
        }
    }
    refresh(d.user);
}
} // namespace nl
