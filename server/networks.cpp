#include "hub.hpp"
#include <set>

namespace nl {
namespace {
Json participants(Store& db, int network) {
    auto n = std::to_string(network);
    return db.rows("SELECT user FROM networks WHERE id=? UNION SELECT guest FROM services WHERE network=?",
                   {n, n});
}

bool has_access(Store& db, int network, const string& user) {
    auto n = std::to_string(network);
    return !db.one("SELECT 1 FROM networks WHERE id=? AND (user=? OR EXISTS "
                   "(SELECT 1 FROM services WHERE network=? AND guest=?))",
                   {n, user, n, user})
                .empty();
}
} // namespace

Json Hub::networks(const string& user) const {
    auto list = db.rows(R"(SELECT id,name,user AS owner FROM networks WHERE user=? OR id IN
        (SELECT network FROM services WHERE guest=?) ORDER BY id)",
                        {user, user});
    for (auto& group : list) {
        int net = number(group, "id");
        auto n = std::to_string(net);
        bool owner = str(group, "owner") == user;
        group["owned"] = owner;
        auto grants = db.rows(R"(SELECT id,device,guest,protocol,port FROM services WHERE network=?
            AND (?='1' OR guest=?) ORDER BY guest,device,protocol,port)",
                              {n, owner ? "1" : "0", user});
        auto members = db.rows(R"(SELECT device AS id,name,user,slot FROM members
            JOIN devices ON id=device WHERE network=? AND (?='1' OR user=? OR device IN
            (SELECT device FROM services WHERE network=? AND guest=?)) ORDER BY slot)",
                               {n, owner ? "1" : "0", user, n, user});
        for (auto& member : members) {
            auto p = online(str(member, "id"));
            member["online"] = p != nullptr;
            member["ready"] = p && p->ready && p->network == net;
            member["ip"] = format_ip(network_address(net, number(member, "slot")));
            member.erase("slot");
        }
        group["services"] = std::move(grants);
        group["members"] = std::move(members);
    }
    return list;
}

Json Hub::observers(const string& id) const {
    // Only an owner and the accounts with a grant on this device can see its presence.
    // This also works for a laptop which is online but has not joined its network yet.
    return db.rows(R"(SELECT user FROM networks JOIN members ON network=networks.id WHERE device=?
                 UNION SELECT guest FROM services WHERE device=?)",
                   {id, id});
}

void Hub::presence(const Device& device) {
    refresh(device.user);
    if (!device.web)
        for (const auto& row : observers(device.id))
            if (auto account = str(row, "user"); account != device.user)
                refresh(account);
}

void Hub::refresh_network(int net) {
    for (const auto& item : participants(db, net))
        refresh(str(item, "user"));
}

void Hub::unpair(Peer& p, const string& edge) {
    string sid = edge; // The caller may pass a key owned by p.links.
    auto it = p.links.find(sid);
    if (it == p.links.end())
        return;
    auto target = online(it->second.device);
    relays.stop(sid);
    p.links.erase(it);
    Json event = {{"op", "unpair"}, {"sid", sid}};
    p.tell(event);
    if (target && target->links.erase(sid))
        target->tell(event);
}

void Hub::leave(Peer& p) {
    while (!p.links.empty())
        unpair(p, p.links.begin()->first);
    p.ready = false;
    p.network = 0;
    p.ip = {};
}

void Hub::reconcile_networks() {
    std::set<int> changed;
    for (const auto& [id, p] : peers) {
        if (!p->network || has_access(db, p->network, p->device.user))
            continue;
        changed.insert(p->network);
        leave(*p);
        p->tell({{"op", "left"}, {"reason", "revoked"}});
        refresh(p->device.user);
    }
    for (auto net : changed)
        refresh_network(net);
}

void Hub::pair(Peer& a, Peer& b) {
    if (&a == &b || !a.ready || !b.ready || !a.network || a.network != b.network)
        return;
    auto net = std::to_string(a.network);
    auto owner = str(db.one("SELECT user FROM networks WHERE id=?", {net}), "user");
    auto& host = a.device.user == owner ? a : b;
    auto& visitor = &host == &a ? b : a;
    if (host.device.user != owner)
        return;
    bool full = visitor.device.user == owner;
    Json grants = Json::array();
    if (!full) {
        grants = db.rows("SELECT protocol,port FROM services WHERE network=? AND device=? AND guest=? "
                         "ORDER BY protocol,port",
                         {net, host.device.id, visitor.device.user});
        if (grants.empty())
            return;
    }
    auto sid = random_hex();
    auto notify = [&](Peer& self, Peer& other, const char* role) {
        self.links.emplace(sid, Edge{other.device.id, {}});
        self.tell({{"op", "pair"},
                   {"sid", sid},
                   {"network", self.network},
                   {"id", other.device.id},
                   {"user", other.device.user},
                   {"ip", format_ip(other.ip)},
                   {"publicKey", other.device.public_key},
                   {"role", full ? "member" : role},
                   {"services", grants}});
    };
    notify(host, visitor, "provider");
    notify(visitor, host, "guest");
}

void Hub::update_services(int net, const string& guest, const string& target) {
    auto host = online(target);
    bool invited = has_access(db, net, guest);
    for (const auto& [id, p] : peers) {
        if (p->network != net || p->device.user != guest)
            continue;
        if (!invited) {
            leave(*p);
            p->tell({{"op", "left"}, {"reason", "revoked"}});
            continue;
        }
        auto it = std::find_if(p->links.begin(), p->links.end(),
                               [&](const auto& entry) { return entry.second.device == target; });
        if (it != p->links.end())
            unpair(*p, it->first);
        if (host)
            pair(*host, *p);
    }
    if (!invited)
        refresh(guest);
    refresh_network(net);
}

void Hub::network_action(Peer& p, const Json& j, const string& op) {
    auto& d = p.device;
    int net = number(j, "network");
    auto n = std::to_string(net);
    if (op == "pair_ready") {
        auto sid = str(j, "sid"), nonce = str(j, "nonce");
        auto it = p.links.find(sid);
        if (it == p.links.end() || !p.ready || !it->second.nonce.empty())
            return;
        require(hex_id(nonce, 32));
        auto& local = it->second;
        auto other = online(local.device);
        if (!other || !other->ready || other->network != p.network || !other->links.contains(sid))
            return;
        local.nonce = nonce;
        auto& remote = other->links.at(sid);
        if (!remote.nonce.empty()) {
            local.ready = remote.ready = true;
            p.tell(
                {{"op", "pair_start"}, {"sid", sid}, {"nonce", local.nonce}, {"peerNonce", remote.nonce}});
            other->tell(
                {{"op", "pair_start"}, {"sid", sid}, {"nonce", remote.nonce}, {"peerNonce", local.nonce}});
        }
        return;
    }
    if (op == "delete_network") {
        auto users = participants(db, net);
        require(!db.one("DELETE FROM networks WHERE id=? AND user=? RETURNING id", {n, d.user}).empty(),
                "missing");
        for (auto& [key, peer] : peers) {
            if (peer->network != net)
                continue;
            leave(*peer);
            peer->tell({{"op", "left"}, {"reason", "deleted"}});
        }
        for (const auto& row : users)
            refresh(str(row, "user"));
        return;
    }
    if (op == "decline_network") {
        require(
            !db.one("DELETE FROM services WHERE network=? AND guest=? RETURNING id", {n, d.user}).empty(),
            "missing");
        update_services(net, d.user, {});
        return;
    }
    if (op == "grant_service" || op == "revoke_service") {
        require(!db.one("SELECT id FROM networks WHERE user=? AND id=?", {d.user, n}).empty(), "forbidden");
        if (op == "revoke_service") {
            auto row = db.one("DELETE FROM services WHERE id=? AND network=? RETURNING device,guest",
                              {str(j, "id"), n});
            require(!row.empty(), "missing");
            update_services(net, str(row, "guest"), str(row, "device"));
            return;
        }
        // Only the desktop providing the service can extend its own exposure.
        require(p.ready && !d.web && p.network == net, "forbidden");
        auto visitor = str(j, "guest"), protocol = str(j, "protocol");
        int service = number(j, "port");
        require((protocol == "tcp" || protocol == "udp") && port(service) && username(visitor) &&
                visitor != d.user);
        require(!db.account(visitor).user.empty(), "guest");
        require(number(db.one("SELECT count(*) AS n FROM services WHERE network=?", {n}), "n") < 32,
                "service_limit");
        if (!has_access(db, net, visitor))
            require(
                number(db.one("SELECT count(DISTINCT network) AS n FROM services WHERE guest=?", {visitor}),
                       "n") < static_cast<int>(max_networks),
                "network_limit");
        db.rows("INSERT INTO services VALUES(?,?,?,?,?,?)",
                {random_hex(), n, d.id, visitor, protocol, std::to_string(service)});
        p.tell({{"op", "granted"}, {"network", net}});
        update_services(net, visitor, d.id);
        return;
    }
    require(!d.web, "forbidden");
    if (op == "join" || op == "create") {
        require(!p.network, "busy");
        if (op == "create") {
            auto name = str(j, "name");
            require(display_name(name));
            auto count = db.one("SELECT COUNT(*) AS n FROM networks WHERE user=?", {d.user});
            require(number(count, "n") < static_cast<int>(max_networks), "network_limit");
            net = number(db.one("INSERT INTO networks(user,name) VALUES(?,?) RETURNING id", {d.user, name}),
                         "id");
        }
        require(net > 0 && has_access(db, net, d.user), "missing");
        auto ip = db.address(net, d.id);
        p.ready = false;
        p.network = net;
        p.ip = ip;
        p.tell({{"op", "assigned"}, {"network", net}, {"ip", format_ip(ip)}});
    } else if (op == "ready") {
        require(p.network && net == p.network && str(j, "ip") == format_ip(p.ip) && !p.ready);
        p.ready = true;
        for (const auto& [id, other] : peers)
            if (other->network == net)
                pair(p, *other);
    } else if (op == "leave") {
        net = p.network;
        leave(p);
    } else
        throw Rejected("invalid");
    if (net)
        refresh_network(net);
}
} // namespace nl
