#include "hub.hpp"

namespace nl {
string Relays::issue(const string& sid, const string& tag, const string& device, const string& other,
                     bool mesh, Time t) {
    if (!hex_id(sid) || !hex_id(tag) || device == other)
        return {};
    const auto id = sid + tag;
    auto it = pairs.find(id);
    if (it == pairs.end()) {
        size_t opened = 0;
        for (const auto& [key, pair] : pairs)
            if (pair.ends[0].device == device)
                ++opened;
        if (pairs.size() >= max_total || opened >= max_device)
            return {};
        it = pairs.emplace(id, Pair{}).first;
        it->second.ends[0].device = device;
        it->second.ends[1].device = other;
        it->second.expires = t + wait;
        it->second.mesh = mesh;
    }
    auto& pair = it->second;
    auto& end = pair.ends[pair.ends[0].device == device ? 0 : 1];
    if (end.device != device || pair.ends[pair.ends[0].device == device ? 1 : 0].device != other ||
        pair.mesh != mesh || end.joined || !end.ticket.empty())
        return {};
    if (pair.expires <= t) {
        drop(id);
        return {};
    }
    end.ticket = random_hex(16);
    pair.expires = t + wait;
    return end.ticket;
}

std::optional<Relays::Seat> Relays::redeem(const string& ticket, Time t) {
    if (!hex_id(ticket, 32))
        return {};
    for (auto& [id, pair] : pairs)
        for (size_t side = 0; side < 2; ++side) {
            auto& end = pair.ends[side];
            if (!equal(end.ticket, ticket))
                continue;
            if (pair.expires <= t) {
                drop(id);
                return {};
            }
            end.ticket.clear();
            end.joined = true;
            return Seat{id, side, pair.mesh};
        }
    return {};
}

void Relays::stop_all() {
    while (!pairs.empty())
        drop(pairs.begin()->first);
}

void Relays::stop(const string& sid) {
    for (;;) {
        auto it = pairs.lower_bound(sid);
        if (it == pairs.end() || !it->first.starts_with(sid))
            return;
        drop(it->first);
    }
}

// By value: callers may pass a key owned by the erased entry.
void Relays::drop(string id) {
    if (pairs.erase(id) && stopped)
        stopped(id);
}

void Relays::expire(Time t) {
    for (auto it = pairs.begin(); it != pairs.end();) {
        const auto& [id, pair] = *it++;
        if (pair.expires <= t && !(pair.ends[0].joined && pair.ends[1].joined))
            drop(id);
    }
}

// The other end, or null unless both may exchange traffic in this session right now.
Peer* Hub::counterpart(const Peer& p, const string& sid) const {
    if (auto c = p.call; c && c->sid == sid) {
        if (!c->live || c->suspended)
            return nullptr;
        auto other = online(p.device.id == c->host ? c->viewer : c->host);
        return other && other->call == c ? other : nullptr;
    }
    auto it = p.links.find(sid);
    if (!p.ready || it == p.links.end() || !it->second.ready)
        return nullptr;
    auto other = online(it->second.device);
    if (!other || !other->ready || other->network != p.network)
        return nullptr;
    auto back = other->links.find(sid);
    return back != other->links.end() && back->second.ready && back->second.device == p.device.id
               ? other
               : nullptr;
}

void Hub::relay(Peer& p, const Json& j) {
    const auto sid = str(j, "sid"), tag = str(j, "tag");
    require(hex_id(sid, 16) && hex_id(tag, 16));
    string ticket;
    if (relay_allowed)
        if (auto other = counterpart(p, sid))
            ticket = relays.issue(sid, tag, p.device.id, other->device.id, p.links.contains(sid));
    p.tell({{"op", "relay"}, {"sid", sid}, {"tag", tag}, {"ticket", ticket}});
}
} // namespace nl
