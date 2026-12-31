#include "hub.hpp"

namespace nl {
namespace {
static string new_assist_code() {
    for (;;) {
        const auto v = std::stoull(random_hex(4), nullptr, 16);
        if (v < 4'000'000'000ull) {  // rejection keeps digits uniform
            auto s = std::to_string(v % 1'000'000'000ull);
            return string(9 - s.size(), '0') + s;
        }
    }
}

void prune(std::deque<int64_t>& entries, int64_t at) {
    while (!entries.empty() && entries.front() <= at - 60)
        entries.pop_front();
}
} // namespace

// Limit both signed-in and cross-server callers before looking up a code.
// Guest traffic has a separate budget from account-based assistance.
void Hub::check_assistance(const Peer& caller) {
    const auto t = now();
    auto& pool = assist_pool[caller.guest];
    prune(pool, t);
    auto source = caller.guest ? "ip/" + caller.guest_source : "user/" + caller.device.user;
    require(pool.size() < 60 && (assist_attempts.size() < 4096 || assist_attempts.contains(source)), "assist");
    auto& attempts = assist_attempts[source];
    prune(attempts, t);
    require(attempts.size() < 10, "assist");
    attempts.push_back(t);
    pool.push_back(t);
}

string Hub::station_code(const string& secret, const string& source) {
    require(hex_id(secret, 64), "identity");
    const auto key = digest("station/" + secret);
    if (auto row = db.one("SELECT code FROM stations WHERE secret=?", {key}); !row.empty())
        return str(row, "code");
    const auto t = now();
    require(registrations.size() < 4096 || registrations.contains(source), "limit");
    auto& made = registrations[source];
    while (!made.empty() && made.front() <= t - 86400)
        made.pop_front();
    require(made.size() < 32, "limit");
    made.push_back(t);
    for (int i = 0; i < 16; ++i) {
        const auto code = new_assist_code();
        db.rows("INSERT OR IGNORE INTO stations(code,secret,created) VALUES(?,?,?)",
                {code, key, std::to_string(t)});
        if (auto row = db.one("SELECT code FROM stations WHERE secret=?", {key}); !row.empty())
            return str(row, "code");
    }
    throw Rejected("limit");
}

void Hub::release_station(Peer& p) {
    if (auto it = codes.find(p.assist); it != codes.end() && it->second == p.device.id)
        codes.erase(it);
    p.assist.clear();
}

void Hub::claim(Peer& p, const string& code) {
    if (p.assist == code)
        return;
    if (auto it = codes.find(code); it != codes.end()) {
        if (auto old = online(it->second)) {
            release_station(*old);
            if (auto c = old->call; c && c->temporary && c->host == old->device.id)
                end(c, "disconnect");
            if (old->station)
                old->close();
            else
                old->tell({{"op", "assist"}, {"code", ""}, {"reason", "replaced"}});
        }
    }
    release_station(p);
    codes[code] = p.device.id;
    p.assist = code;
}

void Hub::manage_assistance(Peer& p, const Json& j) {
    require(!p.device.web && !p.guest, "forbidden");
    require(j.contains("enabled") && j["enabled"].is_boolean());
    if (flag(j, "enabled")) {
        require(p.allow, "disabled");
        const auto code = station_code(str(j, "station"), "user/" + p.device.user);
        claim(p, code);
    } else {
        release_station(p);
        if (auto c = p.call; c && c->temporary && c->host == p.device.id)
            end(c, "revoked");
    }
    p.tell({{"op", "assist"}, {"code", p.assist}});
}

void Hub::expire_assistance() {
    const auto t = now();
    std::erase_if(assist_attempts, [t](const auto& item) { return item.second.empty() || item.second.back() <= t - 60; });
    std::erase_if(registrations, [t](const auto& item) { return item.second.empty() || item.second.back() <= t - 86400; });
    std::erase_if(password_failures, [t](const auto& item) { return item.second.empty() || item.second.back() <= t - 900; });
    for (auto& [id, visitor] : guests)
        if ((!visitor->station && !visitor->call) || visitor->last_seen < t - 35)
            visitor->close();
}

void Hub::serve(const std::shared_ptr<Peer>& peer, const Json& auth, const string& source) {
    const auto key = str(auth, "publicKey");
    require(hex_id(key, 130) && key.starts_with("04") && !flag(auth, "web"), "identity");
    size_t total{}, local{};
    for (const auto& [id, candidate] : guests)
        if (candidate->station) {
            ++total;
            local += candidate->guest_source == source;
        }
    require(!source.empty() && source.size() <= 64 && total < 1024 && local < 32, "limit");
    const auto code = station_code(str(auth, "station"), "ip/" + source);
    string id;
    do {
        id = random_hex();
    } while (online(id));
    peer->guest = peer->station = true;
    peer->guest_source = source;
    peer->device = {id, "@host", "被协助设备", false, false, 0, key};
    guests.emplace(id, peer);
    claim(*peer, code);
    peer->tell({{"op", "welcome"}, {"id", id}, {"version", version}, {"station", true},
                {"code", code}, {"relayAllowed", relay_allowed},
                {"stunServer", stun_endpoint_name()}, {"stunAddress", stun_address},
                {"stunAddress6", stun_address6}});
}

void Hub::visit(const std::shared_ptr<Peer>& peer, const Json& auth, const string& source) {
    require(!source.empty() && source.size() <= 64 &&
                std::count_if(guests.begin(), guests.end(), [](const auto& item) {
                    return !item.second->station;
                }) < 64,
            "limit");
    const auto key = str(auth, "publicKey");
    require(assistance_code(str(auth, "code")) && hex_id(str(auth, "nonce"), 32) &&
                hex_id(key, 130) && key.starts_with("04"), "assist");
    require(std::count_if(guests.begin(), guests.end(), [&](const auto& item) {
                return !item.second->station && item.second->guest_source == source;
            }) < 4, "limit");
    string id;
    do {
        id = random_hex();
    } while (online(id));
    // A guest has no registered device, account permissions or bearer token.
    // Its public key belongs to this request only, and it can never resume.
    peer->guest = true;
    peer->guest_source = source;
    peer->device = {id, "@guest", "跨网访客", flag(auth, "web"), false, 0, key};
    guests.emplace(id, peer);
    try {
        remote(*peer, {{"nonce", str(auth, "nonce")}, {"code", str(auth, "code")},
                       {"access", str(auth, "access")}}, "ask");
    } catch (...) {
        guests.erase(id);
        throw;
    }
}
} // namespace nl
