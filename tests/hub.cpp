#include "hub.hpp"
#include <iostream>
#include <sstream>

using namespace nl;

struct Fake : Peer {
    std::vector<Json> log;
    std::vector<string> payload;
    bool closed{};

    void send(string data, bool binary) override {
        if (binary)
            payload.push_back(std::move(data));
        else
            log.push_back(parse(data));
    }

    Json last(string_view op) {
        for (auto i = log.rbegin(); i != log.rend(); ++i)
            if (str(*i, "op") == op)
                return *i;
        return nullptr;
    }

    void close() override { closed = true; }
};

#define CHECK(expr)                                                                                        \
    do {                                                                                                   \
        if (!(expr)) {                                                                                     \
            std::cerr << "line " << __LINE__ << " " #expr "\n";                                            \
            return 1;                                                                                      \
        }                                                                                                  \
    } while (false)

int main() {
    Store db(":memory:", true);
    Hub hub(db, "test.example");
    db.add_user({"one", "salt", "test", true});
    db.add_user({"two", "salt", "test", false});
    const string proof(64, '1'), key = "04" + string(128, '2');
    auto login = db.login(db.account("one"), "Portable", false, proof, key);
    auto stable = db.authenticate(str(login, "token"));
    CHECK(stable.public_key == key);
    db.rows("INSERT INTO networks(user,name) VALUES('one','stable')");
    auto saved = db.address(1, stable.id);
    db.logout(stable.id);
    db.remove_expired();
    try {
        db.authenticate(str(login, "token"));
        CHECK(false);
    } catch (const Rejected&) {
    }
    auto again = db.login(db.account("one"), "Renamed", false, proof, key);
    CHECK(str(again, "id") == stable.id && str(login, "token") != str(again, "token") &&
          db.address(1, stable.id) == saved);
    CHECK(str(db.login(db.account("two"), "Portable", false, proof, key), "id") != stable.id);
    try {
        db.login(db.account("one"), "Renamed", false, proof, "04" + string(128, '4'));
        CHECK(false);
    } catch (const Rejected&) {
    }
    auto pc = std::make_shared<Fake>();
    hub.attach(pc, db.authenticate(str(again, "token")));
    auto web_session = db.login(db.account("one"), "Console", true, {}, key);
    db.rows("INSERT INTO routes(id,label,device,port,protocol,source,revision) "
            "VALUES('0123456789abcdef','site',?,8000,'https','',?)",
            {stable.id, random_hex()});
    db.change_password({"one", "new", "updated", true}, str(web_session, "id"));
    hub.sync("one");
    CHECK(pc->closed && db.authenticate(str(web_session, "token")).web);
    try {
        db.authenticate(str(again, "token"));
        CHECK(false);
    } catch (const Rejected&) {
    }
    auto renewed = db.login(db.account("one"), "Renamed", false, proof, key);
    CHECK(str(renewed, "id") == stable.id && db.address(1, stable.id) == saved);
    CHECK(db.rows("SELECT label FROM routes WHERE device=?", {stable.id}).size() == 1);
    db.rows("DELETE FROM devices WHERE id=?", {stable.id});
    CHECK(db.rows("SELECT label FROM routes").empty());
    CHECK(str(db.login(db.account("one"), "Portable", false, proof, key), "id") != stable.id);
    db.rows("DELETE FROM devices");
    db.rows("DELETE FROM networks");
    auto connect = [&](const string& user, bool web = false) {
        auto p = std::make_shared<Fake>();
        auto r = db.login(db.account(user), "Windows", web, web ? "" : random_hex(32),
                          web ? "04" + string(128, '3') : key);
        auto d = db.authenticate(str(r, "token"));
        hub.attach(p, d);
        return p;
    };
    auto a = connect("one"), b = connect("one"), other = connect("two"), browser = connect("one", true);
    auto act = [&](auto& p, Json j) { hub.message(*p, j.dump(), false); };
    {
        auto note = [&](auto& peer, const string& id, Json text) {
            act(peer, {{"op", "device_note"}, {"id", id}, {"note", text}});
        };
        auto read = [&](auto& peer, const string& id) {
            auto snapshot = peer->last("state");
            for (const auto& row : snapshot.at("devices"))
                if (str(row, "id") == id)
                    return row;
            return Json{};
        };
        auto id = a->device.id;
        CHECK(read(browser, id).at("note") == "");
        note(browser, id, "书房电脑");
        CHECK(read(a, id).at("note") == "书房电脑" && read(b, id).at("name") == "Windows" &&
              read(b, id).at("note") == "书房电脑" && read(b, b->device.id).at("note") == "");
        hub.refresh("two");
        CHECK(read(other, id).is_null() && other->last("state").dump().find("书房电脑") == string::npos);
        note(other, id, "跨账号");
        CHECK(str(other->last("error"), "code") == "missing");
        note(a, browser->device.id, "浏览器");
        CHECK(str(a->last("error"), "code") == "missing");
        for (const auto& bad : Json::array({nullptr, 3, "x\ny", "x\u202ey", string(33, 'a')})) {
            note(b, id, bad);
            CHECK(str(b->last("error"), "code") == "invalid");
        }
        act(b, {{"op", "device_note"}, {"id", id}});
        CHECK(str(b->last("error"), "code") == "invalid");
        hub.refresh("one");
        CHECK(read(b, id).at("note") == "书房电脑");
        note(b, id, string(31, 'x') + "电");
        CHECK(read(browser, id).at("note") == string(31, 'x') + "电");
        note(a, id, "");
        CHECK(read(browser, id).at("note") == "" && db.rows("SELECT * FROM device_notes").empty());
        auto offline = connect("one");
        auto target = offline->device.id;
        hub.detach(*offline);
        note(browser, target, "已离线");
        CHECK(!flag(read(b, target), "online") && read(b, target).at("note") == "已离线");
        act(b, {{"op", "revoke"}, {"id", target}});
        CHECK(db.rows("SELECT * FROM device_notes").empty());
        note(browser, target, "已移除");
        CHECK(str(browser->last("error"), "code") == "missing");
    }
    act(a, {{"op", string(39, 'x') + "查"}, {"id", string(31, 'a') + "看"}});
    auto rejected = a->last("error");
    CHECK(str(rejected, "code") == "invalid" && str(rejected, "action").empty() &&
          str(rejected, "id").empty());
    auto ask = Json{{"op", "ask"}, {"id", a->device.id}, {"nonce", random_hex(16)}};
    act(b, ask);
    CHECK(!a->call);
    act(a, {{"op", "allow"}, {"enabled", true}});
    act(other, ask);
    CHECK(!a->call);
    for (auto state : {"off", "authorization", "service", "system"}) {
        act(a, {{"op", "allow"},
                {"enabled", true},
                {"locked", true},
                {"desktop", "locked"},
                {"lockState", state}});
        act(b, ask);
        CHECK(!a->call && str(b->last("error"), "code") == string("lock_") + state);
    }
    act(a, {{"op", "allow"},
            {"enabled", true},
            {"locked", true},
            {"desktop", "secure"},
            {"lockState", "ready"}});
    act(b, ask);
    CHECK(!a->call && str(b->last("error"), "code") == "lock_system");
    act(a, {{"op", "allow"},
            {"enabled", true},
            {"locked", true},
            {"desktop", "locked"},
            {"lockState", "ready"}});
    act(other, ask);
    CHECK(!a->call);
    act(b, ask);
    act(a, {{"op", "allow"}, {"enabled", true}});
    CHECK(a->call && !a->call->live);
    auto sid = a->call->sid;
    auto frame = "R" + sid + "S2" + string(60, 1);
    hub.message(*a, frame, true);
    CHECK(b->payload.empty());
    auto accept = Json{
        {"op", "answer"}, {"sid", sid}, {"accept", true}, {"control", true}, {"nonce", random_hex(16)}};
    act(b, accept);
    CHECK(!a->call->live);
    act(a, accept);
    CHECK(a->call->live);
    {
        std::ostringstream log;
        auto old = std::clog.rdbuf(log.rdbuf());
        auto report = Json{
            {"op", "path"},
            {"sid", sid},
            {"round", 3},
            {"stage", "failed"},
            {"reason", "unsafe\ntext"},
            {"sdp", "unsafe"},
            {"paths", Json::array({{{"slot", 0},          {"family", 6},         {"local6", 1},
                                    {"remote6", 1},       {"added", 1},          {"bound", true},
                                    {"mapped", "unsafe"}, {"checks", 8},         {"sent", 7},
                                    {"toMapped", 3},      {"firstMs", 54},       {"lastMs", 70000},
                                    {"socketMatch", 1},   {"pinned", true},      {"unknown", "unsafe"},
                                    {"sameExit", 2},      {"port", "unsafe"},    {"requests", 0},
                                    {"responses", 0},     {"address", "unsafe"}, {"candidate", "unsafe"}},
                                   {{"slot", 1}, {"checks", 9000}, {"requests", "unsafe"}},
                                   {{"slot", 88}, {"remote4", 999}}})},
            {"added", 9999}};
        report["paths"][0]["checkFromStun"] = true;
        report["paths"][1]["checkFromStun"] = "unsafe";
        act(other, report);
        act(b, report);
        act(b, report);
        report["stage"] = "unsafe";
        act(a, report);
        report.update({{"stage", "direct"}, {"paired", true}, {"open", true}, {"family", 6}});
        report["paths"][0]["selected"] = true;
        act(a, report);
        std::clog.rdbuf(old);
        auto summary = log.str();
        CHECK(std::count(summary.begin(), summary.end(), '\n') == 2 &&
              summary.find("side=viewer round=3 stage=failed reason=none") != string::npos &&
              summary.find("side=host round=3 stage=direct") != string::npos &&
              summary.find("added=144") != string::npos &&
              summary.find("[path=0 bind=6 local4=-1 local6=1") != string::npos &&
              summary.find("added=1 bound=1 mapped=0 checks=8 requests=0 responses=0") != string::npos &&
              summary.find("checks=-1 requests=-1") != string::npos &&
              summary.find("sent=7 toMapped=3 datagrams=-1 otherPort=-1 unknown=-1") != string::npos &&
              summary.find("firstMs=54 lastMs=-1 sameExit=-1 nearby=0 pinned=1 socketMatch=1") !=
                  string::npos &&
              summary.find("checkFromStun=1]") != string::npos &&
              summary.find("checkFromStun=0]") != string::npos &&
              summary.find("[path=88") == string::npos &&
              summary.find("paired=1 open=1 family=6") != string::npos &&
              summary.find("selected=1") != string::npos && summary.find("unsafe") == string::npos &&
              summary.find(sid) == string::npos && summary.find(a->device.id) == string::npos &&
              summary.find(b->device.id) == string::npos);
    }
    hub.message(*a, "F" + sid + "plaintext", true);
    hub.message(*a, "R" + sid + string(60, 1), true);
    hub.message(*a, "R" + sid + "S2" + string(32768 + 25, 1), true);
    CHECK(b->payload.empty());
    hub.message(*a, frame, true);
    CHECK(b->payload.size() == 1);
    act(b, {{"op", "permission"}, {"sid", sid}, {"control", false}});
    CHECK(a->call->control);
    act(a, {{"op", "permission"}, {"sid", sid}, {"control", false}});
    CHECK(!a->call->control);
    auto previous = b;
    hub.detach(*b);
    CHECK(a->call && a->call->suspended && str(a->last("suspended"), "sid") == sid);
    b = std::make_shared<Fake>();
    hub.attach(b, previous->device);
    CHECK(str(b->last("welcome"), "resume") == sid);
    hub.message(*a, frame, true);
    CHECK(b->payload.empty());
    act(a, {{"op", "resume"}, {"sid", sid}, {"nonce", random_hex(16)}});
    CHECK(b->call->suspended);
    act(b, {{"op", "resume"}, {"sid", sid}, {"nonce", random_hex(16)}});
    CHECK(!b->call->suspended && !b->call->control);
    hub.message(*a, frame, true);
    hub.message(*a, frame, true);
    CHECK(b->payload.size() == 2);
    act(b, {{"op", "end"}, {"sid", sid}});
    CHECK(!a->call && !b->call);
    act(b, {{"op", "resume"}, {"sid", sid}, {"nonce", random_hex(16)}});
    CHECK(!a->call);
    auto files = ask;
    files["filesOnly"] = true;
    act(other, files);
    CHECK(!a->call);
    act(b, files);
    CHECK(a->call && a->call->files_only && flag(a->last("invite"), "filesOnly") &&
          flag(b->last("waiting"), "filesOnly"));
    const auto fsid = a->call->sid;
    act(a, {{"op", "answer"},
            {"sid", fsid},
            {"filesOnly", true},
            {"accept", true},
            {"control", true},
            {"nonce", random_hex(16)}});
    CHECK(a->call->live && !a->call->control && flag(b->last("start"), "filesOnly"));
    act(a, {{"op", "permission"}, {"sid", fsid}, {"control", true}});
    CHECK(!a->call->control && str(a->last("error"), "code") == "forbidden");
    act(a, {{"op", "allow"},
            {"enabled", true},
            {"locked", true},
            {"desktop", "locked"},
            {"lockState", "ready"}});
    CHECK(!a->call && !b->call);
    act(b, files);
    CHECK(!a->call && str(b->last("error"), "code") == "locked");
    act(a, {{"op", "allow"}, {"enabled", true}});
    act(b, {{"op", "history"}});
    const auto entry = b->last("history").at("entries").at(0);
    CHECK(number(entry, "files_only") == 1 && !number(entry, "control") &&
          str(entry, "reason") == "locked");
    act(b, files);
    act(a, {{"op", "answer"}, {"sid", a->call->sid}, {"accept", true}, {"nonce", random_hex(16)}});
    CHECK(!a->call && !b->call); // a desktop response cannot authorize file-only
    const auto station = random_hex(32);
    act(a, {{"op", "assist"}, {"enabled", true}, {"station", station}});
    auto code = str(a->last("assist"), "code");
    CHECK(assistance_code(code));
    Json help = {{"op", "ask"}, {"code", code}, {"nonce", random_hex(16)}};
    auto invalid_help = help;
    invalid_help["filesOnly"] = true;
    act(other, invalid_help);
    CHECK(!a->call && !other->call);
    act(other, help);
    CHECK(a->call && a->call->temporary && flag(a->last("invite"), "temporary"));
    act(a, {{"op", "answer"}, {"sid", a->call->sid}, {"accept", false}});
    act(other, help);
    CHECK(a->call && other->call && !a->call->live);
    act(a, {{"op", "assist"}, {"enabled", false}});
    CHECK(!a->call && !other->call);
    act(other, help);
    CHECK(!a->call && !other->call);
    act(other, {{"op", "history"}});
    CHECK(other->last("history")["entries"].size() == 2);
    act(a, {{"op", "assist"}, {"enabled", true}, {"station", station}});
    CHECK(str(a->last("assist"), "code") == code);
    act(a, {{"op", "history"}});
    const auto history = a->last("history").at("entries");
    CHECK(history.size() == 5);
    CHECK(std::count_if(history.begin(), history.end(),
                        [](const Json& e) { return number(e, "files_only") == 1; }) == 2);
    act(browser, ask);
    act(a, accept);
    CHECK(a->call && !a->call->live);
    a->call->deadline = now() - 1;
    a->device.expires = now() + 3600;
    auto web_expiry = browser->device.expires;
    hub.expire();
    CHECK(!a->call && !browser->call);
    CHECK(a->device.expires > now() + 29 * 86400 && browser->device.expires == web_expiry);
    CHECK(!flag(browser->last("state")["devices"][0], "busy"));
    auto media_end = [&](bool from_host, const Json& reason, const string& expected) {
        act(b, ask);
        CHECK(a->call && !a->call->live);
        auto id = a->call->sid;
        act(a, {{"op", "answer"}, {"sid", id}, {"accept", true}, {"nonce", random_hex(16)}});
        CHECK(a->call && a->call->live);
        act(from_host ? a : b, {{"op", "end"}, {"sid", id}, {"reason", reason}});
        CHECK(!a->call && !b->call && str(a->last("ended"), "sid") == id &&
              str(b->last("ended"), "reason") == expected && str(a->last("ended"), "reason") == expected);
        return 0;
    };
    CHECK(media_end(true, "hevc_encoder", "hevc_encoder") == 0);
    CHECK(media_end(false, "hevc_decoder", "hevc_decoder") == 0);
    CHECK(media_end(true, "hevc_decoder", "closed") == 0);
    CHECK(media_end(false, "hevc_encoder", "closed") == 0);
    CHECK(media_end(false, "revoked", "closed") == 0);
    CHECK(media_end(true, Json::object(), "closed") == 0);
    Json publish = {
        {"op", "publish"}, {"protocol", "https"}, {"public", true}, {"label", "demo"}, {"port", 3000}};
    act(browser, publish);
    CHECK(!browser->last("error").empty());
    for (auto invalid : {Json{{"protocol", "http"}}, Json{{"public", false}},
                         Json{{"guard", string(64, 'f')}}, Json{{"source", "127.0.0.1"}}}) {
        auto request = publish;
        request.update(invalid);
        act(a, request);
        CHECK(a->last("published").empty() && !a->last("error").empty());
    }
    act(a, publish);
    auto open = a->last("published");
    CHECK(!open.empty());
    open["op"] = "enable";
    auto host = "demo.tunnel.test.example";
    act(b, open);
    CHECK(!hub.find_route(host));
    act(a, open);
    CHECK(hub.find_route(host));
    Json remove = {{"op", "unpublish"}, {"id", str(open, "id")}};
    act(other, remove);
    CHECK(hub.find_route(host));
    int closed = 0;
    hub.stop_streams = [&](auto&) { ++closed; };
    act(browser, remove);
    CHECK(!hub.find_route(host) && closed == 1);
    act(a, open);
    CHECK(!hub.find_route(host));
    {
        // Passive ingress diagnosis. The clock and the arrivals are synthetic; no socket is involved.
        int64_t clock = now();
        Route live{};
        hub.route_clock = [&] { return clock; };
        hub.start_mapping = [&](const Route& r) {
            live = r;
            return true;
        };
        auto tunnel = [&] {
            auto list = a->last("state")["tunnels"].get<Json>();
            return list.empty() ? Json::object() : list.at(0).get<Json>();
        };
        auto shows = [&](string_view health, string_view ingress) {
            auto row = tunnel();
            return str(row, "health") == health && str(row, "ingress") == ingress &&
                   row.contains("ingress") == !ingress.empty();
        };
        auto snapshots = [&] {
            return std::count_if(a->log.begin(), a->log.end(),
                                 [](const Json& j) { return str(j, "op") == "state"; });
        };
        auto expose = [&](Json settings) {
            settings.update({{"op", "publish"}, {"port", 2222}});
            act(a, settings);
            auto entry = a->last("published");
            entry["op"] = "enable";
            act(a, entry);
            return entry;
        };
        auto check = [&] { act(browser, {{"op", "check_route"}, {"id", live.id}}); };
        auto local = [&](const char* health) {
            act(a,
                {{"op", "route_health"}, {"id", live.id}, {"revision", live.revision}, {"health", health}});
        };
        Json tcp = {{"protocol", "tcp"}, {"outside", 30020}, {"public", false}, {"source", "198.51.100.7"}};
        auto entry = expose(tcp);
        CHECK(live.protocol == "tcp" && flag(tunnel(), "active") && shows("", ""));

        // Nothing is observed without a manual check, and a local success never implies ingress.
        hub.arrived(live, true);
        check();
        CHECK(str(a->last("check_route"), "revision") == live.revision && shows("checking", "waiting"));
        local("connected");
        CHECK(shows("connected", "waiting"));
        clock += 6;
        check();
        CHECK(str(browser->last("error"), "code") == "limit" && shows("connected", "waiting"));

        // A flood of rejected sources costs no snapshot until the window closes, then exactly one.
        auto stale = live;
        stale.revision = random_hex();
        auto before = snapshots();
        for (int i = 0; i < 10000; ++i)
            hub.arrived(live, false);
        hub.arrived(stale, true);
        hub.expire();
        CHECK(snapshots() == before);
        clock += 9;
        hub.arrived(live, true);
        hub.expire();
        hub.expire();
        CHECK(snapshots() == before + 1 && shows("connected", "rejected"));
        CHECK(tunnel().dump().find(live.source) == string::npos);

        // One allowed arrival settles ingress early, but leaves the local result alone.
        check();
        hub.arrived(live, false);
        before = snapshots();
        for (int i = 0; i < 10000; ++i)
            hub.arrived(live, true);
        hub.arrived(live, false);
        CHECK(snapshots() == before);
        hub.expire();
        hub.expire();
        CHECK(snapshots() == before + 1 && shows("checking", "seen"));
        local("refused");
        CHECK(shows("refused", "seen"));

        // The reported incident: a healthy local service behind a closed firewall.
        clock += 5;
        check();
        local("connected");
        clock += 14;
        hub.expire();
        CHECK(shows("connected", "waiting"));
        clock += 1;
        hub.expire();
        CHECK(shows("connected", "none"));
        clock += 300;
        hub.expire();
        CHECK(flag(tunnel(), "active") && shows("", ""));

        // A silent desktop still gets its own timeout, separate from the ingress outcome.
        check();
        clock += 15;
        hub.expire();
        CHECK(shows("checking", "none"));
        clock += 35;
        hub.expire();
        CHECK(shows("timeout", "none"));

        // Pausing drops the observation. The same revision starts clean when it returns.
        clock += 1;
        check();
        hub.arrived(live, true);
        Json pause = {
            {"op", "pause_route"}, {"id", live.id}, {"revision", live.revision}, {"paused", true}};
        act(a, pause);
        hub.arrived(live, true);
        hub.expire();
        CHECK(!flag(tunnel(), "active") && shows("", ""));
        pause["paused"] = false;
        act(a, pause);
        act(a, entry);
        hub.arrived(live, true);
        CHECK(flag(tunnel(), "active") && shows("", ""));

        // Connections to an edited route's previous revision do not count for the new one.
        check();
        stale = live;
        tcp.update({{"id", live.id}, {"revision", live.revision}});
        expose(tcp);
        CHECK(live.id == stale.id && live.revision != stale.revision && shows("", ""));
        check();
        hub.arrived(stale, true);
        local("connected");
        clock += 15;
        hub.expire();
        CHECK(shows("connected", "none"));

        // Deleting within the window leaves nothing to report.
        check();
        act(a, {{"op", "unpublish"}, {"id", live.id}});
        before = snapshots();
        hub.arrived(live, true);
        hub.expire();
        CHECK(snapshots() == before && tunnel().empty());

        // UDP and HTTPS checks keep their existing meaning.
        for (auto settings : {Json{{"protocol", "udp"}, {"outside", 30021}, {"public", true}},
                              Json{{"protocol", "https"}, {"label", "plain"}, {"public", true}}}) {
            entry = expose(settings);
            // A website has no mapping, so it never reaches the start_mapping callback above.
            live.id = str(entry, "id");
            live.label = str(entry, "label");
            live.revision = str(entry, "revision");
            check();
            hub.arrived(live, true);
            clock += 15;
            hub.expire();
            CHECK(shows("checking", ""));
            local("unreachable");
            CHECK(shows("unreachable", ""));
            act(a, {{"op", "unpublish"}, {"id", live.id}});
        }
        hub.route_clock = now;
        hub.start_mapping = nullptr;
    }
    act(a, {{"op", "create"}, {"name", "home"}});
    auto net = a->network;
    CHECK(net > 0 && !a->ready);
    Json join = {{"op", "join"}, {"network", net}};
    act(other, join);
    CHECK(other->network == 0);
    act(b, join);
    CHECK(a->ip != b->ip);
    for (auto& p : {a, b})
        act(p, {{"op", "ready"}, {"network", net}, {"ip", format_ip(p->ip)}});
    auto pair = a->last("pair");
    auto edge = str(pair, "sid");
    CHECK(hex_id(edge) && str(pair, "role") == "member" && str(b->last("pair"), "sid") == edge);
    string packet = "P" + edge + "S2" + string(96, 'x');
    hub.message(*a, packet, true);
    CHECK(b->payload.size() == 2);
    auto ready = [&](auto& p, const string& sid) {
        act(p, {{"op", "pair_ready"}, {"sid", sid}, {"nonce", random_hex(16)}});
    };
    ready(a, edge);
    ready(b, edge);
    CHECK(str(a->last("pair_start"), "nonce") == str(b->last("pair_start"), "peerNonce"));
    hub.message(*other, packet, true);
    hub.message(*a, "P" + string(28, 'x'), true);
    hub.message(*a, "P" + edge + string(1030, 'x'), true);
    CHECK(b->payload.size() == 2);
    hub.message(*a, packet, true);
    CHECK(b->payload.size() == 3);
    auto grant = Json{
        {"op", "grant_service"}, {"network", net}, {"guest", "two"}, {"protocol", "tcp"}, {"port", 8080}};
    act(browser, grant);
    CHECK(str(browser->last("error"), "code") == "forbidden");
    act(a, grant);
    auto invited = other->last("state")["networks"];
    CHECK(invited.size() == 1 && invited[0]["members"].size() == 1 && !flag(invited[0], "owned"));
    auto grant_id = str(invited[0]["services"][0], "id");
    act(other, join);
    CHECK(other->network == net);
    act(other, {{"op", "ready"}, {"network", net}, {"ip", format_ip(other->ip)}});
    auto guest_pair = other->last("pair");
    auto guest_edge = str(guest_pair, "sid");
    CHECK(other->links.size() == 1 && str(guest_pair, "role") == "guest" &&
          str(guest_pair, "id") == a->device.id);
    CHECK(str(a->last("pair"), "role") == "provider" && b->links.size() == 1);
    ready(a, guest_edge);
    ready(other, guest_edge);
    auto guest_device = other->device;
    hub.detach(*other);
    auto guest_row = [&] {
        auto devices = a->last("state")["networks"].at(0)["members"].get<Json>();
        for (auto& row : devices)
            if (str(row, "id") == guest_device.id)
                return row;
        return Json{};
    };
    CHECK(!guest_row().empty() && !flag(guest_row(), "online"));
    other = std::make_shared<Fake>();
    hub.attach(other, guest_device);
    CHECK(flag(guest_row(), "online") && !flag(guest_row(), "ready"));
    act(other, join);
    act(other, {{"op", "ready"}, {"network", net}, {"ip", format_ip(other->ip)}});
    CHECK(flag(guest_row(), "ready"));
    auto revoke = Json{{"op", "revoke_service"}, {"network", net}, {"id", grant_id}};
    act(other, revoke);
    CHECK(other->ready);
    act(browser, revoke);
    CHECK(!other->ready && other->links.empty() && a->links.size() == 1 &&
          other->last("state")["networks"].empty());
    CHECK(db.rows("SELECT slot FROM members WHERE device=?", {other->device.id}).empty());
    act(other, join);
    CHECK(!other->network);
    auto old_ip = a->ip;
    auto replacement = std::make_shared<Fake>();
    hub.attach(replacement, a->device);
    hub.detach(*a);
    CHECK(a->closed && hub.current(*replacement));
    hub.message(*a, packet, true);
    CHECK(b->payload.size() == 3);
    act(replacement, join);
    CHECK(replacement->ip == old_ip && !replacement->ready);
    act(browser, {{"op", "delete_network"}, {"network", net}});
    CHECK(!b->ready && !replacement->network);
    act(browser, {{"op", "revoke"}, {"id", b->device.id}});
    CHECK(!hub.current(*b) && b->closed);
    return 0;
}
