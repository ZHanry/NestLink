#include "hub.hpp"
#include <iostream>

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
    Store db(":memory:");
    Hub hub(db, "test.example");
    db.add_user({"one", "salt", "test", true});
    db.add_user({"two", "salt", "test", false});
    auto connect = [&](const string& user, bool web = false) {
        auto p = std::make_shared<Fake>();
        auto r = db.login(db.account(user), "Windows", web);
        hub.attach(p, db.authenticate(str(r, "token")));
        return p;
    };
    auto a = connect("one"), b = connect("one"), other = connect("two"), browser = connect("one", true);
    auto act = [&](auto& p, Json j) { hub.message(*p, j.dump(), false); };
    act(a, {{"op", string(39, 'x') + "查"}, {"id", string(31, 'a') + "看"}});
    auto rejected = a->last("error");
    CHECK(str(rejected, "code") == "invalid" && str(rejected, "action").empty() &&
          str(rejected, "id").empty());
    auto ask = Json{{"op", "ask"}, {"id", a->device.id}};
    act(b, ask);
    CHECK(!a->call);
    act(a, {{"op", "allow"}, {"enabled", true}});
    act(other, ask);
    CHECK(!a->call);
    act(b, ask);
    CHECK(a->call && !a->call->live);
    auto sid = a->call->sid;
    auto frame = "F" + sid + "jpeg";
    hub.message(*a, frame, true);
    CHECK(b->payload.empty());
    auto accept = Json{{"op", "answer"}, {"sid", sid}, {"accept", true}};
    act(b, accept);
    CHECK(!a->call->live);
    act(a, accept);
    CHECK(a->call->live);
    hub.message(*a, frame, true);
    hub.message(*a, frame, true);
    CHECK(b->payload.size() == 1);
    act(b, {{"op", "seen"}, {"sid", sid}});
    hub.message(*a, frame, true);
    CHECK(b->payload.size() == 2);
    act(b, {{"op", "end"}, {"sid", sid}});
    CHECK(!a->call);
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
    Json publish = {{"op", "publish"}, {"label", "demo"}, {"port", 3000}};
    act(browser, publish);
    CHECK(!browser->last("error").empty());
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
    string packet(29, '\0');
    packet[0] = 'P';
    packet[1] = 0x45;
    packet[4] = 28;
    packet[9] = 64;
    packet[10] = 17;
    std::copy(a->ip.begin(), a->ip.end(), packet.begin() + 13);
    std::copy(b->ip.begin(), b->ip.end(), packet.begin() + 17);
    hub.message(*other, packet, true);
    CHECK(b->payload.size() == 2);
    hub.message(*a, packet, true);
    CHECK(b->payload.size() == 3);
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
