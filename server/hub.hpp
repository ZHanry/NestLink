#pragma once
#include "store.hpp"
#include <functional>
#include <map>
#include <memory>
#include <utility>

namespace nl {
struct Call {
    string sid, host, viewer;
    int64_t deadline;
    bool live{}, awaiting_frame_ack{};
};

struct Peer {
    Device device;
    bool allow{}, ready{};
    int network{};
    IP ip{};
    std::shared_ptr<Call> call;
    int64_t last_seen = now();
    virtual ~Peer() = default;
    virtual void send(string data, bool binary = false) = 0;
    virtual void close() = 0;

    void tell(const Json& j) { send(j.dump()); }
};

struct Route {
    string label, id, device;
    int port;
};

class Hub {
    Store& db;
    string domain;
    std::map<string, std::shared_ptr<Peer>> peers;
    std::map<string, Route> routes;
    void end(Peer&, const string& reason);
    void stop(const string& label);
    void action(Peer&, const Json& j);
    void leave(Peer&);
    Json state(const Peer&);

public:
    Hub(Store& db, string domain)
        : db(db)
        , domain(std::move(domain)) {}

    std::function<void(const string&)> stop_streams;
    void attach(const std::shared_ptr<Peer>& peer, Device d);
    bool current(const Peer& peer) const;
    void detach(Peer& peer);
    void revoke(const string& id);
    void refresh(const string& user);
    void expire();
    void sync(const string& user);
    void message(Peer&, string data, bool binary);
    Peer* online(const string& id) const;
    std::optional<Route> find_route(const string& host) const;
};
} // namespace nl
