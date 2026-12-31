#pragma once
#include "relays.hpp"
#include <functional>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <utility>

namespace nl {
struct Call {
    string sid, host, viewer, host_user, viewer_user, host_key, viewer_key, host_nonce, viewer_nonce;
    int64_t deadline{};
    bool live{}, suspended{}, control{}, temporary{}, files_only{}, guest{};
    bool password{}, proved{};
    string host_proof, guess_key;
    // Ephemeral correlation for bounded, coarse path reports. Never log the SID.
    unsigned serial{};

    struct Report {
        unsigned count{};
        string stage;
        int round{-1};
    } host_path, viewer_path;
};

struct Edge {
    string device, nonce;
    bool ready{};
};

struct Peer {
    Device device;
    bool allow{}, ready{}, locked{};
    string desktop, lock_state{"off"};
    bool guest{}, station{};
    string guest_source, assist;
    int64_t lock_report{};
    int network{};
    IP ip{};
    std::map<string, Edge> links;
    std::shared_ptr<Call> call;
    int64_t last_seen = now();
    virtual ~Peer() = default;
    virtual void send(string data, bool binary = false) = 0;
    virtual void close() = 0;

    void tell(const Json& j) { send(j.dump()); }
};

enum class Arrival { none, rejected, allowed };

struct Route {
    string label, id, device;
    int port;
    string protocol, source, revision;
    string health;
    int64_t checked{}, requested{};
    int status{};
    // Passive half of a manual TCP check. Keep one coarse outcome, never who connected or what they sent.
    int64_t watch_until{};
    Arrival arrival{};
    bool unannounced{};

    bool watching(int64_t t) const { return t < watch_until && arrival != Arrival::allowed; }

    // An allowed arrival only proves that the port is reachable, not that the service answered.
    string_view ingress(int64_t t) const {
        return !watch_until                   ? ""
               : arrival == Arrival::allowed  ? "seen"
               : watching(t)                  ? "waiting"
               : arrival == Arrival::rejected ? "rejected"
                                              : "none";
    }

    int external_port() const { return website(protocol) ? 0 : decimal(string_view(label).substr(4)); }
};

class Hub {
    Store& db;
    string domain;
    unsigned call_count{};
    std::map<string, std::shared_ptr<Peer>> peers, guests;
    using Attempts = std::deque<int64_t>;
    std::map<string, Attempts> assist_attempts, registrations, password_failures;
    std::map<string, string> codes;
    string station_code(const string& secret, const string& source);
    void claim(Peer&, const string& code);
    void release_station(Peer&);
    std::array<Attempts, 2> assist_pool;
    void check_assistance(const Peer&);
    void manage_assistance(Peer&, const Json&);
    void expire_assistance();
    std::map<string, Route> routes;
    std::map<string, std::shared_ptr<Call>> calls;
    void end(std::shared_ptr<Call> call, const string& reason);
    void suspend(Peer& p);
    void start(Call& call);
    void remote(Peer& peer, const Json& j, const string& op);
    std::shared_ptr<Call> pending(const string& device) const;
    Json shares(const string& user) const;
    void sharing(Peer& peer, const Json& j, const string& op);
    void stop(const string& label);
    void action(Peer&, const Json& j);
    Json networks(const string& user) const;
    void network_action(Peer&, const Json& j, const string& op);
    void refresh_network(int net);
    Json observers(const string& id) const;
    void presence(const Device& device);
    void reconcile_networks();
    void pair(Peer& a, Peer& b);
    void unpair(Peer& p, const string& sid);
    void update_services(int net, const string& guest, const string& target);
    void leave(Peer&);
    Json state(const Peer&);
    Peer* counterpart(const Peer& p, const string& sid) const;
    void relay(Peer& p, const Json& j);
    bool relay_allowed{};

public:
    Hub(Store& db, string domain, bool initial_relay = false)
        : db(db)
        , domain(std::move(domain))
        , relay_allowed(number(db.one("SELECT enabled FROM relay_policy WHERE id=1"), "enabled", initial_relay ? 1 : 0) == 1) {}

    Relays relays;
    int stun_port{};
    string stun_server, stun_address, stun_address6;

    void update_stun(string address, bool v6);

    string stun_endpoint_name() const {
        if (!stun_server.empty())
            return stun_server;
        return stun_port ? domain + ":" + std::to_string(stun_port) : "";
    }

    std::function<void(const string&)> stop_streams;
    std::function<bool(const Route&)> start_mapping;
    // Times route checks only. Sessions and calls stay on the wall clock; tests replace this one.
    std::function<int64_t()> route_clock = now;
    void arrived(const Route& route, bool allowed);
    void attach(const std::shared_ptr<Peer>& peer, Device d);
    void visit(const std::shared_ptr<Peer>& peer, const Json& auth, const string& source);
    void serve(const std::shared_ptr<Peer>& peer, const Json& auth, const string& source);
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
