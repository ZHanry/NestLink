#pragma once
#include "channel.hpp"
#include <map>
#include <set>

namespace nl::win {
// Both endpoints enforce the same service rule. Only requests may open return
// paths, which are scoped to a client port, service port, protocol and peer.
class ServicePolicy {
    using Rule = std::pair<int, int>;
    std::set<Rule> services;
    std::map<std::pair<Rule, int>, Clock::time_point> flows;
    std::mutex lock;
    bool full{}, provider{};

public:
    ServicePolicy(const string& role, const Json& rules);
    bool permit(string_view packet, bool sending);
    bool may_connect(int port, int protocol = 6) const;
};

enum class UdpCheck { idle, waiting, sent, received, no_request, no_reply };

struct Connectivity {
    bool checked{}, reachable{}, direct{}, relayed{}, conflict{}, relay_off{}, relay_failed{};
    int latency{}, udp_port{};
    UdpCheck udp = UdpCheck::idle;
    bool operator==(const Connectivity&) const = default;
};

class Mesh {
    struct Member;
    mutable std::mutex lock;
    std::map<string, std::shared_ptr<Member>> members;
    std::shared_ptr<Member> peer(const string& id) const;
    const Identity identity;
    const string device, user;
    IceOptions ice;
    const IP local;
    const int network;
    Channel::Signaler forward;
    Channel::Receiver deliver;
    Tasks* tasks{};
    std::shared_ptr<Link> gateway;

public:
    Mesh(const Identity& identity, string id, string user, IceOptions ice, IP local, int network,
         Channel::Signaler forward, Channel::Receiver deliver, Tasks* tasks = nullptr);
    ~Mesh();

    void set_gateway(std::shared_ptr<Link> link) { gateway = std::move(link); }

    void relay_ticket(const Json& event, const string& address);
    Json invitation(const Json& event);
    bool begin(const Json& event);
    void configure(const IceOptions& options, IceChange change);
    void remove(const string& sid);
    void stop();
    bool receive(string_view data);
    bool send(string packet);

    struct Poll {
        bool changed{};
        unsigned interval{500};
    };

    Poll tick();
    void probe(const string& id);
    bool observe_udp(const string& id, int service);
    Connectivity status(const string& id) const;
    std::optional<IP> destination(const string& id, int port) const;
};

string service_check(IP local, IP remote, int port);
} // namespace nl::win
