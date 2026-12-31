#include "mesh.hpp"

namespace nl::win {
struct Mesh::Member {
    const string id, sid, key, nonce, role;
    const IP address;
    ServicePolicy policy;
    std::shared_ptr<Channel> channel;
    std::mutex lock;
    Clock::time_point next{}, sent{}, pairing_until = Clock::now() + 10s, observe_until{};
    std::atomic<bool> observing{};
    std::array<unsigned short, 8> ports{};
    unsigned cursor{};
    string challenge, pending_answer;
    Connectivity progress{}, shown{};

    Member(const Json& event, IP peer)
        : id(str(event, "id"))
        , sid(str(event, "sid"))
        , key(str(event, "publicKey"))
        , nonce(utf8(random_name()))
        , role(str(event, "role"))
        , address(peer)
        , policy(role, event.at("services")) {}

    // Watch only real traffic for the selected service. No generated datagrams,
    // packet contents, host port enumeration or log of other applications.
    void observe(string_view bytes, bool sending) {
        if (!observing || bytes.size() < 28 || bytes[9] != 17)
            return;
        auto b = reinterpret_cast<const unsigned char*>(bytes.data());
        auto word = [&](int at) { return static_cast<unsigned short>(b[at] * 256 + b[at + 1]); };
        if ((word(6) & 0xbfff) || word(24) != bytes.size() - 20)
            return;
        auto client = word(sending ? 20 : 22);
        auto service = word(sending ? 22 : 20);
        std::lock_guard guard(lock);
        if (!observing || !client || service != progress.udp_port || Clock::now() >= observe_until)
            return;
        if (sending) {
            ports[cursor++ % ports.size()] = client;
            progress.udp = UdpCheck::sent;
        } else if (std::find(ports.begin(), ports.end(), client) != ports.end()) {
            progress.udp = UdpCheck::received;
            ports.fill(0);
            observing = false;
        }
    }

    void received(string bytes, IP local, const Channel::Receiver& deliver) {
        if (bytes.size() == 17 && bytes[0] == 'Q') {
            bytes[0] = 'A';
            // The peer's first request can follow its nomination marker
            // before our next UI tick publishes the same selected channel.
            if (!channel->connected()) {
                std::lock_guard guard(lock);
                pending_answer = std::move(bytes);
            } else
                channel->send(bytes);
        } else if (bytes.size() == 17 && bytes[0] == 'A') {
            std::lock_guard guard(lock);
            if (string_view(bytes).substr(1) != challenge)
                return;
            challenge.clear();
            progress.checked = progress.reachable = true;
            auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - sent);
            progress.latency = std::max(1, static_cast<int>(delay.count()));
        } else if (bytes.starts_with('I') && channel->connected()) {
            auto payload = string_view(bytes).substr(1);
            IP source{};
            if (packet(payload, local, false, &source) && source == address &&
                policy.permit(payload, false)) {
                observe(payload, false);
                deliver(string(payload));
            }
        }
    }

    bool tick() {
        if (!channel) {
            std::lock_guard guard(lock);
            if (Clock::now() < pairing_until || progress.checked)
                return false;
            progress.checked = true;
            return true;
        }
        channel->tick();
        auto now = Clock::now();
        string ping, answer;
        bool changed = false, stalled = false;
        {
            std::lock_guard guard(lock);
            if (observing && now >= observe_until) {
                progress.udp = progress.udp == UdpCheck::sent ? UdpCheck::no_reply : UdpCheck::no_request;
                ports.fill(0);
                observing = false;
            }
            // The other peer answers on its UI tick. Allow the same brief
            // scheduling stalls as a confirmed direct channel.
            if (!challenge.empty() && now - sent >= 7500ms) {
                // A bulk transfer may delay this application probe. The relay
                // has its own priority heartbeat and bounded stall timeout.
                stalled = progress.direct;
                progress.checked = true;
                progress.reachable = false;
                challenge.clear();
                next = now;
            }
            bool connected = channel->connected() && !stalled;
            const auto& phase = channel->phase();
            progress.conflict = phase == "conflict";
            progress.relay_off = phase == "relay_off";
            progress.relay_failed = phase == "relay_failed";
            if (progress.direct != (connected && channel->direct()) ||
                progress.relayed != (connected && channel->relayed())) {
                progress.direct = connected && channel->direct();
                progress.relayed = connected && channel->relayed();
                challenge.clear();
                progress.checked = progress.reachable = false;
                next = now;
            }
            if (!connected)
                progress.checked = phase == "failed" || phase == "disabled" || progress.relay_failed ||
                                   progress.relay_off || progress.conflict;
            if (connected)
                answer.swap(pending_answer);
            else if (phase != "heartbeat")
                pending_answer.clear();
            if (connected && now >= next && challenge.empty()) {
                challenge = utf8(random_name()).substr(0, 16);
                ping = "Q" + challenge;
                sent = now;
                next = now + 10s;
            }
            if (progress != shown) {
                shown = progress;
                changed = true;
            }
        }
        if (stalled)
            channel->interrupt();
        if (!answer.empty())
            channel->send(answer);
        if (!ping.empty())
            channel->send(ping);
        return changed;
    }
};

Mesh::Mesh(const Identity& identity, string id, string user, IceOptions options, IP local, int network,
           Channel::Signaler forward, Channel::Receiver deliver, Tasks* tasks)
    : identity(identity)
    , device(std::move(id))
    , user(std::move(user))
    , ice(std::move(options))
    , local(local)
    , network(network)
    , forward(std::move(forward))
    , deliver(std::move(deliver))
    , tasks(tasks) {}

Mesh::~Mesh() {
    stop();
}

std::shared_ptr<Mesh::Member> Mesh::peer(const string& id) const {
    std::lock_guard guard(lock);
    for (auto& [key, m] : members)
        if (m->id == id)
            return m;
    return {};
}

Json Mesh::invitation(const Json& event) {
    auto sid = str(event, "sid"), id = str(event, "id"), key = str(event, "publicKey"),
         other = str(event, "user");
    auto ip = parse_ip(str(event, "ip"));
    check(number(event, "network") == network && hex_id(sid) && hex_id(id) && id != device &&
              username(other) && (other == user) == (str(event, "role") == "member") && hex_id(key, 130) &&
              key.starts_with("04") && key != identity.public_key && ip && *ip != local &&
              std::equal(local.begin(), local.begin() + 3, ip->begin()) && event.contains("services"),
          "identity");
    auto member = std::make_shared<Member>(event, *ip);
    std::lock_guard guard(lock);
    check(members.size() < max_devices && !members.contains(sid), "policy");
    for (auto& [existing, m] : members)
        check(m->id != id && m->address != *ip, "policy");
    members[sid] = member;
    return {{"op", "pair_ready"}, {"sid", sid}, {"nonce", member->nonce}};
}

bool Mesh::begin(const Json& event) {
    auto sid = str(event, "sid"), nonce = str(event, "nonce"), remote = str(event, "peerNonce");
    std::lock_guard guard(lock);
    auto it = members.find(sid);
    if (it == members.end())
        return false;
    auto& m = it->second;
    if (m->channel || m->nonce != nonce || !hex_id(remote, 32))
        return false;
    bool first = device < m->id;
    auto mine = nonce + "/" + format_ip(local), theirs = remote + "/" + format_ip(m->address);
    string context = "network/" + std::to_string(network) + "/" + sid + "/" +
                     (first ? mine + "/" + theirs : theirs + "/" + mine);
    m->channel = std::make_shared<Channel>(
        identity, m->key, context, device, m->id,
        [send = forward, prefix = "P" + sid](string envelope) { return send(prefix + envelope); },
        [owner = std::weak_ptr<Member>(m), ip = local, deliver = deliver](string data) {
            if (auto active = owner.lock())
                active->received(std::move(data), ip, deliver);
        });
    // Only an authenticated, authorized member pair reaches begin(). Its
    // service policy still applies to every packet regardless of route.
    if (tasks && ice.smart && ice.policy != "system")
        m->channel->paired_retry(paired_udp::make_retry(*tasks,
                                                        std::make_shared<paired_udp::DirectSession>(),
                                                        identity, m->key, context, device, m->id));
    if (gateway && tasks)
        m->channel->set_relay([session = gateway, sid](const string& tag) {
            return session->tell({{"op", "relay"}, {"sid", sid}, {"tag", tag}});
        });
    m->channel->begin(first, ice);
    return true;
}

void Mesh::relay_ticket(const Json& event, const string& address) {
    std::shared_ptr<Channel> channel;
    {
        std::lock_guard guard(lock);
        if (auto it = members.find(str(event, "sid")); it != members.end())
            channel = it->second->channel;
    }
    if (channel && tasks)
        channel->relay_ticket(event, identity, address, *tasks);
}

void Mesh::configure(const IceOptions& options, IceChange change) {
    const bool disabled = ice.smart && !options.smart;
    ice = options;
    std::vector<std::shared_ptr<Channel>> active;
    {
        std::lock_guard guard(lock);
        for (auto& [key, member] : members)
            if (member->channel)
                active.push_back(member->channel);
    }
    for (auto& channel : active) {
        if (disabled)
            channel->paired_retry(nullptr);
        channel->set_route(ice.route, ice.relay_allowed);
        channel->configure(ice, change);
    }
}

void Mesh::remove(const string& sid) {
    std::shared_ptr<Member> m;
    {
        std::lock_guard guard(lock);
        auto it = members.find(sid);
        if (it == members.end())
            return;
        m = it->second;
        members.erase(it);
    }
    if (m->channel)
        m->channel->stop();
}

void Mesh::stop() {
    decltype(members) old;
    {
        std::lock_guard guard(lock);
        old.swap(members);
    }
    for (auto& [id, m] : old)
        if (m->channel)
            m->channel->stop();
}

bool Mesh::receive(string_view message) {
    if (!signal_packet(message) || message.front() != 'P')
        return true;
    std::shared_ptr<Channel> active;
    {
        std::lock_guard guard(lock);
        auto it = members.find(string(message.substr(1, sid_size)));
        if (it == members.end())
            return false;
        active = it->second->channel;
    }
    if (!active)
        return false;
    active->receive(message.substr(1 + sid_size));
    return true;
}

bool Mesh::send(string bytes) {
    IP dest{};
    if (!packet(bytes, local, true, &dest))
        return false;
    std::shared_ptr<Member> target;
    {
        std::lock_guard guard(lock);
        for (auto& [id, m] : members)
            if (m->address == dest && m->channel) {
                target = m;
                break;
            }
    }
    if (!target || !target->channel->connected() || !target->policy.permit(bytes, true))
        return false;
    target->observe(bytes, true);
    return target->channel->send("I" + bytes);
}

Mesh::Poll Mesh::tick() {
    // Session lifecycle is owned by the UI thread. Adapter and signaling threads only read the index.
    std::vector<std::shared_ptr<Member>> list;
    {
        std::lock_guard guard(lock);
        for (auto& [id, m] : members)
            list.push_back(m);
    }
    Poll result;
    for (auto& m : list) {
        result.changed |= m->tick();
        if (m->channel)
            result.interval = std::min(result.interval, m->channel->poll_ms());
    }
    return result;
}

void Mesh::probe(const string& id) {
    if (auto m = peer(id)) {
        if (m->channel && m->channel->phase() == "failed")
            m->channel->configure(ice, IceChange::restart);
        else if (m->channel && m->channel->phase() == "relay_failed")
            m->channel->retry_route();
        std::lock_guard guard(m->lock);
        m->next = {};
        m->challenge.clear();
        m->progress.checked = m->progress.reachable = false;
    }
}

bool Mesh::observe_udp(const string& id, int service) {
    auto m = peer(id);
    if (!m || !m->channel || !m->policy.may_connect(service, 17))
        return false;
    std::lock_guard guard(m->lock);
    m->ports.fill(0);
    m->cursor = 0;
    m->progress.udp = UdpCheck::waiting;
    m->progress.udp_port = service;
    m->observe_until = Clock::now() + 15s;
    m->observing = true;
    return true;
}

Connectivity Mesh::status(const string& id) const {
    if (auto m = peer(id)) {
        std::lock_guard guard(m->lock);
        return m->progress;
    }
    return {};
}

std::optional<IP> Mesh::destination(const string& id, int port) const {
    auto m = peer(id);
    if (m && m->channel && m->policy.may_connect(port))
        return m->address;
    return {};
}
} // namespace nl::win
