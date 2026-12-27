// Standalone test tool, excluded from the installer. With no arguments the normal build only
// runs offline tests. An explicit pair of numeric endpoints enables at most 12 Binding requests.
// --pool holds three simultaneous sockets while contacting the two authorized services.
// --hairpin with one operator-owned service enables at most 9, plus 8 random markers that only go
// between three sockets of this process.
// The result contains no addresses, port numbers, credentials, or packet data.
#include "udp_binding.hpp"
#include <bit>
#include <iostream>

namespace nl::win::udp_compare {
using Reply = std::vector<uint8_t>;
using Request = std::array<uint8_t, 20>;
using Timeout = std::chrono::milliseconds;
constexpr Timeout max_timeout = 3000ms;

enum class Outcome {
    ok,
    timeout,
    rejected,
    reply_from_other,
    error,
    budget,
    random_error,
    send_error,
    wait_error,
    read_error
};
enum class Setup { ready, socket, exclusive, bind, local, nonblocking, pin };
enum class Verdict { same, different_port, different_address, unstable, inconclusive };

struct Probe {
    Outcome outcome{Outcome::error};
    int ms{-1};
    std::optional<bool> port_preserved; // Set only for Outcome::ok.
    bool sent{}, reset{}, other_reply{};
};

struct Sequence {
    Verdict verdict{Verdict::inconclusive};
    std::array<Probe, 3> probes;
};

struct Report {
    std::array<Sequence, 2> adapter, system; // ABA, then BAB.
};

// Endpoints stay inside the measurement; a Report never contains one.
using Servers = std::array<Endpoint, 2>;

struct Sample {
    Probe result{Outcome::timeout};
    Mapping mapping;
};

bool usable(const Interface& card) {
    return card.physical() && card.index && source_address(card.address) && !fake_ip(card.address);
}

// The text must have passed source_address().
IP ipv4(string_view text) {
    IP result{};
    for (auto& part : result) {
        const auto dot = text.find('.');
        part = static_cast<uint8_t>(decimal(text.substr(0, dot)));
        text.remove_prefix(dot == string_view::npos ? text.size() : dot + 1);
    }
    return result;
}

// Canonical public unicast "IP:port" only. A name is refused, never resolved.
std::optional<Endpoint> server(string_view text) {
    const auto host = text.substr(0, text.find(':'));
    if (!stun_endpoint(text) || !public_stun_ip(host))
        return {};
    const auto ip = ipv4(host);
    if (format_ip(ip) != host)
        return {};
    return Endpoint{ip, static_cast<uint16_t>(decimal(text.substr(host.size() + 1)))};
}

std::optional<Servers> servers(string_view a, string_view b) {
    const auto first = server(a), second = server(b);
    if (!first || !second || first->ip == second->ip)
        return {};
    return Servers{*first, *second};
}

// Feed one datagram to a probe. True once the server that was asked has answered, usably or not.
bool settle(Sample& sample, Bytes reply, const Request& request, const Endpoint& source,
            const Endpoint& asked, const Endpoint& other) {
    if (reply.size() < request.size() || !std::equal(request.begin() + 4, request.end(), reply.begin() + 4))
        return false; // Unrelated, or a late reply to an earlier request.
    const auto mapping = xor_mapped(reply);
    if (source == asked) {
        sample.result.outcome = mapping ? Outcome::ok : Outcome::rejected;
        sample.mapping = mapping;
    } else if (source == other && mapping) {
        sample.result.other_reply = true; // Keep the observation even if the expected reply follows.
        sample.result.outcome = Outcome::reply_from_other; // Its mapping is discarded.
    }
    return source == asked;
}

Verdict judge(const Mapping& first, const Mapping& middle, const Mapping& last) {
    if (!first || !middle || !last)
        return Verdict::inconclusive;
    if (first != last)
        return Verdict::unstable;
    if (first == middle)
        return Verdict::same;
    return first->ip == middle->ip ? Verdict::different_port : Verdict::different_address;
}

// Hairpin trial. R, P and Q are three live sockets of this process behind one NAT.
constexpr Timeout listen_time = 1000ms, prompt_time = 250ms;
constexpr unsigned early_markers = 3, max_markers = 8, max_reads = 64;
using Marker = std::array<uint8_t, 16>;
using Trio = std::array<Mapping, 3>; // R, P, Q.

enum class Fault { none, mapping, source, late, error };
enum class Delivery { all, none, inconclusive };

struct Sent {
    Marker tag{};
    Endpoint source; // The sender's confirmed mapping.
    size_t to{};
    Clock::time_point time;
    bool received{};
};

struct Hairpin {
    Fault fault{Fault::error};
    unsigned control{}, early{}, contact{}; // Exact receipts, out of 2, early_markers and 2.
};

// One public IP with three ports. It must be neither this computer's own address, which would not
// leave the host, nor the server's.
bool separate(const Trio& found, const IP& local, const IP& asked) {
    const auto& [r, p, q] = found;
    return r && p && q && r->ip == p->ip && r->ip == q->ip && r->port != p->port && r->port != q->port &&
           p->port != q->port && r->ip != local && r->ip != asked;
}

// Feed one datagram that reached socket `at`. Unrelated data is ignored; a marker of ours must be
// exact, prompt, on the right socket and from the sender's confirmed mapping.
Fault receive(std::span<Sent> sent, Bytes data, size_t at, const Endpoint& source, Clock::time_point now) {
    for (auto& item : sent) {
        if (!std::equal(data.begin(), data.end(), item.tag.begin(), item.tag.end()))
            continue;
        if (item.to != at || source != item.source)
            return Fault::source;
        if (now - item.time > prompt_time)
            return Fault::late;
        item.received = true;
    }
    return Fault::none;
}

// The early count means something only if every control around it held. Partial loss is ambiguous.
Delivery conclude(const Hairpin& run) {
    if (run.fault != Fault::none || run.control != 2 || run.contact != 2 ||
        (run.early && run.early != early_markers))
        return Delivery::inconclusive;
    return run.early ? Delivery::all : Delivery::none;
}

namespace {
struct Socket {
    SOCKET value = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Socket() = default;
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    ~Socket() {
        if (value != INVALID_SOCKET)
            closesocket(value);
    }
};

sockaddr_in socket_address(const Endpoint& endpoint) {
    sockaddr_in result{};
    result.sin_family = AF_INET;
    result.sin_addr = std::bit_cast<IN_ADDR>(endpoint.ip);
    result.sin_port = htons(endpoint.port);
    return result;
}

bool pin(SOCKET sock, unsigned index) {
    // As client/rtc/probe.c: Winsock takes the IPv4 index in network byte order, but returns host order.
    DWORD value = htonl(index), observed = 0;
    int size = sizeof(observed);
    return !setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char*>(&value), sizeof(value)) &&
           !getsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char*>(&observed), &size) &&
           observed == index;
}

// Bind, pin and make nonblocking. Returns the local port, or zero on any failure.
uint16_t prepare(SOCKET sock, const Interface* card, Setup* failure = nullptr) {
    auto fail = [&](Setup stage) -> uint16_t {
        if (failure)
            *failure = stage;
        return 0;
    };
    if (sock == INVALID_SOCKET)
        return fail(Setup::socket);
    auto local = socket_address({card ? ipv4(card->address) : IP{}, 0});
    const auto address = reinterpret_cast<sockaddr*>(&local);
    int size = sizeof(local);
    u_long nonblocking = 1;
    if (::bind(sock, address, size))
        return fail(Setup::bind);
    if (getsockname(sock, address, &size) || !local.sin_port)
        return fail(Setup::local);
    if (ioctlsocket(sock, FIONBIO, &nonblocking))
        return fail(Setup::nonblocking);
    if (card && !pin(sock, card->index))
        return fail(Setup::pin);
    return ntohs(local.sin_port);
}

Sample probe(SOCKET sock, const Endpoint& asked, const Endpoint& other, Timeout timeout,
             Clock::time_point budget = Clock::time_point::max()) {
    Sample sample;
    auto start = Clock::now();
    auto finish = [&](Outcome outcome, Clock::time_point at = Clock::now()) {
        sample.result.outcome = outcome;
        sample.result.ms = int(std::chrono::duration_cast<Timeout>(at - start).count());
        return sample;
    };
    if (start >= budget)
        return finish(Outcome::budget);
    Request request{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
    if (BCryptGenRandom(nullptr, request.data() + 8, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return finish(Outcome::random_error);
    std::vector<uint8_t> buffer(max_datagram);
    const auto to = socket_address(asked);
    start = Clock::now();
    if (start >= budget)
        return finish(Outcome::budget);
    const auto deadline = std::min(start + timeout, budget);
    auto expired = [&] { return finish(deadline == budget ? Outcome::budget : sample.result.outcome); };
    if (sendto(sock, reinterpret_cast<char*>(request.data()), sizeof(request), 0,
               reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == SOCKET_ERROR)
        return finish(Outcome::send_error);
    sample.result.sent = true;
    for (;;) {
        const auto left = std::chrono::ceil<std::chrono::microseconds>(deadline - Clock::now()).count();
        if (left <= 0)
            return expired();
        const timeval wait{static_cast<long>(left / 1000000), static_cast<long>(left % 1000000)};
        fd_set ready{1, {sock}};
        const int received = select(0, &ready, nullptr, nullptr, &wait);
        if (received == SOCKET_ERROR)
            return finish(Outcome::wait_error);
        if (!received)
            continue;
        sockaddr_in from{};
        int length = sizeof(from);
        const int size = recvfrom(sock, reinterpret_cast<char*>(buffer.data()), int{max_datagram}, 0,
                                  reinterpret_cast<sockaddr*>(&from), &length);
        if (size == SOCKET_ERROR) {
            // Windows reports ICMP errors here, possibly for an earlier send. They answer nothing.
            const int code = WSAGetLastError();
            if (code == WSAECONNRESET || code == WSAENETRESET) {
                sample.result.reset = true;
                continue;
            }
            if (code == WSAEWOULDBLOCK)
                continue;
            return finish(Outcome::read_error);
        }
        // Bound the actual observation, including scheduler delay after select.
        const auto observed = Clock::now();
        if (observed >= deadline)
            return expired();
        const Endpoint source{std::bit_cast<IP>(from.sin_addr), ntohs(from.sin_port)};
        if (settle(sample, Bytes(buffer.data(), size), request, source, asked, other))
            return finish(sample.result.outcome, observed);
    }
}

// One fresh socket for all three requests: ABA, or BAB when reversed.
Sequence measure(const Servers& pair, const Interface* card, bool reversed, Timeout timeout) {
    Sequence result;
    Socket sock;
    const auto port = prepare(sock.value, card);
    if (!port)
        return result; // Never fall back to another path.
    std::array<Mapping, 3> mappings;
    for (size_t i = 0; i < mappings.size(); ++i) {
        const size_t asked = (i == 1) != reversed ? 1 : 0;
        const auto sample = probe(sock.value, pair[asked], pair[1 - asked], timeout);
        mappings[i] = sample.mapping;
        result.probes[i] = sample.result;
        if (sample.mapping)
            result.probes[i].port_preserved = sample.mapping->port == port;
    }
    result.verdict = judge(mappings[0], mappings[1], mappings[2]);
    return result;
}

struct Trial {
    std::array<Socket, 3> sockets;
    Trio mapped;
    std::vector<Sent> sent;
    Fault fault{Fault::none};

    // One request per socket. Only the server that was asked may answer.
    Trio mappings(const Endpoint& asked) const {
        Trio found;
        for (size_t i = 0; i < found.size(); ++i) {
            found[i] = probe(sockets[i].value, asked, asked, listen_time).mapping;
            if (!found[i])
                break;
        }
        return found;
    }

    // Always listens on all three sockets for the whole window, so a late or stray marker is noticed.
    void collect() {
        std::array<uint8_t, sizeof(Marker) + 1> buffer; // A longer datagram cannot pass for a marker.
        const auto deadline = Clock::now() + listen_time;
        for (unsigned reads = 0; reads < max_reads;) {
            const auto left =
                std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now()).count();
            if (left <= 0)
                return;
            const timeval wait{static_cast<long>(left / 1000000), static_cast<long>(left % 1000000)};
            fd_set ready{3, {sockets[0].value, sockets[1].value, sockets[2].value}};
            if (select(0, &ready, nullptr, nullptr, &wait) == SOCKET_ERROR)
                break;
            for (size_t at = 0; at < sockets.size(); ++at) {
                if (!FD_ISSET(sockets[at].value, &ready))
                    continue;
                ++reads;
                sockaddr_in from{};
                int length = sizeof(from);
                const int size =
                    recvfrom(sockets[at].value, reinterpret_cast<char*>(buffer.data()), int{sizeof(buffer)},
                             0, reinterpret_cast<sockaddr*>(&from), &length);
                if (size == SOCKET_ERROR) {
                    // Ignore non-markers. An ICMP error makes a loss measurement ambiguous.
                    const int code = WSAGetLastError();
                    if (code == WSAEWOULDBLOCK || code == WSAEMSGSIZE)
                        continue;
                    fault = Fault::error;
                    return;
                }
                const Endpoint source{std::bit_cast<IP>(from.sin_addr), ntohs(from.sin_port)};
                fault = receive(sent, Bytes(buffer.data(), size), at, source, Clock::now());
                if (fault != Fault::none)
                    return;
            }
        }
        fault = Fault::error; // select() failed, or too much unrelated traffic to trust a count.
    }

    // Send fresh markers to a confirmed mapping and return how many arrived. Sends nothing after a fault.
    unsigned step(size_t from, size_t to, unsigned count = 1) {
        if (fault != Fault::none)
            return 0;
        const auto first = sent.size();
        const auto target = socket_address(*mapped[to]);
        for (unsigned i = 0; i < count; ++i) {
            Sent item{{}, *mapped[from], to};
            if (sent.size() >= max_markers || BCryptGenRandom(nullptr, item.tag.data(), sizeof(item.tag),
                                                              BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
                fault = Fault::error;
                return 0;
            }
            item.time = Clock::now();
            sent.push_back(item);
            if (sendto(sockets[from].value, reinterpret_cast<const char*>(item.tag.data()),
                       sizeof(item.tag), 0, reinterpret_cast<const sockaddr*>(&target),
                       sizeof(target)) == SOCKET_ERROR) {
                fault = Fault::error;
                return 0;
            }
        }
        collect();
        return static_cast<unsigned>(std::count_if(sent.begin() + static_cast<ptrdiff_t>(first), sent.end(),
                                                   [](const Sent& item) { return item.received; }));
    }
};
} // namespace

// At most 9 STUN requests and 8 markers, none retried, within about 15 seconds. Returns nothing, and
// sends nothing, if an argument is refused. A failed control ends the trial early.
std::optional<Hairpin> hairpin(string_view service, const Interface& card) {
    const auto asked = server(service);
    if (!asked || !usable(card))
        return {};
    constexpr size_t R = 0, P = 1, Q = 2;
    Hairpin result;
    Trial trial;
    for (const auto& sock : trial.sockets)
        if (!prepare(sock.value, &card))
            return result;
    // Discover, then confirm, before any marker is sent.
    result.fault = Fault::mapping;
    trial.mapped = trial.mappings(*asked);
    if (!separate(trial.mapped, ipv4(card.address), asked->ip) || trial.mappings(*asked) != trial.mapped)
        return result;
    // The first marker only opens R towards P. P may filter it, so its receipt is not required.
    trial.step(R, P);
    result.control = trial.step(P, R);
    if (result.control)
        result.control += trial.step(R, P);
    if (result.control == 2) {
        // R has contacted this public IP, through P's port, but has never sent anything to Q's port.
        result.early = trial.step(Q, R, early_markers);
        result.contact = trial.step(R, Q);
        if (result.contact)
            result.contact += trial.step(Q, R);
    }
    result.fault = trial.fault;
    if (result.fault == Fault::none && result.contact == 2 && trial.mappings(*asked) != trial.mapped)
        result.fault = Fault::mapping;
    return result;
}

// All three sockets remain open for both passes. Recording B in a different
// order distinguishes overlap by socket from overlap by allocation rank.
enum class PoolState { missing, changed, split, duplicate, valid };

struct Pool {
    PoolState state{PoolState::missing};
    int same{}, rank{}, other{};
};

constexpr size_t pool_offset = 1;
constexpr Timeout pool_window = 2000ms, pool_budget = 12000ms;

// Order within each pass: A0 A1 A2 B1 B2 B0. Only labels, never endpoints,
// survive the comparison. Keep the v1 one-second cut as a separate observation.
struct Position {
    size_t server, socket;
};

constexpr Position position(size_t i) {
    const auto server = (i / 3) % 2;
    return {server, (i + server * pool_offset) % 3};
}

struct PoolReport {
    Pool comparison;
    std::array<Probe, 12> steps{};
    size_t attempted{}, sent{}, preparing{};
    Setup setup{Setup::ready};
    int elapsed_ms{};

    bool prompt() const {
        return attempted == steps.size() && std::all_of(steps.begin(), steps.end(), [](const auto& p) {
                   return p.outcome == Outcome::ok && p.ms >= 0 && p.ms < listen_time.count();
               });
    }
};

Pool compare_pool(const Trio& a, const Trio& b, const Trio& again_a, const Trio& again_b) {
    for (const auto* set : {&a, &b, &again_a, &again_b})
        for (const auto& m : *set)
            if (!m)
                return {};
    if (a != again_a || b != again_b)
        return {PoolState::changed};
    for (const auto* set : {&a, &b}) {
        for (const auto& m : *set) {
            if (m->ip != a[0]->ip)
                return {PoolState::split};
            if (std::count(set->begin(), set->end(), m) != 1)
                return {PoolState::duplicate};
        }
    }
    Pool result{PoolState::valid};
    for (size_t i = 0; i < a.size(); ++i)
        for (size_t j = 0; j < b.size(); ++j)
            if (a[i] == b[j]) {
                if (i == j)
                    ++result.same;
                else if ((i + pool_offset) % b.size() == j)
                    ++result.rank;
                else
                    ++result.other;
            }
    return result;
}

// No datagram is sent to a learned mapping. Only two explicitly supplied
// STUN services are contacted. A repeated pass is a control, not a new sample.
PoolReport pool_trial(const Servers& pair, const Interface& card) {
    PoolReport report;
    const auto start = Clock::now();
    std::array<Socket, 3> sockets;
    for (size_t i = 0; i < sockets.size(); ++i) {
        const auto sock = sockets[i].value;
        const BOOL exclusive = TRUE;
        if (sock == INVALID_SOCKET)
            report.setup = Setup::socket;
        else if (setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                            reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)))
            report.setup = Setup::exclusive;
        else if (prepare(sock, &card, &report.setup))
            continue;
        report.preparing = i;
        return report; // Never send from a partially prepared pool.
    }
    std::array<Trio, 4> samples;
    for (size_t i = 0; i < report.steps.size(); ++i) {
        const auto [target, index] = position(i);
        auto sample =
            probe(sockets[index].value, pair[target], pair[1 - target], pool_window, start + pool_budget);
        report.steps[report.attempted++] = sample.result;
        report.sent += sample.result.sent;
        report.elapsed_ms = int(std::chrono::duration_cast<Timeout>(Clock::now() - start).count());
        if (!sample.mapping)
            return report;
        samples[i / 3][index] = sample.mapping;
    }
    report.comparison = compare_pool(samples[0], samples[1], samples[2], samples[3]);
    return report;
}

// The original single-socket comparison. Blocks for up to 12 timeouts. Returns
// nothing, and sends nothing, if an argument is refused. The card must come from a recent
// network_interfaces() call.
std::optional<Report> compare(string_view a, string_view b, const Interface& card, Timeout timeout) {
    const auto pair = servers(a, b);
    if (!pair || !usable(card) || timeout <= 0ms || timeout > max_timeout)
        return {};
    Report report;
    for (size_t i = 0; i < 2; ++i) {
        report.adapter[i] = measure(*pair, &card, i == 1, timeout);
        report.system[i] = measure(*pair, nullptr, i == 1, timeout);
    }
    return report;
}

// Offline and deterministic. Throws Failure naming the first case that does not hold.
void self_test() {
    using enum Outcome;
    // Arbitrary public addresses, used only as data.
    const Endpoint a{{11, 1, 1, 1}, 3478}, b{{11, 2, 2, 2}, 3479}, home{{11, 3, 3, 3}, 0x1234};
    const auto pair = servers("11.1.1.1:3478", "11.2.2.2:3479");
    check(pair && (*pair)[0] == a && (*pair)[1] == b, "servers");
    check(!servers("11.1.1.1:3478", "11.1.1.1:3479"), "equal addresses");
    for (const char* text : {"",
                             "11.1.1.1",
                             "11.1.1.1:0",
                             "11.1.1.1:65536",
                             "11.1.1.1:03478",
                             "11.1.1.1:3478 ",
                             "11.1.1:3478",
                             "011.1.1.1:3478",
                             "stun.example.org:3478",
                             "stun:11.1.1.1:3478",
                             "[::1]:3478",
                             "0.0.0.0:3478",
                             "10.0.0.1:3478",
                             "100.64.0.1:3478",
                             "127.0.0.1:3478",
                             "169.254.1.1:3478",
                             "172.16.0.1:3478",
                             "192.168.1.1:3478",
                             "198.18.0.1:3478",
                             "224.0.0.1:3478",
                             "255.255.255.255:3478"})
        check(!server(text), "refused server");
    check(usable({.address = "192.168.1.2", .kind = "ethernet", .index = 7}), "hardware adapter");
    check(!usable({.address = "192.168.1.2", .kind = "tun", .index = 7}), "virtual adapter");
    check(!usable({.address = "192.168.1.2", .kind = "wifi"}), "adapter without index");

    const Request request{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const auto changed = [](Reply data, size_t at, uint8_t value) {
        data[at] = value;
        return data;
    };
    const auto add = [](Reply data, uint8_t high, uint8_t low, const Reply& body) {
        data.insert(data.end(), {high, low, 0, static_cast<uint8_t>(body.size())});
        data.insert(data.end(), body.begin(), body.end());
        data.resize((data.size() + 3) & ~size_t{3});
        data[3] = static_cast<uint8_t>(data.size() - 20);
        return data;
    };
    const auto expect = [&](const char* why, Outcome outcome, const Reply& reply, const Endpoint& source,
                            Sample sample = {}) {
        const bool done = settle(sample, reply, request, source, a, b);
        check(done == (outcome == ok || outcome == rejected) && sample.result.outcome == outcome &&
                  sample.mapping == (outcome == ok ? Mapping(home) : Mapping()),
              why);
    };
    const Reply xored{0, 1, 0x33, 0x26, 0x2a, 0x11, 0xa7, 0x41}; // home, encoded by hand.
    const Reply bare = changed(Reply(request.begin(), request.end()), 0, 1);
    const Reply good = add(bare, 0, 0x20, xored);
    expect("accepted", ok, good, a);
    expect("tolerated", ok, add(add(add(bare, 0x80, 0x22, {1}), 0, 1, {1, 2}), 0, 0x20, xored), a);
    expect("no mapping", rejected, bare, a);
    expect("plain mapping only", rejected, add(bare, 0, 1, xored), a);
    expect("duplicate mapping", rejected, add(good, 0, 0x20, xored), a);
    expect("peer address", rejected, add(good, 0, 0x12, xored), a);
    expect("peer data", rejected, add(good, 0, 0x13, {1, 2, 3, 4}), a);
    expect("unknown required", rejected, add(good, 0x7f, 0xff, {}), a);
    expect("error response", rejected, changed(good, 1, 0x11), a);
    expect("message length", rejected, changed(good, 3, 8), a);
    expect("attribute overrun", rejected, changed(good, 23, 12), a);
    expect("IPv6 family", rejected, changed(good, 25, 2), a);
    expect("short mapping", rejected, add(bare, 0, 0x20, {0, 1, 0x33, 0x26}), a);
    expect("zero port", rejected, changed(changed(good, 26, 0x21), 27, 0x12), a);
    expect("private mapping", rejected, changed(good, 28, 0x2b), a); // 10.3.3.3
    expect("stale transaction", timeout, changed(good, 19, 0), a);
    expect("wrong cookie", timeout, changed(good, 4, 0), a);
    expect("short datagram", timeout, Reply(19), a);
    expect("wrong source port", timeout, good, {a.ip, 3479});
    expect("unknown source", timeout, good, home);
    expect("unusable reply from other", timeout, bare, b);
    expect("reply from other", reply_from_other, good, b);
    Sample pending;
    check(!settle(pending, good, request, b, a, b) && pending.result.other_reply && !pending.mapping,
          "other response is observation only");
    check(settle(pending, good, request, a, a, b) && pending.result.other_reply &&
              pending.result.outcome == ok && pending.mapping == home,
          "expected reply wins without losing source observation");

    const Endpoint new_port{home.ip, 1}, new_address{b.ip, home.port};
    check(judge(home, home, home) == Verdict::same, "same");
    check(judge(home, new_port, home) == Verdict::different_port, "different port");
    check(judge(home, new_address, home) == Verdict::different_address, "different address");
    check(judge(home, home, new_port) == Verdict::unstable, "unstable");
    check(judge(home, {}, home) == Verdict::inconclusive, "inconclusive");

    const Endpoint r{home.ip, 1001}, p{home.ip, 1002}, q{home.ip, 1003};
    const Trio first{r, p, q};
    const Endpoint u{home.ip, 1004}, v{home.ip, 1005}, w{home.ip, 1006};
    auto pool_case = [&](const Trio& second, int same, int rank, int other) {
        const auto result = compare_pool(first, second, first, second);
        check(result.state == PoolState::valid && result.same == same && result.rank == rank &&
                  result.other == other,
              "pool overlap");
    };
    pool_case(first, 3, 0, 0);
    pool_case({u, v, w}, 0, 0, 0);
    pool_case({q, r, p}, 0, 3, 0); // A0=B1, A1=B2, A2=B0.
    pool_case({p, q, r}, 0, 0, 3);
    pool_case({p, r, q}, 1, 1, 1);
    pool_case({u, r, v}, 0, 1, 0);
    check(compare_pool(first, first, first, {r, p, {}}).state == PoolState::missing, "missing control");
    check(compare_pool(first, first, first, {r, p, u}).state == PoolState::changed, "mapping changed");
    const Trio split{r, p, new_address}, ambiguous{r, p, p};
    check(compare_pool(first, split, first, split).state == PoolState::split, "different public IP");
    check(compare_pool(ambiguous, first, ambiguous, first).state == PoolState::duplicate,
          "ambiguous source");

    const IP local{192, 168, 1, 2};
    check(separate({r, p, q}, local, a.ip), "separate mappings");
    check(!separate({r, p, {}}, local, a.ip), "missing mapping");
    check(!separate({r, p, p}, local, a.ip), "shared port");
    check(!separate({r, p, new_address}, local, a.ip), "two public addresses");
    check(!separate({r, p, q}, home.ip, a.ip), "untranslated host");
    check(!separate({r, p, q}, local, home.ip), "server's own address");

    // Two markers in flight: R to P, and Q to R. Only the second is ever delivered.
    const auto arrive = [&](const char* why, Fault fault, bool received, const Reply& data, size_t at,
                            const Endpoint& source, Timeout after = 1ms) {
        const Clock::time_point start{};
        std::array<Sent, 2> sent{{{{1}, r, 1, start}, {{2}, q, 0, start}}};
        check(receive(sent, data, at, source, start + after) == fault && !sent[0].received &&
                  sent[1].received == received,
              why);
    };
    const Reply marker = changed(Reply(sizeof(Marker)), 0, 2);
    arrive("exact marker", Fault::none, true, marker, 0, q);
    arrive("slowest prompt marker", Fault::none, true, marker, 0, q, prompt_time);
    arrive("late marker", Fault::late, false, marker, 0, q, prompt_time + 1ms);
    arrive("unknown marker", Fault::none, false, changed(marker, 15, 1), 0, q);
    arrive("short marker", Fault::none, false, Reply(marker.begin(), marker.end() - 1), 0, q);
    arrive("long marker", Fault::none, false, add(marker, 0, 0, {}), 0, q);
    arrive("marker from another port", Fault::source, false, marker, 0, p);
    arrive("marker from a local source", Fault::source, false, marker, 0, {local, q.port});
    arrive("marker on another socket", Fault::source, false, marker, 1, q);

    check(conclude({Fault::none, 2, 3, 2}) == Delivery::all, "all early markers");
    check(conclude({Fault::none, 2, 0, 2}) == Delivery::none, "no early marker");
    const Hairpin doubtful[]{{},
                             {Fault::none, 2, 1, 2},
                             {Fault::none, 2, 2, 2},
                             {Fault::none, 2, 4, 2},
                             {Fault::none, 1, 0, 2},
                             {Fault::none, 2, 3, 1},
                             {Fault::none, 2, 0, 0},
                             {Fault::mapping, 2, 3, 2},
                             {Fault::source, 2, 3, 2},
                             {Fault::late, 2, 0, 2},
                             {Fault::error, 2, 0, 2}};
    for (const auto& run : doubtful)
        check(conclude(run) == Delivery::inconclusive, "doubtful hairpin trial");
}
} // namespace nl::win::udp_compare

namespace {
using namespace nl;
using namespace nl::win;
namespace udp = nl::win::udp_compare;

void print(const wstring& text) {
    DWORD written{};
    if (!WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), text.c_str(), DWORD(text.size()), &written,
                       nullptr))
        std::cout << utf8(text) << std::flush;
}

const wchar_t* failure_text(udp::Outcome outcome) {
    using enum udp::Outcome;
    switch (outcome) {
        case timeout:
            return L"超时";
        case rejected:
            return L"无效回复";
        case reply_from_other:
            return L"仅另一目标回复";
        case budget:
            return L"整组时间用尽";
        case random_error:
            return L"生成请求失败";
        case send_error:
            return L"发送失败";
        case wait_error:
            return L"等待回复失败";
        case read_error:
            return L"读取回复失败";
        default:
            return L"系统错误";
    }
}

wstring summary(const udp::Sequence& line) {
    constexpr const wchar_t* verdicts[]{L"映射相同", L"映射端口不同", L"映射地址不同",
                                        L"同一目标的映射变化", L"数据不足"};
    wstring result = verdicts[static_cast<size_t>(line.verdict)];
    unsigned ok = 0, preserved = 0;
    for (const auto& probe : line.probes) {
        result += L"  ";
        if (probe.outcome == udp::Outcome::ok) {
            ++ok;
            preserved += probe.port_preserved.value_or(false);
            result += std::to_wstring(probe.ms) + L"ms";
        } else
            result += failure_text(probe.outcome);
    }
    if (ok)
        result += L"  端口保留 " + std::to_wstring(preserved) + L"/" + std::to_wstring(ok);
    return result + L"\n";
}

std::optional<Interface> pick(string_view adapter) {
    for (const auto& item : network_interfaces())
        if (udp::usable(item) && (adapter.empty() || adapter == item.kind))
            return item;
    return {};
}

wstring pool_summary(const udp::PoolReport& report) {
    if (report.setup != udp::Setup::ready) {
        constexpr const wchar_t* failures[]{
            L"", L"创建", L"独占设置", L"本地绑定", L"本地地址确认", L"非阻塞设置", L"网卡绑定或核对"};
        return L"样本不完整 · 套接字 " + std::to_wstring(report.preparing) + L" · " +
               failures[static_cast<size_t>(report.setup)] + L"失败，未发送请求。\n";
    }
    wstring out;
    size_t first_late = 0;
    for (size_t i = 0; i < report.attempted; ++i) {
        const auto [server, socket] = udp::position(i);
        const auto& step = report.steps[i];
        const wstring label = (server ? L"B" : L"A") + std::to_wstring(socket);
        if (i % 6 == 0)
            out += i ? L"\n复核" : L"首测";
        out += L"  " + label + L" ";
        if (step.sent)
            out += std::to_wstring(step.ms) + L"ms";
        else
            out += L"未发出";
        if (step.reset)
            out += L"（套接字曾报告重置）";
        if (step.other_reply && step.outcome != udp::Outcome::reply_from_other)
            out += L"（收到另一目标的回复，已忽略）";
        if (step.outcome != udp::Outcome::ok) {
            out += L"\n第 " + std::to_wstring(i + 1) + (i < 6 ? L" 次 · 首测 " : L" 次 · 复核 ") + label +
                   L" · " +
                   (step.outcome == udp::Outcome::timeout ? L"单次时限内未收到匹配回复"
                                                          : failure_text(step.outcome));
        } else if (step.ms >= udp::listen_time.count() && !first_late)
            first_late = i + 1;
    }
    out += L"\n已发 " + std::to_wstring(report.sent) + L"/12 · 共 " + std::to_wstring(report.elapsed_ms) +
           L"ms\n";
    if (first_late)
        out += L"第 " + std::to_wstring(first_late) + L" 次是首个等待满 1 秒后才收到有效回复的请求。\n";
    const auto& result = report.comparison;
    constexpr const wchar_t* states[]{L"样本不完整", L"复测映射变化", L"公网地址不同", L"同一目标映射重复",
                                      L"复测一致"};
    out += states[static_cast<size_t>(result.state)];
    if (result.state != udp::PoolState::valid)
        return out + L"，不计算重合。\n";
    out += report.prompt() ? L" · 每次用时均小于 1 秒\n" : L" · 延长等待样本，单独统计\n";
    return out + L"映射重合　同一套接字 " + std::to_wstring(result.same) + L"　不同套接字 " +
           std::to_wstring(result.rank + result.other) + L"（其中请求次序相同 " +
           std::to_wstring(result.rank) +
           L"）\n只反映这一组映射。无法据此确认公网入站过滤或两台电脑互通。\n";
}

void check_pool_output() {
    udp::PoolReport r;
    r.setup = udp::Setup::pin;
    check(pool_summary(r).find(L"未发送请求") != wstring::npos, "no network before preparation");
    r.setup = udp::Setup::ready;
    r.attempted = r.sent = 12;
    r.comparison.state = udp::PoolState::valid;
    for (auto& step : r.steps)
        step = {udp::Outcome::ok, 999, {}, true};
    check(r.prompt() && pool_summary(r).find(L"同一套接字 0") != wstring::npos, "valid zero");
    r.steps[3].ms = 1000;
    check(!r.prompt() && pool_summary(r).find(L"延长等待样本") != wstring::npos,
          "separate extended timing");
    r.comparison = {};
    for (size_t i = 0; i < r.steps.size(); ++i) {
        const auto [server, socket] = udp::position(i);
        check(server == (i % 6 >= 3) && socket == size_t(string_view("012120")[i % 6] - '0'),
              "probe ordering");
        r.attempted = i + 1;
        r.sent = i;
        r.steps[i] = {udp::Outcome::budget, 0};
        auto text = pool_summary(r);
        check(!r.prompt() && text.find(L"整组时间用尽") != wstring::npos &&
                  text.find(L"未发出") != wstring::npos && text.find(L"映射重合") == wstring::npos,
              "missing measurement is not zero");
        r.steps[i] = {udp::Outcome::ok, 12, {}, true};
    }
}

int run_pool(string_view a, string_view b, string_view adapter) {
    const auto pair = udp::servers(a, b);
    if (!pair || (!adapter.empty() && adapter != "ethernet" && adapter != "wifi")) {
        print(L"需要两个不同且已授权的公网 IPv4 STUN 服务，可选网卡为 ethernet 或 wifi。未发送数据。\n");
        return 2;
    }
    const auto card = pick(adapter);
    if (!card) {
        print(L"未找到符合条件的有线或 WLAN 网卡，未发送数据。\n");
        return 2;
    }
    print(L"NestLink UDP 映射对照 v2 · " + interface_label(card->kind) +
          L"\n仅向指定的 A、B 发送最多 12 个 Binding 请求，目标可见公网来源。\n"
          L"数字 0、1、2 表示三个套接字。单次等待上限 2 秒，整组共用 12 秒，不重发。\n");
    const auto result = udp::pool_trial(*pair, *card);
    print(pool_summary(result));
    return result.comparison.state == udp::PoolState::valid ? 0 : 3;
}

int run_hairpin(string_view service, string_view adapter) {
    const auto card = pick(adapter);
    const auto result = card ? udp::hairpin(service, *card) : std::nullopt;
    if (!result) {
        std::cerr << "Refused: one public IPv4:port and a usable adapter are required. Nothing was sent.\n";
        return 2;
    }
    constexpr const char* faults[]{"none", "mapping missing, shared or changed",
                                   "source or socket mismatch", "late marker",
                                   "system error or excess traffic"};
    constexpr const char* results[]{
        "all early markers returned, so R did not have to contact Q's exact port first",
        "no early marker returned on this hairpin path before exact-port contact", "inconclusive"};
    const auto delivery = udp::conclude(*result);
    std::cout << "UDP hairpin trial v1 (developer fixture)\n"
              << "R/P control receipts: " << result->control << "/2\n"
              << "Q to R receipts before R contacts Q: "
              << (result->control == 2
                      ? std::to_string(result->early) + "/" + std::to_string(udp::early_markers)
                      : "not tested")
              << "\n"
              << "R/Q receipts after contact: "
              << (result->control == 2 ? std::to_string(result->contact) + "/2" : "not tested") << "\n"
              << "Fault: " << faults[static_cast<size_t>(result->fault)] << "\n"
              << "Result: " << results[static_cast<size_t>(delivery)] << "\n"
              << "This does not measure inbound Internet traffic or show that two computers can connect.\n";
    return delivery == udp::Delivery::inconclusive ? 3 : 0;
}

int run(string_view a, string_view b, bool prompt, string_view adapter) {
    if (!udp::servers(a, b)) {
        print(L"请指定两个不同的公网 IPv4 STUN 服务地址和端口。\n");
        return 2;
    }
    const auto card = pick(adapter);
    if (!card) {
        print(L"未找到符合条件的有线或 WLAN 网卡，没有发送数据。\n");
        return 2;
    }
    const auto kind = interface_label(card->kind);
    if (prompt) {
        auto text = L"分别使用" + kind +
                    L"和系统默认出口，最多向以下两项服务发送共 12 个标准 STUN 请求。\n\n"
                    L"A    NestLink    " +
                    wide(a) + L"\nB    Cloudflare    " + wide(b) +
                    L"\n\n两项服务会看到请求的公网来源。检测不访问账号、桌面或文件，不修改系统设置。"
                    L"结果仅显示在本机，最长约 36 秒。\n\n是否开始检测？";
        if (MessageBoxW(nullptr, text.c_str(), L"NestLink 直连检测",
                        MB_YESNO | MB_ICONINFORMATION | MB_DEFBUTTON2) != IDYES)
            return 0;
    }
    print(L"正在对比两个出口的 UDP 映射，请稍候…\n");
    const auto result = udp::compare(a, b, *card, 3000ms);
    if (!result)
        return 2;
    print(L"NestLink UDP 对照 v1\n");
    for (unsigned i = 0; i < 2; ++i) {
        wstring order = i ? L" BAB  " : L" ABA  ";
        print(kind + order + summary(result->adapter[i]));
        print(L"系统" + order + summary(result->system[i]));
    }
    print(L"端口保留为公网端口与本机端口相同的次数。此结果不能证明两台电脑已互通。\n");
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    bool prompt = false;
    string a, b;
    const bool pool = argc > 1 && string_view(argv[1]) == "--pool";
    if (pool && (argc == 4 || argc == 5)) {
        a = argv[2];
        b = argv[3];
    } else if (!pool && (argc == 3 || argc == 4)) {
        a = argv[1];
        b = argv[2];
    }
#if defined(NL_LAB_STUN_A) && defined(NL_LAB_STUN_B)
    else if (argc == 1) {
        a = NL_LAB_STUN_A;
        b = NL_LAB_STUN_B;
        prompt = true;
    }
#endif
    else if (argc != 1 && !(argc == 2 && string_view(argv[1]) == "--self-test")) {
        std::cerr << "Usage: udp_compare [ipv4:port ipv4:port [ethernet|wifi]]\n"
                     "       udp_compare --pool ipv4:port ipv4:port [ethernet|wifi]\n"
                     "       udp_compare --hairpin ipv4:port [ethernet|wifi]\n";
        return 2;
    }
    try {
        udp::self_test();
        check_pool_output();
        udp::Sequence sample;
        sample.probes[0] = {udp::Outcome::ok, 123, false};
        sample.probes[1] = {udp::Outcome::reply_from_other};
        sample.probes[2] = {udp::Outcome::ok, 456, true};
        check(summary(sample) == L"数据不足  123ms  仅另一目标回复  456ms  端口保留 1/2\n", "summary");
        if (a.empty() && b.empty() && argc <= 2) {
            std::cout << "PASS: offline UDP measurement and redaction checks\n";
            return 0;
        }
        WSADATA data{};
        check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock");
        const auto adapter = argc == (pool ? 5 : 4) ? string_view(argv[argc - 1]) : string_view{};
        int code = pool               ? run_pool(a, b, adapter)
                   : a == "--hairpin" ? run_hairpin(b, adapter)
                                      : run(a, b, prompt, adapter);
        WSACleanup();
        if (prompt) {
            print(L"按回车键退出。\n");
            std::cin.get();
        }
        return code;
    } catch (const Failure& ex) {
        std::cerr << "Check failed: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "Diagnostic unavailable\n";
        return 1;
    }
}
