// Standalone test tool, excluded from the installer. With no arguments the normal build only
// runs offline tests. An explicit pair of numeric endpoints enables at most 12 Binding requests.
// --hairpin with one operator-owned service enables at most 9, plus 8 random markers that only go
// between three sockets of this process.
// The result contains no addresses, port numbers, credentials, or packet data.
#include "ice.hpp"
#include <bit>
#include <iostream>

namespace nl::win::udp_compare {
using Bytes = std::span<const uint8_t>;
using Reply = std::vector<uint8_t>;
using Request = std::array<uint8_t, 20>;
using Timeout = std::chrono::milliseconds;
constexpr Timeout max_timeout = 3000ms;

enum class Outcome { ok, timeout, rejected, reply_from_other, error };
enum class Verdict { same, different_port, different_address, unstable, inconclusive };

struct Probe {
    Outcome outcome{Outcome::error};
    int ms{-1};
    std::optional<bool> port_preserved; // Set only for Outcome::ok.
};

struct Sequence {
    Verdict verdict{Verdict::inconclusive};
    std::array<Probe, 3> probes;
};

struct Report {
    std::array<Sequence, 2> adapter, system; // ABA, then BAB.
};

// Endpoints stay inside the measurement; a Report never contains one.
struct Endpoint {
    IP ip{};
    uint16_t port{};
    bool operator==(const Endpoint&) const = default;
};

using Mapping = std::optional<Endpoint>;
using Servers = std::array<Endpoint, 2>;

struct Sample {
    Outcome outcome{Outcome::timeout};
    Mapping mapping;
    int ms{-1};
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

size_t word(Bytes data, size_t at) {
    return size_t{data[at]} << 8 | data[at + 1];
}

// Only the two mapped-address attributes are understood. Any other required one, including TURN peer
// data, refuses the reply. Plain MAPPED-ADDRESS is never used: middleboxes may rewrite it.
Mapping xor_mapped(Bytes reply) {
    if (reply.size() < 20 || reply.size() % 4 || word(reply, 0) != 0x0101 ||
        word(reply, 2) != reply.size() - 20)
        return {};
    std::optional<Bytes> plain, coded;
    for (size_t at = 20; at < reply.size();) {
        const size_t kind = word(reply, at), size = word(reply, at + 2), start = at + 4;
        at = start + ((size + 3) & ~size_t{3});
        if (at > reply.size())
            return {};
        if (kind >= 0x8000)
            continue; // Comprehension-optional.
        auto& seen = kind == 0x0020 ? coded : plain;
        if ((kind != 0x0001 && kind != 0x0020) || seen)
            return {};
        seen = reply.subspan(start, size);
    }
    if (!coded || coded->size() != 8 || (*coded)[1] != 1)
        return {};
    constexpr IP cookie{0x21, 0x12, 0xa4, 0x42};
    Endpoint result{{}, static_cast<uint16_t>(word(*coded, 2) ^ 0x2112)};
    for (size_t i = 0; i < cookie.size(); ++i)
        result.ip[i] = static_cast<uint8_t>((*coded)[4 + i] ^ cookie[i]);
    return result.port && public_stun_ip(format_ip(result.ip)) ? Mapping(result) : Mapping();
}

// Feed one datagram to a probe. True once the server that was asked has answered, usably or not.
bool settle(Sample& sample, Bytes reply, const Request& request, const Endpoint& source,
            const Endpoint& asked, const Endpoint& other) {
    if (reply.size() < request.size() || !std::equal(request.begin() + 4, request.end(), reply.begin() + 4))
        return false; // Unrelated, or a late reply to an earlier request.
    const auto mapping = xor_mapped(reply);
    if (source == asked)
        sample = {mapping ? Outcome::ok : Outcome::rejected, mapping};
    else if (source == other && mapping)
        sample.outcome = Outcome::reply_from_other; // Its mapping is discarded.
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
uint16_t prepare(SOCKET sock, const Interface* card) {
    auto local = socket_address({card ? ipv4(card->address) : IP{}, 0});
    const auto address = reinterpret_cast<sockaddr*>(&local);
    int size = sizeof(local);
    u_long nonblocking = 1;
    if (::bind(sock, address, size) || getsockname(sock, address, &size) ||
        ioctlsocket(sock, FIONBIO, &nonblocking) || (card && !pin(sock, card->index)))
        return 0;
    return ntohs(local.sin_port);
}

Sample probe(SOCKET sock, const Endpoint& asked, const Endpoint& other, Timeout timeout) {
    Request request{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
    if (BCryptGenRandom(nullptr, request.data() + 8, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return {Outcome::error};
    std::vector<uint8_t> buffer(max_datagram);
    Sample sample;
    const auto to = socket_address(asked);
    const auto start = Clock::now();
    const auto deadline = start + timeout;
    if (sendto(sock, reinterpret_cast<char*>(request.data()), sizeof(request), 0,
               reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == SOCKET_ERROR)
        return {Outcome::error};
    for (;;) {
        const auto left =
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now()).count();
        if (left <= 0)
            return sample;
        const timeval wait{static_cast<long>(left / 1000000), static_cast<long>(left % 1000000)};
        fd_set ready{1, {sock}};
        const int received = select(0, &ready, nullptr, nullptr, &wait);
        if (received == SOCKET_ERROR)
            return {Outcome::error};
        if (!received)
            return sample;
        sockaddr_in from{};
        int length = sizeof(from);
        const int size = recvfrom(sock, reinterpret_cast<char*>(buffer.data()), int{max_datagram}, 0,
                                  reinterpret_cast<sockaddr*>(&from), &length);
        if (size == SOCKET_ERROR) {
            // Windows reports ICMP errors here, possibly for an earlier send. They answer nothing.
            const int code = WSAGetLastError();
            if (code == WSAEWOULDBLOCK || code == WSAECONNRESET || code == WSAENETRESET)
                continue;
            return {Outcome::error};
        }
        const Endpoint source{std::bit_cast<IP>(from.sin_addr), ntohs(from.sin_port)};
        if (settle(sample, Bytes(buffer.data(), size), request, source, asked, other)) {
            sample.ms = int(std::chrono::duration_cast<Timeout>(Clock::now() - start).count());
            return sample;
        }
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
        result.probes[i].outcome = sample.outcome;
        result.probes[i].ms = sample.ms;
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

// Besides hairpin(), the only function that uses the network. Blocks for up to 12 timeouts. Returns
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
        check(done == (outcome == ok || outcome == rejected) && sample.outcome == outcome &&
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
    expect("expected reply wins", ok, good, a, {reply_from_other});

    const Endpoint new_port{home.ip, 1}, new_address{b.ip, home.port};
    check(judge(home, home, home) == Verdict::same, "same");
    check(judge(home, new_port, home) == Verdict::different_port, "different port");
    check(judge(home, new_address, home) == Verdict::different_address, "different address");
    check(judge(home, home, new_port) == Verdict::unstable, "unstable");
    check(judge(home, {}, home) == Verdict::inconclusive, "inconclusive");

    const Endpoint r{home.ip, 1001}, p{home.ip, 1002}, q{home.ip, 1003};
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

wstring summary(const udp::Sequence& line) {
    constexpr const wchar_t* verdicts[]{L"映射相同", L"映射端口不同", L"映射地址不同",
                                        L"同一目标的映射变化", L"数据不足"};
    constexpr const wchar_t* failures[]{L"", L"超时", L"无效回复", L"另一目标回复", L"系统错误"};
    wstring result = verdicts[static_cast<size_t>(line.verdict)];
    unsigned ok = 0, preserved = 0;
    for (const auto& probe : line.probes) {
        result += L"  ";
        if (probe.outcome == udp::Outcome::ok) {
            ++ok;
            preserved += probe.port_preserved.value_or(false);
            result += std::to_wstring(probe.ms) + L"ms";
        } else
            result += failures[static_cast<size_t>(probe.outcome)];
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
    if (argc == 3 || argc == 4) {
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
                     "       udp_compare --hairpin ipv4:port [ethernet|wifi]\n";
        return 2;
    }
    try {
        udp::self_test();
        udp::Sequence sample;
        sample.probes[0] = {udp::Outcome::ok, 123, false};
        sample.probes[1] = {udp::Outcome::reply_from_other};
        sample.probes[2] = {udp::Outcome::ok, 456, true};
        check(summary(sample) == L"数据不足  123ms  另一目标回复  456ms  端口保留 1/2\n", "summary");
        if (a.empty() && b.empty() && argc <= 2) {
            std::cout << "PASS: offline UDP measurement and redaction checks\n";
            return 0;
        }
        WSADATA data{};
        check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock");
        const auto adapter = argc == 4 ? string_view(argv[3]) : string_view{};
        int code = a == "--hairpin" ? run_hairpin(b, adapter) : run(a, b, prompt, adapter);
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
