// Standalone test tool, excluded from the installer. With no arguments the normal build only
// runs offline tests. An explicit pair of numeric endpoints enables at most 12 Binding requests.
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
    auto local = socket_address({card ? ipv4(card->address) : IP{}, 0});
    const auto address = reinterpret_cast<sockaddr*>(&local);
    int size = sizeof(local);
    u_long nonblocking = 1;
    if (::bind(sock.value, address, size) || getsockname(sock.value, address, &size) ||
        ioctlsocket(sock.value, FIONBIO, &nonblocking) || (card && !pin(sock.value, card->index)))
        return result; // Never fall back to another path.
    std::array<Mapping, 3> mappings;
    for (size_t i = 0; i < mappings.size(); ++i) {
        const size_t asked = (i == 1) != reversed ? 1 : 0;
        const auto sample = probe(sock.value, pair[asked], pair[1 - asked], timeout);
        mappings[i] = sample.mapping;
        result.probes[i].outcome = sample.outcome;
        result.probes[i].ms = sample.ms;
        if (sample.mapping)
            result.probes[i].port_preserved = sample.mapping->port == ntohs(local.sin_port);
    }
    result.verdict = judge(mappings[0], mappings[1], mappings[2]);
    return result;
}
} // namespace

// The only function that uses the network. Blocks for up to 12 timeouts. Returns nothing, and sends
// nothing, if an argument is refused. The card must come from a recent network_interfaces() call.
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

int run(string_view a, string_view b, bool prompt, string_view adapter) {
    if (!udp::servers(a, b)) {
        print(L"请指定两个不同的公网 IPv4 STUN 服务地址和端口。\n");
        return 2;
    }
    const auto cards = network_interfaces();
    auto card = std::find_if(cards.begin(), cards.end(), [&](const Interface& item) {
        return udp::usable(item) && (adapter.empty() || adapter == item.kind);
    });
    if (card == cards.end()) {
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
        std::cerr << "Usage: udp_compare [ipv4:port ipv4:port [ethernet|wifi]]\n";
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
        int code = run(a, b, prompt, argc == 4 ? string_view(argv[3]) : string_view{});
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
