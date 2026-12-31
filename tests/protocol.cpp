#include "protocol.hpp"
#include <iostream>
#define CHECK(expr)                                                                                        \
    do {                                                                                                   \
        if (!(expr)) {                                                                                     \
            std::cerr << "line " << __LINE__ << " " #expr "\n";                                            \
            return 1;                                                                                      \
        }                                                                                                  \
    } while (false)

int main() {
    using namespace nl;
    CHECK(supported_protocol(version));
    CHECK(!supported_protocol("") && !supported_protocol("unknown"));
    CHECK(!supported_protocol(string(version) + " ") && !supported_protocol(string(version) + ".0"));
    CHECK(!relay_packet("W1" + string(relay_overhead - 2, 'x')));
    CHECK(relay_packet("W1" + string(relay_overhead - 1, 'x')));
    CHECK(relay_packet("W1" + string(relay_limit - 2, 'x')));
    CHECK(!relay_packet("W1" + string(relay_limit - 1, 'x')));
    CHECK(!relay_packet("S2" + string(128, 'x')) && !signal_packet("W1" + string(128, 'x')));
    CHECK(label("site-2") && !label("a.b") && !label("xn--hi") && !label("-bad"));
    CHECK(website("https") && !website("http") && !website("tcp") && !website("udp"));
    for (char tag : {'R', 'P'}) {
        const auto prefix = tag + string(sid_size, '0') + "S2";
        CHECK(!signal_packet(prefix + string(24, 'x')));
        CHECK(signal_packet(prefix + string(24 + 32768, 'x')));
        CHECK(!signal_packet(prefix + string(24 + 32769, 'x')));
        CHECK(!signal_packet(tag + string(64, 'x')));
    }
    CHECK(!username("bob\n") && username("alice") && display_name("办公室"));
    CHECK(parse("[").is_null() && parse("null").is_null() && parse(string(500, '[')).is_null());
    CHECK(parse(R"({"k":"hi"})").is_object());
    CHECK(number(parse(R"({"p":18446744073709551615})"), "p") == -1);
    CHECK(decimal("09") == -1 && decimal("1a") == -1 && decimal("65535") == 65535);
    CHECK(stun_endpoint("console.example.test:28748") && stun_endpoint("192.168.1.2:3478"));
    for (auto value : {"stun:host.test:123", "a.com", "a.test:0", "x.test:65536", "x.test:99?tcp",
                       "user@a.test:123", "a..test:1", "127.1:53", "999.1.1.1:53", "abc\n.test:99"})
        CHECK(!stun_endpoint(value));
    CHECK(fake_ip("198.18.0.1") && fake_ip("198.19.255.255") && !fake_ip("198.20.0.1"));
    CHECK(!public_stun_ip("198.18.1.3") && !public_stun_ip("192.168.4.1") &&
          !public_stun_ip("100.64.0.1") && !public_stun_ip("172.31.0.2") && public_stun_ip("1.1.1.1"));
    CHECK(!parse_ip("100.96.1.1") && !parse_ip("100.112.1.2") && !parse_ip("10.0.0.2"));
    CHECK(!parse_ip("100.096.1.2") && !parse_ip("100.96.1.2.") && !parse_ip("100.96.1"));
    auto a = *parse_ip("100.96.1.2"), b = *parse_ip("100.96.1.3");
    CHECK(format_ip(a) == "100.96.1.2");
    string bytes(28, '\0');
    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = 64;
    bytes[9] = 17;
    std::copy(a.begin(), a.end(), bytes.begin() + 12);
    std::copy(b.begin(), b.end(), bytes.begin() + 16);
    IP other{};
    CHECK(packet(bytes, a, true, &other) && other == b && packet(bytes, b, false));
    CHECK(!packet(bytes, a, false) && !packet(bytes, b, true));
    bytes[18] = 2;
    CHECK(!packet(bytes, a, true));
    bytes[18] = 1;
    bytes[3] = 0;
    CHECK(!packet(bytes, a, true));
    CHECK(input_event({{"kind", "key"}, {"key", 65}, {"down", true}}));
    CHECK(!input_event({{"kind", "button"}, {"x", 0}, {"y", 65536}, {"button", 0}, {"down", false}}));
    CHECK(!input_event({{"kind", "key"}, {"key", 65537}, {"down", true}}));
    return 0;
}
