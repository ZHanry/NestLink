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
    CHECK(label("site-2") && !label("a.b") && !label("xn--hi") && !label("-bad"));
    CHECK(!username("bob\n") && username("alice") && display_name("办公室"));
    CHECK(parse("[").is_null() && parse("null").is_null() && parse(string(500, '[')).is_null());
    CHECK(parse(R"({"k":"hi"})").is_object());
    CHECK(number(parse(R"({"p":18446744073709551615})"), "p") == -1);
    CHECK(decimal("09") == -1 && decimal("1a") == -1 && decimal("65535") == 65535);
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
