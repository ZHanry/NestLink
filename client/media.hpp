#pragma once
#include "connection.hpp"
#include <bitset>

namespace nl::win {
struct Picture {
    unsigned width{}, height{};
    std::vector<unsigned char> bgra;
};

string encode_jpeg(const Picture& picture, float quality);
Picture decode_jpeg(string_view bytes);
bool accessible_desktop();

class Control {
    std::bitset<256> keys, extended_keys;
    std::bitset<3> buttons;

public:
    ~Control() { reset(); }

    void reset();
    bool apply(const Json& command);
};

class Host {
    std::mutex mutex;
    std::condition_variable changed;
    bool stopped{}, seen{};

public:
    const string sid;

    explicit Host(string sid)
        : sid(std::move(sid)) {}

    void ack();
    void stop();
    void stream(const std::shared_ptr<Link>& link, const Notify& notify);
};
} // namespace nl::win
