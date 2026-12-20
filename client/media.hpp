#pragma once
#include "connection.hpp"
#include "channel.hpp"
#include <bitset>

namespace nl::win {
struct Picture {
    unsigned width{}, height{};
    std::vector<unsigned char> bgra;
};

string encode_jpeg(const Picture& picture, float quality);
Picture decode_jpeg(string_view bytes);
bool accessible_desktop();
std::vector<RECT> screens();
POINT absolute_point(const RECT& screen, const RECT& desktop, int x, int y);

class Control {
    std::bitset<256> keys, extended_keys;
    std::bitset<3> buttons;

public:
    ~Control() { reset(); }

    void reset();
    bool apply(const Json& command, const RECT& screen);
};

class Host {
    std::mutex mutex;
    std::condition_variable changed;
    bool stopped{}, seen{}, refresh{};
    int serial{};
    RECT active{};
    std::atomic<int> selected{};
    std::atomic<bool> paused{};

public:
    const string sid;

    explicit Host(string sid)
        : sid(std::move(sid)) {}

    void ack(int frame);
    void pause(bool value);
    void select(int index);

    int monitor() const { return selected; }

    RECT bounds();
    void stop();
    void stream(const std::shared_ptr<Channel>& channel, const Notify& notify);
};
} // namespace nl::win
