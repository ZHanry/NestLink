#pragma once
#include "connection.hpp"
#include "channel.hpp"
#include "video.hpp"
#include "console.hpp"
#include <bitset>

namespace nl::win {
bool accessible_desktop();
std::vector<RECT> screens();
POINT absolute_point(const RECT& screen, const RECT& desktop, int x, int y);

class Control {
    const bool console;
    bool allowed() const;
    std::bitset<256> keys, extended_keys;
    std::bitset<3> buttons;

public:
    explicit Control(bool login = false)
        : console(login) {}

    ~Control() { reset(); }

    void reset();
    bool apply(const Json& command, const RECT& screen);
};

class Host {
    std::mutex mutex;
    std::condition_variable changed;
    bool stopped{}, refresh{};
    int serial{}, acknowledged{};
    Clock::time_point request_after{}, received_at{};
    RECT active{};
    std::shared_ptr<ConsoleView> source;
    std::atomic<int> selected{};
    std::atomic<bool> paused{}, client_cursor{}, capture_lost{};

public:
    const string sid;

    explicit Host(string sid)
        : sid(std::move(sid)) {}

    void draw_client_cursor(bool value) {
        if (client_cursor.exchange(value) != value)
            keyframe();
    }

    void ack(int frame);
    void keyframe();
    int switch_source(bool pause, const std::shared_ptr<ConsoleView>& view);
    void select(int index);

    bool unavailable() const { return capture_lost; }

    int monitor() const { return selected; }

    RECT bounds();
    void stop();
    void stream(const std::shared_ptr<Channel>& channel, const Notify& notify);
};
} // namespace nl::win
