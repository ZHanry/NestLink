
#pragma once
#include "channel.hpp"

namespace nl::win {
// NestLink does not handle credentials or interact with the Windows secure desktop.
// Only an opted-in, NLA-enabled Windows Remote Desktop service can accept the session.
bool rdp_enabled();
bool rdp_supported();
bool enable_rdp();
string rdp_certificate();
bool workstation_locked();

class WindowsLogon {
    friend struct LogonTest;
    std::shared_ptr<Channel> channel;
    bool browser{};
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<string> pending;
    size_t outstanding{}, pending_bytes{};
    std::atomic<bool> stopped{};
    SOCKET connected{INVALID_SOCKET};

    void pump(SOCKET socket);
    SOCKET open_viewer();

public:
    const string id;

    WindowsLogon(std::shared_ptr<Channel> channel, string id, bool web = false)
        : channel(std::move(channel))
        , browser(web)
        , id(std::move(id)) {}

    void receive(string_view record);
    void stop();
    bool run(bool controller);
};
} // namespace nl::win
