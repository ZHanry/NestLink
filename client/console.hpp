#pragma once
#include "pipe.hpp"

namespace nl::win {
struct Picture;
inline constexpr auto console_service = L"NestLinkConsole";
inline constexpr auto console_pipe = L"Console-2.5";

// Only the currently signed-in physical console can hold a permit.
// Unknown session state (including pre-login and disconnect) fails closed.
enum class Station { offline, normal, locked };
Station station(DWORD session);
Station local_station();
bool login_desktop();
bool service_process(DWORD pid);
int service_main();
int service_setup(wstring_view action);
int console_main(wstring_view parent, wstring_view nonce);
void console_frames(Pipe& pipe);

inline bool can_open_console(bool same_account, bool temporary, bool control, bool authorized,
                             Station state) {
    return same_account && !temporary && control && authorized && state == Station::locked;
}

inline bool console_size(int width, int height) {
    return width >= 2 && height >= 2 && width <= 1280 && height <= 1280 && !(width & 1) && !(height & 1);
}

// The lifetime of the control connection bounds the local user's permission.
// It has no access to the account, transport keys or login credentials.
class ConsolePermit {
    Pipe control;
    std::mutex requests;
    std::atomic<bool> broken{};

public:
    ConsolePermit();
    bool alive() const;
    DWORD open(wstring_view nonce, HANDLE stop);
};

// Media thread owns all data pipe I/O. The UI can cancel it or enqueue input.
class ConsoleView {
    std::shared_ptr<ConsolePermit> permit;
    Handle cancel{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Pipe data;
    std::mutex mutex;
    std::deque<Json> input;
    void connect();

public:
    explicit ConsoleView(std::shared_ptr<ConsolePermit> authorization)
        : permit(std::move(authorization)) {}

    void stop() { SetEvent(cancel.value); }

    void queue(const Json& command, bool reset);
    bool capture(Picture& picture, int limit, bool force, bool cursor);
};
} // namespace nl::win
