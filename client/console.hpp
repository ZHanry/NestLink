#pragma once
#include "pipe.hpp"

namespace nl::win {
struct Picture;
inline constexpr auto console_service = L"NestLinkConsole";
inline constexpr auto console_pipe = L"Console-Direct";

// Only the currently signed-in physical console can hold a permit.
// Unknown session state (including pre-login and disconnect) fails closed.
enum class Station { offline, normal, locked };
Station station(DWORD session);
Station local_station();

// Only fixed classifications cross the worker pipe. Never send window
// titles, process names, credentials or screenshots as diagnostics.
inline bool sign_in_surface(string_view surface) {
    return surface == "curtain" || surface == "logon";
}

// One verified sign-in window owner. `kind` is always a string literal. Only
// `kind` may cross the worker pipe; the pid stays inside the helper.
struct LoginSurface {
    string_view kind = "session";
    DWORD pid{};
    HWND window{}; // Bound locally for the user-desktop clock only.

    bool valid() const { return pid && sign_in_surface(kind); }

    bool operator==(const LoginSurface&) const = default;
};

LoginSurface login_identity();
LoginSurface curtain_identity();
bool default_input_desktop();

inline bool login_desktop() {
    return login_identity().valid();
}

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

// Only the original, still-running desktop process holds this read-only
// kernel handle. No credential or restart proof is written to disk.
struct ConsoleApproval {
    string name;
    Handle event;

    bool valid() const { return event && WaitForSingleObject(event.value, 0) == WAIT_TIMEOUT; }
};

// A control pipe may be reopened after an SCM restart. The service validates
// the same process, Windows logon and approval again before accepting it.
class ConsolePermit {
    Pipe control;
    std::mutex requests;
    std::atomic<bool> broken{};

public:
    std::shared_ptr<ConsoleApproval> approval;

    explicit ConsolePermit(std::shared_ptr<ConsoleApproval> previous = {});
    bool alive() const;
    DWORD open(wstring_view nonce, HANDLE stop);
};

// The media thread reports a transition on this specific view. It waits for
// Runtime to publish new rights before probing again or reading any pixels.
enum class ConsoleStage { probing, ready, starting, streaming, interrupted, failed };

// Media thread owns all data pipe I/O. The UI can cancel it or enqueue input.
class ConsoleView {
    std::shared_ptr<ConsolePermit> permit;
    Handle cancel{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Pipe data;
    std::mutex mutex;
    std::deque<Json> input;
    void connect();

public:
    std::atomic<ConsoleStage> stage{ConsoleStage::probing};
    string last_probe; // Only read by the I/O owner.

    explicit ConsoleView(std::shared_ptr<ConsolePermit> authorization)
        : permit(std::move(authorization)) {}

    bool cancelled() const { return !cancel || WaitForSingleObject(cancel.value, 0) != WAIT_TIMEOUT; }

    void stop() { SetEvent(cancel.value); }

    void queue(const Json& command, bool reset);
    bool capture(Picture& picture, int limit, bool force, bool cursor);
};
} // namespace nl::win
