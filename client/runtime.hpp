#pragma once
#include "media.hpp"
#include "network.hpp"
#include "tunnel.hpp"

namespace nl::win {
constexpr UINT dispatch_message = WM_APP + 20;
enum class Status { signed_out, signing_in, connecting, online, offline };
enum class CallState { idle, requesting, waiting, invited, accepting, hosting, viewing };

class Runtime {
    HWND window{};
    Tasks tasks;
    std::mutex queue_lock;
    std::deque<std::function<void()>> mailbox;
    size_t pending_bytes{};
    std::atomic<bool> quitting{};
    std::shared_ptr<Link> link;
    std::shared_ptr<Host> host;
    Control control;
    std::atomic<std::shared_ptr<Adapter>> adapter;
    std::vector<std::weak_ptr<Tunnel>> streams;
    std::atomic<uint64_t> generation{};
    int retries{};
    bool restoring{};

    Clock::time_point retry_at{}, drop_at{}, call_timeout{};
    std::optional<std::pair<string, Target>> publication;

    bool post(std::function<void()> fn, size_t weight = 0);
    void persist();
    void connect();
    void disconnected(const string& code);
    void receive(Json msg);
    void resume_tunnels(const Json& routes);
    void stop_tunnels(const string& id = {});
    void open_stream(const Json& j);
    void assigned(const Json& j);
    void adapter_ready();
    void stop_adapter();
    void clear_call();
    void release();

public:
    Profile profile;
    Status status = Status::signed_out;
    CallState call = CallState::idle;
    Json state;
    string sid, peer, problem;
    bool web_peer{};
    int joining{}, network{};
    string address;
    bool publishing{};
    std::function<void(const Json&)> notify;
    std::function<void(Picture)> frame;

    bool online() const { return status == Status::online; }

    bool signed_in() const { return !profile.token.empty(); }

    void init(HWND owner);
    void shutdown();
    void dispatch();
    void tick();
    void sign_in(string url, string user, string password, bool remember);
    void sign_out();
    void reconnect();
    void ask(const string& id);
    void answer(bool allow);
    void end();
    void allow(bool enabled);
    void input(Json event);
    void join(int id, const string& name = {});
    void leave();
    void publish(string label, Target target);
    void unpublish(const string& id);
    bool tell(const Json& j);
    void error(const string& code);
    bool cancel_login();
};
} // namespace nl::win
