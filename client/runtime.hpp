#pragma once
#include "media.hpp"
#include "network.hpp"
#include "mesh.hpp"
#include "tunnel.hpp"
#include "windows_logon.hpp"
#include "transfer.hpp"

namespace nl::win {
bool write_clipboard(HWND owner, const wstring& text);
constexpr UINT dispatch_message = WM_APP + 20;
enum class Status { signed_out, signing_in, connecting, online, offline };
enum class CallState { idle, requesting, waiting, invited, accepting, hosting, viewing, recovering };
using QualityRows = std::vector<std::pair<wstring, wstring>>;
QualityRows quality_rows(const Json& host, const Json& viewer, bool web, bool direct, const string& phase);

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
    bool choosing{};
    std::shared_ptr<Transfer> transfer;
    void exchange_event(const Json& j);
    void exchange_data(string_view packet);
    void finish_transfer(const string& reason, bool cancel = false);
    void offer(std::shared_ptr<Transfer> pending);
    std::atomic<std::shared_ptr<WindowsLogon>> logon;
    string login_request;
    Clock::time_point login_timeout{};
    bool may_unlock() const;
    void windows_event(const Json& j);
    void stop_login();
    void bridge_login(const string& id);
    std::atomic<std::shared_ptr<Channel>> remote;
    struct Playback;
    std::atomic<std::shared_ptr<Playback>> playback;
    void play_video(const std::shared_ptr<Playback>& video, uint64_t epoch);
    std::atomic<uint64_t> media_epoch{};
    bool as_host{}, verified{}, resumed{}, direct_path{};
    string local_desktop;

    bool blocked() const { return !local_desktop.empty(); }

    string desktop_status() const;
    string local_nonce, input_grant;
    IceOptions ice;
    string server_stun, stun_hint;
    unsigned dns_ticket{}, route_index{};
    Clock::time_point check_interfaces{};
    void update_ice(bool restart);
    int input_sequence{};
    int last_frame{};
    int received_frames{}, frame_rate{}, kbps{};
    size_t video_bytes{};
    bool hardware_video{};
    Clock::time_point sampled{};
    Clock::time_point proof_deadline{}, assist_deadline{};
    void announce();
    void remote_event(const Json& j);
    void start_call(const Json& j);
    void remote_data(uint64_t epoch, string data);
    void remote_command(const Json& j);
    void rights();
    void begin_host();
    void disconnect_call();
    void stop_media();
    void tick_call();
    std::atomic<std::shared_ptr<Adapter>> adapter;
    std::atomic<std::shared_ptr<Mesh>> mesh;
    void stop_mesh();
    unsigned check_number{};
    std::vector<std::weak_ptr<Tunnel>> streams;
    std::atomic<uint64_t> generation{};
    int retries{};
    bool restoring{};

    Clock::time_point retry_at{}, drop_at{}, call_timeout{};

    struct RouteProbe {
        string revision, health;
        Clock::time_point due{};
        unsigned attempt{}, ticket{};
    };

    std::map<string, RouteProbe> pending_routes;
    unsigned probe_ticket{}, route_workers{};
    void probe_routes();
    std::optional<Json> publication;
    void published(const Json& result);
    void check_share(const Json& request);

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
    const bool administrator = elevated();
    Profile profile;
    Status status = Status::signed_out;
    CallState call = CallState::idle;
    Json state;
    string sid, peer, problem;
    bool web_peer{}, temporary{}, controlling{}, locked{}, lock_access{};
    string peer_id, peer_key, peer_user, assist_code, desktop;
    int screen{}, screen_count{1};

    bool direct() const { return direct_path; }

    QualityRows quality() const;
    wstring route_label() const;
    bool can_retry_direct() const;
    bool negotiating() const;
    void retry_direct();

    bool hosting() const { return as_host && call != CallState::idle; }

    bool same_account() const { return !temporary && !peer_user.empty() && peer_user == profile.user; }

    string fingerprint() const;
    void permission(bool enabled);
    void desktop_changed();
    bool preparing_logon{};
    void prepare_logon();
    void set_lock_access(bool enabled);
    bool set_ice(const string& policy, const string& server);

    bool fake_stun() const { return ice.dns == "fake"; }

    void unlock();
    void share_menu(HWND owner);
    wstring transfer_label() const;

    bool authenticating() const { return logon.load() != nullptr || !login_request.empty(); }

    void suspend();
    void select_screen(int index);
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
    void ask(const string& id, const string& code = {});
    void answer(bool allow, bool operate = true);
    void end();
    void allow(bool enabled);
    void input(Json event);
    void join(int id, const string& name = {});
    void leave();
    Connectivity connectivity(const string& device) const;
    void probe(const string& id);
    void check_application(const string& id, int port, bool udp = false);
    void publish(string name, Target target, const string& protocol, bool open, const string& source,
                 const string& id = {}, bool rotate = false);
    string route_health(const string& id) const;
    void pause_route(const Json& route);
    void unpublish(const string& id);
    bool tell(const Json& j);
    void error(const string& code);
    bool cancel_login();
};
} // namespace nl::win
