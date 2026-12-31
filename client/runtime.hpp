#pragma once
#include "media.hpp"
#include "settings.hpp"
#include "curtain.hpp"
#include "network.hpp"
#include "mesh.hpp"
#include "tunnel.hpp"
#include "clipboard.hpp"
#include "files.hpp"

namespace nl::win {
bool write_clipboard(HWND owner, const wstring& text);
constexpr UINT dispatch_message = WM_APP + 20;
enum class Status { signed_out, signing_in, connecting, online, offline };
enum class CallState { idle, requesting, waiting, invited, accepting, hosting, viewing, recovering, proving };
using QualityRows = std::vector<std::pair<wstring, wstring>>;
QualityRows quality_rows(const Json& host, const Json& viewer, bool web, bool direct, const string& phase,
                         bool copy, bool as_host);

class Runtime {
    friend struct MailboxTest;
    friend struct ScreenTest;
    HWND window{};
    Tasks tasks;
    std::mutex queue_lock;
    std::deque<std::pair<std::function<void()>, size_t>> mailbox;
    size_t pending_bytes{};
    bool dispatch_posted{};
    void signal_mailbox();
    std::atomic<bool> quitting{};
    std::shared_ptr<Link> link;
    // A visit has its own destination, proof, transient identity and link.
    // Never give that link account dispatch or incoming desktop privileges.
    struct Visit {
        Endpoint endpoint;
        Identity identity;
        string id, stun, hint;
        bool relay_allowed{};
        string route;
        std::shared_ptr<Link> session = std::make_shared<Link>();
    };
    std::shared_ptr<Visit> visit;
    void visit_event(const Json&);
    IceOptions call_options() const;
    AssistanceStation station;
    unsigned password_ticket{}, proof_ticket{};
    std::deque<Clock::time_point> password_failures;
    struct Admission {
        bool password{}, challenged{};
        string code, text, key, mode;
        AccessProof proof;
    } admission;
    void reset_admission();
    void host_challenge(const Json& invite);
    void verify_admission(const Json& event);
    void deny_password(const string& reason = "control_password");
    bool station_ready();
    bool register_station();
    void load_station();
    void update_assist();
    void assist_info(const Json& j);
    std::shared_ptr<Host> host;
    Control control;
    std::shared_ptr<SettingsLink> settings_guard;
    int settings_sequence{}, confirm_after{-1};
    Clock::time_point next_change{}, settings_timeout{}, recovery_due{Clock::now() + 30s};
    bool setting_hold{};
    std::future<bool> driver_probe;
    std::optional<bool> driver_present;
    Clock::time_point settings_retry{};
    void stop_settings(bool revoke);
    void publish_settings();
    void confirm_display();
    void apply_settings(const Json&);
    void settings_reply(const std::shared_ptr<SettingsLink>&, const Json&);
    bool allow_settings() const;
    bool choosing{};
    std::shared_ptr<Transfer> transfer;
    bool exchange_allowed() const;
    std::shared_ptr<FileSession> files;
    wstring download_path;
    string manual_file;
    uint64_t file_epoch{};
    bool file_ready{}, peer_folders{};
    string folder_grant;
    struct DropLookup {
        string id;
        Clock::time_point deadline{};
        std::function<void(wstring)> deliver;
        std::future<wstring> result;
        int monitor{}, revision{}, frame{};
        RECT area{};
    } placement;
    void drop_command(const Json& j);
    void poll_drop();

    const string& file_grant() const { return files_only ? folder_grant : input_grant; }

    void file_command(const Json& j);
    void send_hello();
    Clock::time_point hello_retry{};
    unsigned hello_count{};
    Clock::time_point files_opened{};
    bool host_folders() const;
    void stop_files(bool reset = true);
    void file_packet(string packet);
    std::shared_ptr<FileSession> start_files(bool automatic);
    void manual_file_offer(uint64_t epoch, const string& id, std::shared_ptr<Transfer> item);
    std::shared_ptr<ClipboardPort> clipboard;
    std::shared_ptr<ClipboardSync> sync;
    string clip_grant, clip_local, clip_peer;
    bool clip_announce{};
    Clock::time_point clip_retry{};
    wstring last_share_label;
    std::deque<Json> paste_input;
    DWORD paste_sequence{};
    Clock::time_point paste_deadline{}, paste_notice{};
    void reset_paste();
    void pause_clipboard();
    void stop_clipboard();
    void update_clipboard();
    void receive_clipboard(const Json& j);
    void tick_clipboard();
    void send_input(Json command);
    void exchange_event(const Json& j);
    void exchange_data(string_view packet);
    void finish_transfer(const string& reason, bool cancel = false);
    void offer(std::shared_ptr<Transfer> pending);
    std::shared_ptr<ConsolePermit> permit;
    std::shared_ptr<ConsoleApproval> prior_approval;
    std::shared_ptr<ConsoleView> console;
    CurtainDesk curtain_desk;
    CurtainGate curtain{curtain_desk};
    uint64_t rights_serial{};
    string curtain_ticket;
    uint64_t curtain_scope() const;
    void tick_curtain();
    Clock::time_point permit_retry{}, console_retry{};
    unsigned permit_ticket{}, console_failures{};
    bool attaching{}, service_problem{};
    void refresh_console();
    void drop_console();
    std::atomic<std::shared_ptr<Channel>> remote;
    std::shared_ptr<paired_udp::DirectSession> direct_session;
    struct Playback;
    std::atomic<std::shared_ptr<Playback>> playback;
    void play_video(const std::shared_ptr<Playback>& video, uint64_t epoch);
    std::atomic<uint64_t> media_epoch{}, path_epoch{};
    bool as_host{}, verified{}, resumed{};
    int path_round{}, rights_first{};
    string local_desktop, last_phase;

    bool blocked() const { return !local_desktop.empty(); }

    string desktop_status() const;
    string local_nonce, input_grant;
    IceOptions ice;
    string server_stun, stun_hint;
    unsigned dns_ticket{};
    Clock::time_point check_interfaces{};
    void update_ice(IceChange change);
    int input_sequence{};
    int last_frame{}, shown_frame{};
    int received_frames{}, frame_rate{}, kbps{};
    size_t video_bytes{};
    bool hardware_video{};
    int preferred_fps{default_video_rate}, preferred_mbps{default_video_mbps};
    int video_width{}, video_height{};
    string observed_ip;
    Clock::time_point sampled{};
    Clock::time_point proof_deadline{};
    void announce();
    void remote_event(const Json& j);
    void start_call(const Json& j);
    void remote_data(uint64_t epoch, string data);
    void remote_command(const Json& j);
    void rights();
    void publish_rights(bool login);
    void begin_host(const Json& hello);
    void disconnect_call();
    void stop_media();
    void pause_media();
    void tick_call();
    std::atomic<std::shared_ptr<Adapter>> adapter;
    std::atomic<std::shared_ptr<Mesh>> mesh;
    void stop_mesh();
    unsigned check_number{};
    WebStandby standby;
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

    // UI thread only. No raw server events, untrusted strings or identifiers.
    std::deque<wstring> timeline;
    size_t log_size{};
    Clock::time_point log_start{Clock::now()}, last_tick{};
    bool saw_frame{};
    void record(wstring text);
    void record_path();
    void record_error(const string& code);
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
    string sid, peer, problem, lock_reason;
    bool web_peer{}, temporary{}, controlling{}, locked{}, files_only{};
    string peer_id, peer_key, peer_user, desktop;
    guest::Status assist;
    bool guest_listen(bool on, const string& server);
    bool guest_password(const string& text, int days);
    bool guest_forget();
    bool guest_connect(const guest::Target& target);
    bool password_call() const { return admission.password; }
    void ask_cross(const string& target, const string& code, const string& mode = {});
    bool guest_call() const { return bool(visit); }
    bool call_relay_allowed() const { return visit ? visit->relay_allowed : relay_allowed(); }
    int screen{}, screen_count{1};
    DisplayList displays;
    bool waiting_display{};
    SessionSettings session_settings;
    void change_settings(const Json& command);
    void retry_settings();
    void display_changed();

    bool connected() const { return path_round != 0; }
    bool weak_link() const {
        auto channel = remote.load();
        return channel && verified && channel->weak_link();
    }
    bool relayed() const {
        auto channel = remote.load();
        return connected() && channel && channel->relayed();
    }
    bool direct() const { return connected() && !relayed(); }
    bool relay_allowed() const { return ice.relay_allowed; }
    bool can_switch_path() const;
    void switch_path(bool relay);

    QualityRows quality(bool copy = false) const;
    string diagnostics_log() const;
    wstring route_label() const;
    string route_phase() const;

    bool measuring() const {
        auto channel = remote.load();
        return channel && channel->pairing();
    }

    bool can_retry_direct() const;
    void retry_direct();

    bool hosting() const { return as_host && call != CallState::idle; }

    bool same_account() const { return signed_in() && !temporary && !peer_user.empty() && peer_user == profile.user; }

    string fingerprint() const;
    void permission(bool enabled);
    void desktop_changed();
    void show_login();
    bool console_ready() const;
    string lock_state() const;
    bool set_ice(const string& policy, const string& server, std::optional<bool> paired = {},
                 const string& route = {});

    bool fake_stun() const { return ice.dns == "fake"; }

    string file_ticket() const;
    string drop_ticket() const;
    bool locate_drop(POINT point, std::function<void(wstring)> deliver);
    std::shared_ptr<FileSession> open_files();
    wstring file_hint() const;
    FileActivity file_activity() const;
    void request_files();

    bool card_control() const {
        return as_host && call == CallState::hosting && !choosing && controlling && hex_id(input_grant) &&
               exchange_allowed();
    }
    void set_clipboard(bool enabled);
    bool sharing_clipboard() const { return sync && sync->alive(); }
    void clipboard_changed();
    void share_menu(HWND owner, wstring* queue = nullptr);
    bool sends_directly() const;
    wstring transfer_label() const;

    wstring incoming_file_label() const {
        return files_only && transfer && transfer->incoming ? transfer_label() : L"";
    }

    void suspend();
    void select_screen(int index);
    int video_fps() const { return preferred_fps; }
    int video_mbps() const { return preferred_mbps; }
    void set_video(int fps, int mbps);
    int joining{}, network{};
    string address;
    bool publishing{};
    std::function<void()> wake;
    std::function<void(const Json&)> notify;
    std::function<void(Picture&&)> frame;

    bool online() const { return status == Status::online; }

    bool signed_in() const { return !profile.token.empty(); }

    void init(HWND owner, std::shared_ptr<ClipboardPort> port = {}, wstring downloads = {});
    void shutdown();
    void dispatch();
    unsigned tick();
    void sign_in(string url, string user, string password);
    void sign_out();
    void reconnect();
    void ask(const string& id, const string& code = {}, bool only = false);
    void answer(bool allow, bool operate = true);
    void end(const string& reason = {});
    void allow(bool enabled);
    void input(Json event);
    void join(int id, const string& name = {});
    void leave();
    Connectivity connectivity(const string& device) const;
    void probe(const string& id);
    void check_application(const string& id, int port, bool udp = false);
    void publish(string name, Target target, const string& protocol, bool open, const string& source,
                 const string& id = {});
    string route_health(const string& id) const;
    void pause_route(const Json& route);
    void unpublish(const string& id);
    bool tell(const Json& j);
    void error(const string& code);
    bool cancel_login();
};
} // namespace nl::win
