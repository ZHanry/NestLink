// Two real Runtime instances against the disposable gateway. Resolve the OS-specific
// functions here so this test never captures a desktop, sends input or touches the physical console.
#include "runtime.hpp"
#include "test_profile.hpp"
#include <iostream>
#include <psapi.h>

namespace nl::win {
bool unlocked = true, secure = false;
unsigned applied{};
string last_grant;
std::atomic<bool> send_video{};
std::atomic<int> seen_video{};

bool accessible_desktop() {
    return unlocked && !secure;
}

bool attached = true;
std::atomic<bool> broker_ok = true;
int console_inputs{};
string console_grant;

Station local_station() {
    return !attached ? Station::offline : unlocked ? Station::normal : Station::locked;
}

ConsolePermit::ConsolePermit(std::shared_ptr<ConsoleApproval> previous) {
    check(broker_ok && (previous || local_station() == Station::normal), "service");
    approval = previous ? std::move(previous) : std::make_shared<ConsoleApproval>();
    if (!approval->event)
        approval->event = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
}

bool ConsolePermit::alive() const {
    return broker_ok && approval && approval->valid();
}

void ConsoleView::queue(const Json& event, bool) {
    ++console_inputs;
    console_grant = str(event, "grant");
}

void Control::reset() {}

bool Control::apply(const Json& input, const RECT&) {
    last_grant = str(input, "grant");
    ++applied;
    return true;
}

void Host::select(int index) {
    selected = index;
}

int Host::switch_source(bool value, const std::shared_ptr<ConsoleView>& view) {
    paused = value;
    source = view;
    return 1;
}

void Host::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    changed.notify_one();
}

void Host::ack(int frame) {
    std::lock_guard lock(mutex);
    acknowledged = frame;
    seen_video = frame;
    changed.notify_one();
}

void Host::keyframe() {
    std::lock_guard lock(mutex);
    refresh = true;
    changed.notify_one();
}

RECT Host::bounds() {
    return {0, 0, 1920, 1080};
}

void Host::stream(const std::shared_ptr<Channel>& channel, const Notify& notify) {
    if (!send_video.exchange(false))
        return;
    Com com;
    try {
        VideoEncoder encoder(true);
        Picture image{640, 360, std::vector<BYTE>(640 * 360 * 4, 72)};
        for (int i = 1; i <= 6; ++i) {
            for (int y = 100; y < 200; ++y)
                memset(image.bgra.data() + (y * 640 + i * 50) * 4, 189, 50 * 4);
            auto data = encoder.encode(image, i, 0, i == 1 || i == 5);
            if (i == 3)
                continue; // Force the real native receiver to request a new IDR.
            check(channel->send(data), "synthetic video");
            std::unique_lock lock(mutex);
            check(changed.wait_for(lock, 5s,
                                   [&] { return stopped || (i == 4 ? refresh : acknowledged == i); }),
                  "missing frame acknowledgement or IDR request");
            if (stopped)
                return;
        }
    } catch (const std::exception& e) {
        std::cerr << "synthetic H.264 stream: " << e.what() << '\n';
        notify({{"op", "host_error"}, {"code", "codec"}});
    }
}
} // namespace nl::win

using namespace nl;
using namespace nl::win;

namespace {
struct Client {
    Runtime app;
    HWND window{};
    int invites{}, starts{}, resumes{}, connections{}, frames{};
    string error;
    bool starting{}, resumed{};
    Json history;

    explicit Client(const Profile& profile) {
        window = CreateWindowExW(0, L"STATIC", L"Session", 0, 0, 0, 1, 1, HWND_MESSAGE, nullptr,
                                 GetModuleHandleW(nullptr), nullptr);
        check(window && profile.save(), "fixture");
        app.notify = [&](const Json& event) {
            auto op = str(event, "op");
            if (op == "welcome")
                ++connections;
            if (op == "invite")
                ++invites;
            if (op == "start") {
                starting = true;
                resumed = flag(event, "resumed");
            }
            if (op == "rights" && starting) {
                starting = false;
                ++starts;
                if (resumed)
                    ++resumes;
            }
            if (op == "error")
                error = str(event, "code");
            if (op == "history")
                history = event.at("entries");
        };
        app.frame = [&](Picture p) {
            check(p.width == 640 && p.height == 360 && p.bgra.size() == 640 * 360 * 4, "native playback");
            ++frames;
        };
        app.init(window);
        check(app.profile.id == profile.id, "wrong profile");
    }

    void pump() {
        MSG msg{};
        while (PeekMessageW(&msg, window, 0, 0, PM_REMOVE))
            DispatchMessageW(&msg);
        app.dispatch();
        app.tick();
    }

    ~Client() {
        app.shutdown();
        DestroyWindow(window);
    }
};

// Observe two signed-in, inactive runtimes at the same 500 ms interval as the tray.
// No performance threshold is imposed on slower hosts or virtual machines.
void idle_sample(Client& host, Client& viewer) {
    auto cpu = [] {
        FILETIME start{}, stop{}, kernel{}, user{};
        check(GetProcessTimes(GetCurrentProcess(), &start, &stop, &kernel, &user), "process times");
        auto ticks = [](FILETIME time) {
            return (uint64_t(time.dwHighDateTime) << 32) + time.dwLowDateTime;
        };
        return ticks(kernel) + ticks(user);
    };
    const auto began = Clock::now();
    const auto initial = cpu();
    SIZE_T largest = 0;
    int samples = 0;
    while (Clock::now() - began < 180s) {
        host.pump();
        viewer.pump();
        check(host.app.online() && viewer.app.online() && host.connections == 1 &&
                  viewer.connections == 1 && host.app.call == CallState::idle &&
                  viewer.app.call == CallState::idle,
              "idle session interruption");
        PROCESS_MEMORY_COUNTERS memory{};
        check(GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory)), "process memory");
        largest = std::max(largest, memory.WorkingSetSize);
        ++samples;
        std::this_thread::sleep_for(500ms);
    }
    std::cout << "PASS: 180 s, two idle runtimes, " << samples << " samples, " << (cpu() - initial) / 10000
              << " ms process CPU, largest sampled working set " << largest << " bytes" << std::endl;
}

void run(const string& url, const string& password, bool measure_idle) {
    auto ep = Endpoint::from(url);
    check(!ep.tls && ep.host == L"127.0.0.1", "loopback test only");
    auto enroll = [&](const string& name) {
        auto p = Profile::device(url, "admin");
        auto credentials = login(ep, p, password, name);
        p.bind(str(credentials, "id"));
        p.remember = true;
        p.token = str(credentials, "token");
        return p;
    };
    auto a = enroll("Test Host"), b = enroll("Test Viewer");
    check(a.id != b.id, "independent devices");
    Client host(a), viewer(b);
    auto& h = host.app;
    auto& v = viewer.app;
    auto wait = [&](const char* stage, auto ready) {
        auto limit = Clock::now() + 20s;
        while (!ready()) {
            host.pump();
            viewer.pump();
            if (Clock::now() >= limit) {
                std::cerr << "host=" << int(h.call) << " " << host.error << ", viewer=" << int(v.call)
                          << " " << viewer.error << std::endl;
                throw Failure(stage);
            }
            std::this_thread::sleep_for(10ms);
        }
    };
    auto idle = [&] { return h.call == CallState::idle && v.call == CallState::idle; };
    wait("online", [&] {
        if (!v.state.contains("devices"))
            return false;
        for (auto& d : v.state["devices"])
            if (str(d, "id") == a.id)
                return flag(d, "allow");
        return false;
    });
    if (measure_idle)
        idle_sample(host, viewer);
    h.set_lock_access(true);
    wait("attach from unlocked session", [&] { return h.console_ready(); });
    send_video = true;
    v.ask(a.id);
    wait("first same-account connection", [&] { return host.starts == 1 && viewer.starts == 1; });
    check(v.controlling && h.same_account() && !host.invites, "same-account connection prompted");
    check(!h.fingerprint().empty() && h.fingerprint() == v.fingerprint(), "safety number");
    h.permission(false);
    wait("view only", [&] { return !v.controlling; });
    wait("native H.264 playback and repair", [&] { return seen_video == 6 && viewer.frames == 4; });
    wait("native direct", [&] { return h.direct() && v.direct(); });
    auto unchanged = v.sid;
    check(!v.set_ice("relay", ""), "no legacy relay policy");
    check(v.set_ice("missing", ""), "switch to unavailable adapter");
    wait("live opt-out", [&] { return !h.direct() && !v.direct() && !h.can_retry_direct(); });
    check(v.set_ice("system", ""), "enable direct");
    wait("live opt-in", [&] { return h.direct() && v.direct(); });
    check(unchanged == v.sid && host.invites == 0 && !v.controlling, "route change widened access");
    std::cout << "PASS: native H.264 playback, missing frame repair and live route changes\n";
    auto key = Json{{"kind", "key"}, {"key", 65}, {"down", true}};
    v.input(key);
    unlocked = false;
    h.desktop_changed();
    wait("same account view-only lock", [&] { return v.locked && v.desktop == "locked"; });
    check(h.console_ready() && !v.controlling && !console_inputs, "view only reached console");
    unlocked = true;
    h.desktop_changed();
    wait("return to view only", [&] { return !v.locked && !v.controlling; });
    h.permission(true);
    wait("control granted", [&] { return v.controlling; });
    v.input(key);
    wait("one input", [&] { return applied == 1; });
    secure = true;
    h.desktop_changed();
    wait("secure desktop", [&] { return v.locked && v.desktop == "secure"; });
    v.input(key);
    check(console_inputs == 0, "secure desktop granted logon access");
    secure = false;
    unlocked = false;
    h.desktop_changed();
    wait("lock during same-account session", [&] { return !v.locked && v.desktop == "console"; });
    v.input(key);
    wait("lock screen input", [&] { return console_inputs == 1; });
    check(hex_id(console_grant) && console_grant != last_grant && applied == 1, "lock isolation");
    auto old_console_grant = console_grant;
    broker_ok = false;
    wait("service loss", [&] { return v.locked && v.lock_reason == "service" && !h.console_ready(); });
    v.input(key);
    check(console_inputs == 1, "retained permission after service loss");
    broker_ok = true;
    wait("restore prior session approval while locked",
         [&] { return h.console_ready() && !v.locked && v.desktop == "console"; });
    v.input(key);
    wait("fresh grant after service recovery", [&] { return console_inputs == 2; });
    check(!console_grant.empty() && old_console_grant != console_grant, "old grant after service restart");
    unlocked = true;
    h.desktop_changed();
    h.set_lock_access(false);
    wait("restored control", [&] { return !v.locked && v.desktop.empty(); });
    h.permission(false);
    wait("control revoked", [&] { return !v.controlling; });
    v.input(key);
    v.end();
    wait("end", idle);
    check(applied == 1, "input after revocation");

    v.ask(a.id);
    wait("auto connect", [&] { return host.starts == 2 && viewer.starts == 2; });
    check(v.controlling && !host.invites, "new same-account connection");
    h.permission(false);
    wait("restrict before reconnect", [&] { return !v.controlling; });
    auto id = v.sid;
    v.suspend();
    wait("same authorized session", [&] { return host.resumes == 1 && viewer.resumes == 1; });
    check(v.sid == id && !v.controlling && host.invites == 0, "recover without widening");
    h.allow(false);
    wait("pause closes the session", idle);
    check(!Profile::load().allow, "pause not persisted");
    h.allow(true);
    wait("enabled again", [&] {
        for (auto& row : v.state["devices"])
            if (str(row, "id") == a.id)
                return flag(row, "allow");
        return false;
    });
    v.ask(a.id);
    wait("new full grant", [&] { return viewer.starts == 4 && v.controlling; });
    v.input(key);
    wait("first input in fresh call", [&] { return applied == 2; });
    const string old_grant = last_grant;
    check(hex_id(old_grant), "missing input grant");
    unlocked = false;
    h.desktop_changed();
    wait("paused by lock", [&] { return v.locked; });
    check(v.desktop == "locked" && !h.console_ready(), "lock access must be opt-in");
    v.input(key);
    unlocked = true;
    h.desktop_changed();
    wait("continue after lock", [&] { return !v.locked; });
    check(applied == 2 && v.call == CallState::viewing, "lock preserves call without input");
    v.input(key);
    wait("input after unlock", [&] { return applied == 3; });
    check(hex_id(last_grant) && last_grant != old_grant, "reused input grant after lock");
    const string unlocked_grant = last_grant, active_call = v.sid;
    h.suspend();
    wait("resume with control", [&] { return host.resumes == 2 && viewer.resumes == 2; });
    check(v.sid == active_call && v.controlling && host.invites == 0, "resume with existing permission");
    v.input(key);
    wait("input after resume", [&] { return applied == 4; });
    check(hex_id(last_grant) && last_grant != unlocked_grant, "reused input grant after interruption");
    h.suspend();
    wait("host disconnected", [&] { return v.call == CallState::recovering; });
    v.end();
    wait("end on viewer while host was offline", [&] { return h.online() && idle(); });
    check(host.error == "expired_call", "stale call should close on reconnect");
    host.error.clear();
    h.set_lock_access(true);
    wait("re-attach after unlocking", [&] { return h.console_ready(); });
    attached = false;
    h.desktop_changed();
    check(!h.console_ready(), "permit survived user switch");
    attached = true;
    h.desktop_changed();
    wait("return to signed-in console", [&] { return h.console_ready(); });
    unlocked = false;
    h.desktop_changed();
    auto ready_locked = [&] {
        for (auto& d : v.state["devices"])
            if (str(d, "id") == a.id)
                return flag(d, "online") && flag(d, "locked") && str(d, "lockState") == "ready";
        return false;
    };
    wait("advertised lock", ready_locked);
    h.suspend();
    check(!h.online() && h.console_ready(), "transport loss revoked console approval");
    wait("locked host reconnected", [&] { return h.online() && h.console_ready() && ready_locked(); });
    v.ask(a.id);
    wait("trusted locked connection",
         [&] { return viewer.starts == 6 && !v.locked && v.desktop == "console"; });
    check(host.invites == 0 && v.controlling, "no unattended grant");
    h.allow(false);
    wait("pause all", idle);
    check(!h.console_ready(), "permit survived disabling remote access");
    unlocked = true;
    h.desktop_changed();
    h.allow(true);
    h.tell({{"op", "assist"}, {"enabled", true}});
    wait("assistance code", [&] { return !h.assist_code.empty(); });
    auto code = h.assist_code;
    v.ask("", code);
    wait("temporary consent", [&] { return h.call == CallState::invited; });
    check(!h.same_account() && h.temporary && h.assist_code.empty(), "one time consent");
    h.answer(true, false);
    wait("temporary view", [&] { return viewer.starts == 7; });
    check(!v.controlling && !h.same_account() && host.invites == 1, "temporary trust");
    h.permission(true);
    wait("temporary operator", [&] { return v.controlling && v.temporary; });
    wait("local permission restored", [&] { return h.console_ready(); });
    unlocked = false;
    h.desktop_changed();
    wait("temporary sessions cannot operate lock", [&] { return v.locked && v.desktop == "locked"; });
    v.input(key);
    check(console_inputs == 2, "temporary session reached console");
    unlocked = true;
    h.desktop_changed();
    wait("temporary access resumed", [&] { return !v.locked && v.controlling; });
    v.suspend();
    v.end();
    wait("cancel while offline", [&] { return v.online() && idle(); });
    check(viewer.resumes == 2, "resurrected ended session");
    v.ask("", code);
    wait("spent code", idle);
    check(viewer.error == "assist", "spent code reused");
    h.tell({{"op", "assist"}, {"enabled", true}});
    wait("fresh assistance code", [&] { return !h.assist_code.empty(); });
    v.ask("", h.assist_code);
    wait("assistance requires consent", [&] { return h.call == CallState::invited; });
    h.answer(false);
    wait("declined", idle);
    check(viewer.error == "denied", "declined assistance");
    h.tell({{"op", "history"}});
    wait("history", [&] { return host.history.size() >= 5; });
    check(number(host.history[0], "temporary") == 1 && !host.history[0]["ended"].is_null(), "audit");
    h.tell({{"op", "revoke"}, {"id", b.id}});
    wait("removed", [&] { return !v.signed_in(); });
    h.tell({{"op", "revoke"}, {"id", a.id}});
    wait("cleanup", [&] { return !h.signed_in(); });
    check(!h.console_ready(), "permit survived sign out");
    std::cout << "PASS: two Windows runtimes, consent, input grants, recovery, simulated lock, opt-in, "
                 "one-time assistance, history and removal\n";
}
} // namespace

int main(int argc, char** argv) {
    bool measure_idle = argc == 2 && string_view(argv[1]) == "--idle";
    if (argc != 1 && !measure_idle)
        return 2;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return 1;
    try {
        Com com;
        TemporaryUser test;
        wchar_t url[512]{}, password[512]{};
        check(GetEnvironmentVariableW(L"NESTLINK_TEST_URL", url, 512) &&
                  GetEnvironmentVariableW(L"NESTLINK_TEST_PASSWORD", password, 512),
              "test URL and password required");
        run(utf8(url), utf8(password), measure_idle);
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
    WSACleanup();
}
