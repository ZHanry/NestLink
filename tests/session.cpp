// Two real Runtime instances against the disposable gateway. Resolve the OS-specific
// functions here so this test never captures a desktop, sends input or touches the physical console.
#include "runtime.hpp"
#include "test_profile.hpp"
#include "test_clipboard.hpp"
#include "field/text_page.hpp"
#include <iostream>
#include <psapi.h>
#ifdef NL_NATIVE_MOTION
#include "field/motion.hpp"
#endif

namespace nl::win {
// Never inspect the physical desktop in the gateway test. Exercise the
// real session grant, display mapping and request/reply on the wire.
wstring drop_folder(POINT point) {
    return point.x == 1919 && point.y == 1079 ? L"C:\\fixture\\destination" : L"";
}

std::atomic<bool> unlocked = true;
std::atomic<bool> secure = false;
unsigned applied{};
string last_grant;
std::vector<int> paste_keys;
bool record_paste{};
std::bitset<256> released_by_reset;
std::atomic<bool> send_video{};
std::weak_ptr<ConsoleView> simulated_console;
bool hold_login{}, fail_console_capture{}, fail_at_grant{};
bool clock_visible{}, accept_clock = true;
unsigned clock_presses{};
std::atomic<int> seen_video{};
#ifdef NL_DIRECT_LOOPBACK
std::atomic<bool> sustained{};
std::atomic<int> last_synthetic{};
#endif

bool accessible_desktop() {
    return unlocked && !secure;
}

std::atomic<bool> attached = true;
std::atomic<bool> broker_ok = true;
int console_inputs{};
string console_grant;
std::weak_ptr<ConsoleApproval> console_approval;

Station local_station() {
    return !attached ? Station::offline : unlocked ? Station::normal : Station::locked;
}

LoginSurface curtain_identity() {
    return clock_visible && local_station() == Station::locked ? LoginSurface{"curtain", 7}
                                                               : LoginSurface{};
}

bool CurtainDesk::idle() {
    return true;
}

unsigned CurtainDesk::press() {
    check(clock_visible && local_station() == Station::locked, "wrong desktop for clock");
    ++clock_presses;
    if (accept_clock)
        clock_visible = false;
    return accept_clock ? 2 : 0;
}

bool CurtainDesk::lift() {
    return true;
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
    check(stage == ConsoleStage::streaming, "input outside simulated login");
    ++console_inputs;
    console_grant = str(event, "grant");
    console_approval = permit->approval;
}

bool Control::reset() {
    released_by_reset |= keys;
    keys.reset();
    return true;
}

bool Control::apply(const Json& input, const RECT& area) {
#ifdef NL_NATIVE_MOTION
    if (motion::multi) {
        motion::input_area = area;
        if (str(input, "kind") == "key")
            keys.set(number(input, "key"), flag(input, "down"));
    } else
        motion::apply(input);
#else
    (void)area;
#endif
    if (record_paste) {
        auto key = number(input, "key", 0);
        keys.set(key, flag(input, "down"));
        paste_keys.push_back(flag(input, "down") ? key : -key);
        return true;
    }
    last_grant = str(input, "grant");
    ++applied;
    return true;
}

int desktop_fps{}, desktop_mbps{};

// Keep real direct-channel framing, authorization, monitor selection,
// worker dispatch and grant changes. Never start an OS settings helper.
std::atomic<int> settings_calls{}, settings_revoked{}, settings_ended{};
std::atomic<bool> selected_identity{}, delay_setting{};
std::atomic<int> settings_confirmed{};

class FakeSettings final : public SettingsLink {
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<Json> commands;
    bool done{};

public:
    bool request(Json cmd) override {
        std::lock_guard lock(mutex);
        if (done)
            return false;
        commands.push_back(std::move(cmd));
        wake.notify_one();
        return true;
    }
    void close(bool revoke) override {
        std::lock_guard lock(mutex);
        if (!std::exchange(done, true))
            ++(revoke ? settings_revoked : settings_ended);
        wake.notify_one();
    }
    void run(const Notify& notify) override {
        SessionSettings state;
        for (;;) {
            Json command;
            {
                std::unique_lock lock(mutex);
                wake.wait(lock, [&] { return done || !commands.empty(); });
                while (!done && delay_setting)
                    wake.wait_for(lock, 20ms);
                if (done)
                    return;
                command = std::move(commands.front());
                commands.pop_front();
            }
            const auto option = str(command, "option");
            if (option == "decoded") {
                ++settings_confirmed;
                continue;
            }
            ++settings_calls;
            if (option == "lock")
                state.lock = flag(command, "value");
            else if (option == "mute")
                state.mute = flag(command, "value");
            else if (option == "shade")
                state.shade = flag(command, "value");
            else if (option == "mode") {
                selected_identity = str(command, "identity") == "fixture-other" &&
                                    number(command, "width") == 1280 && number(command, "height") == 720;
                state.modified = true;
            } else
                state.error = "unsupported";
            auto result = state.message();
            result["reply"] = true;
#ifdef NL_NATIVE_MOTION
            result["confirm"] = motion::multi && option == "mode";
#endif
            notify(std::move(result));
        }
    }
};

void recover_settings() {}

std::shared_ptr<SettingsLink> make_settings_link() {
    return std::make_shared<FakeSettings>();
}

std::atomic<bool> hold_catalog{};
#ifndef NL_NATIVE_MOTION
std::weak_ptr<Channel> test_channel;
std::atomic<bool> browser_edge{};

void Host::rescan() {
    std::lock_guard lock(mutex);
    auto channel = test_channel.lock();
    if (paused || source || stopped || hold_catalog || !channel || catalog.empty())
        return;
    active = catalog.at(selected).area;
    display_dirty = false;
    catalog_known = true;
    check(channel->tell(display_list(catalog, selected, ++revision, 1)), "synthetic displays");
}

bool Host::select(int index, int generation) {
    std::lock_guard lock(mutex);
    if (generation != revision || index < 0 || index >= int(catalog.size()) || index == selected)
        return false;
    auto channel = test_channel.lock();
    if (!channel)
        return false;
    selected = index;
    active = catalog.at(index).area;
    return channel->tell(display_list(catalog, index, ++revision, 7));
}

int Host::switch_source(bool value, const std::shared_ptr<ConsoleView>& view, bool) {
    bool need_catalog = false;
    {
        std::lock_guard lock(mutex);
        paused = value;
        source = view;
        simulated_console = view;
        if (view && (std::exchange(fail_console_capture, false) ||
                     (view->stage == ConsoleStage::ready && std::exchange(fail_at_grant, false))))
            view->stage = ConsoleStage::failed;
        if (paused || view) {
            display_dirty = true;
            active = {};
            selected = 0;
        } else {
            desktop_fps = requested_fps;
            desktop_mbps = requested_mbps;
            need_catalog = display_dirty;
        }
    }
    if (need_catalog)
        rescan();
    return 1;
}

void Host::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    test_channel.reset();
    changed.notify_one();
}

void Host::ack(int frame, int) {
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

std::optional<RECT> Host::input_area(int index, int generation, int) {
    std::lock_guard lock(mutex);
    if (index != selected || stopped || paused ||
        (!source && (!revision || generation != revision || display_dirty || IsRectEmpty(&active))))
        return {};
    return active;
}

void Host::stream(const std::shared_ptr<Channel>& channel, const Notify& notify) {
    Com com;
    try {
        {
            std::lock_guard lock(mutex);
            if (stopped)
                return;
            Output first;
            first.area = {0, 0, 1920, 1080};
            first.info = {L"Main", {1920, 1080}, 100};
            first.modes = {{1920, 1080}, {1280, 720}};
            first.scales = {100, 125};
            first.identity = L"fixture-main";
            Output other = first;
            other.area = {-1920, -100, 0, 980};
            other.info.name = L"Left";
            other.identity = L"fixture-other";
            catalog = {first, other};
            test_channel = channel;
        }
        rescan();
        if (!send_video.exchange(false))
            return;
        const bool check_edge = browser_edge;
        check(!check_edge || edge_padding, "browser did not announce padding support");
        VideoEncoder encoder(!check_edge, edge_padding);
        Picture image{640, 360, std::vector<BYTE>(640 * 360 * 4, 72)};
        if (check_edge) {
            image = text_page::page(text_page::sheet(1366, 768), 0, false);
            text_page::mark_right_edge(image);
        }
        for (int i = 1; i <= 6; ++i) {
            for (int y = 100; y < 200; ++y)
                memset(image.bgra.data() + (y * image.width + i * 50) * 4, 189, 50 * 4);
            auto data = encoder.encode(image, i, 0, i == 1 || i == 5);
            if (i == 3)
                continue; // Force the real native receiver to request a new IDR.
            check(channel->send(data), "synthetic video");
            std::unique_lock lock(mutex);
            if (!changed.wait_for(lock, 5s,
                                  [&] { return stopped || (i == 4 ? refresh : acknowledged == i); })) {
                std::cerr << "synthetic serial=" << i << " ack=" << acknowledged << " refresh=" << refresh
                          << std::endl;
                throw Failure("missing frame acknowledgement or IDR request");
            }
            if (stopped)
                return;
        }
#ifdef NL_DIRECT_LOOPBACK
        if (sustained) {
            // Keep several frames in flight over the impaired link. All
            // capture and input here remain synthetic, including after CUT.
            auto start = Clock::now();
            int i = 6;
            while (Clock::now() - start < 61s) {
                auto due = Clock::now() + 65ms;
                bool key;
                {
                    std::unique_lock lock(mutex);
                    check(changed.wait_for(lock, 5s,
                                           [&] { return stopped || refresh || acknowledged + 4 > i; }),
                          "sustained playback stalled");
                    if (stopped)
                        return;
                    key = std::exchange(refresh, false);
                }
                ++i;
                const int x = (i * 9) % 560;
                std::fill(image.bgra.begin(), image.bgra.end(), BYTE(72));
                for (int y = 100; y < 200; ++y)
                    memset(image.bgra.data() + (y * 640 + x) * 4, 189, 80 * 4);
                check(channel->send(encoder.encode(image, i, 0, key || i % 60 == 0)), "continuous H.265");
                std::this_thread::sleep_until(due);
            }
            last_synthetic = i;
        }
#endif
    } catch (const std::exception& e) {
        std::cerr << "synthetic H.265 stream: " << e.what() << '\n';
        notify({{"op", "host_error"}, {"code", "hevc_encoder"}});
    }
}
#endif
} // namespace nl::win

using namespace nl;
using namespace nl::win;

namespace {
struct Client {
    Runtime app;
    std::shared_ptr<test::TestClipboard> port;
    HWND window{};
    int file_offers{};
    int invites{}, starts{}, resumes{}, connections{}, frames{}, service_failures{}, approvals{};
#ifdef NL_DIRECT_LOOPBACK
    Clock::time_point first_frame{}, last_frame{};
    std::chrono::milliseconds worst_gap{};
#endif
    string error;
    bool starting{}, resumed{};
#ifdef NL_DIRECT_LOOPBACK
    bool ethernet{};

    void fixture_adapter() const {
        if (app.profile.ice_policy == "auto")
            SetEnvironmentVariableA("NESTLINK_FIXTURE_ADAPTER", ethernet ? "b" : "a");
    }
#endif
    Json history;

    explicit Client(const Profile& profile, bool clipboard) {
        window = CreateWindowExW(0, L"STATIC", L"Session", 0, 0, 0, 1, 1, HWND_MESSAGE, nullptr,
                                 GetModuleHandleW(nullptr), nullptr);
        check(window && profile.save(), "fixture");
        app.notify = [&](const Json& event) {
            auto op = str(event, "op");
#ifdef NL_NATIVE_MOTION
            if (op == "pointer") {
                check(pointer_update(event) && app.controlling, "invalid cursor");
                if (number(event, "shape") == pointer_custom)
                    check(PointerImage::parse(event) == motion::resize.image, "cursor pixels or hotspot");
                motion::on_pointer(event);
                ++motion::shapes;
            }
#endif
            if (op == "welcome")
                ++connections;
            if (op == "console_unavailable")
                ++service_failures;
            if (op == "console_ready")
                ++approvals;
            if (op == "invite")
                ++invites;
            if (op == "transfer" && str(event, "status") == "offer")
                ++file_offers;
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
        app.frame = [&](Picture&& p) {
#ifdef NL_NATIVE_MOTION
            motion::show(std::move(p));
#else
            check(p.width == 640 && p.height == 360 && p.bgra.size() == 640 * 360 * 4, "native playback");
#ifdef NL_DIRECT_LOOPBACK
            if (sustained) {
                using namespace std::chrono;
                auto now = Clock::now();
                if (first_frame == Clock::time_point{})
                    first_frame = now;
                else
                    worst_gap = std::max(worst_gap, duration_cast<milliseconds>(now - last_frame));
                last_frame = now;
            }
#endif
#endif
            ++frames;
        };
        if (clipboard)
            port = std::make_shared<test::TestClipboard>();
        app.init(window, port, port ? port->dir.wstring() : wstring{});
        check(app.profile.id == profile.id, "wrong profile");
    }

    void pump() {
#ifdef NL_DIRECT_LOOPBACK
        fixture_adapter();
#endif
        MSG msg{};
        while (PeekMessageW(&msg, window, 0, 0, PM_REMOVE))
            DispatchMessageW(&msg);
        app.dispatch();
        app.tick();
        if (auto view = simulated_console.lock()) {
            if (view->stage == ConsoleStage::probing && !hold_login && !clock_visible)
                view->stage = ConsoleStage::ready;
            if (view->stage == ConsoleStage::starting)
                view->stage = ConsoleStage::streaming;
        }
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
        p.token = str(credentials, "token");
        return p;
    };
    auto a = enroll("Test Host"), b = enroll("Test Viewer");
    check(a.id != b.id, "independent devices");
#ifdef NL_DIRECT_LOOPBACK
    char mode[48]{}, port[8]{};
    const auto m = GetEnvironmentVariableA("NESTLINK_FIXTURE_MODE", mode, sizeof(mode));
    const auto p = GetEnvironmentVariableA("NESTLINK_FIXTURE_PRIMARY", port, sizeof(port));
    check(m && m < sizeof(mode) && p && p < sizeof(port) && nl::port(decimal(port)), "fixture settings");
    const string scenario(mode);
    a.ice_policy = scenario == "reverse-host" ? "a" : "b";
    b.ice_policy = scenario == "reverse-host" ? "b" : "a";
    const bool wlan_host = scenario == "auto-wlan" || scenario == "one-site" || scenario == "dns-wlan";
    if (scenario == "auto" || wlan_host || scenario.starts_with("motion"))
        a.ice_policy = b.ice_policy = "auto";
    if (scenario == "outage") {
        char proxy[8]{};
        auto size = GetEnvironmentVariableA("NESTLINK_FIXTURE_PROXY", proxy, sizeof(proxy));
        check(size && size < sizeof(proxy) && nl::port(decimal(proxy)), "fixture proxy");
        b.address = "http://127.0.0.1:" + string(proxy);
    }
    a.stun_server = b.stun_server = "127.0.0.1:" + string(port);
    if (scenario == "viewer-only")
        a.paired_udp = false;
    if (scenario == "host-only")
        b.paired_udp = false;
    if (scenario == "files-blocked" || scenario.starts_with("relay-"))
        a.paired_udp = b.paired_udp = false;
    if (scenario == "relay-only" || scenario == "relay-quality")
        b.route = "relay";
    auto rebound = a;
    rebound.bind(b.id);
    check(rebound.paired_udp == a.paired_udp && rebound.ice_policy == a.ice_policy &&
              rebound.recent != a.recent,
          "routing preferences on device change");
    // The desktop must work even while the Windows service is starting.
    broker_ok = scenario != "standard";
#else
    broker_ok = false;
#endif
#ifdef NL_DIRECT_LOOPBACK
    const bool clipboard = scenario == "standard" || scenario == "motion-5ms-files" || scenario.starts_with("relay-");
#else
    const bool clipboard = true;
#endif
    Client host(a, clipboard), viewer(b, clipboard);
#ifdef NL_DIRECT_LOOPBACK
    host.ethernet = !wlan_host;
    viewer.ethernet = !host.ethernet;
#endif
    auto& h = host.app;
    auto& v = viewer.app;
    auto wait = [&](const char* stage, auto ready) {
#ifdef NL_DIRECT_LOOPBACK
        auto limit = Clock::now() + 70s;
        wstring phase;
#else
        auto limit = Clock::now() + 20s;
#endif
        while (!ready()) {
            host.pump();
            viewer.pump();
#ifdef NL_DIRECT_LOOPBACK
            if (phase != h.route_label()) {
                phase = h.route_label();
                std::cout << stage << " " << utf8(phase) << std::endl;
            }
#endif
            if (Clock::now() >= limit) {
                std::cerr << "host=" << int(h.call) << " " << host.error << ", viewer=" << int(v.call)
                          << " " << viewer.error << std::endl;
#ifdef NL_DIRECT_LOOPBACK
                for (auto* side : {&h, &v})
                    for (const auto& [label, value] : side->quality(true))
                        if (label.find(L"智能直连") != wstring::npos)
                            std::cerr << utf8(label) << " " << utf8(value) << std::endl;
#endif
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
#ifdef NL_DIRECT_LOOPBACK
    if (scenario != "standard") {
        check(h.profile.paired_udp == a.paired_udp && v.profile.paired_udp == b.paired_udp,
              "opt-in not restored");
#ifdef NL_NATIVE_MOTION
        motion::multi = scenario == "motion-catalog";
        motion::delay_inventory = motion::multi;
        ScreenTest surface(v, scenario);
        const bool broken = scenario == "motion-broken";
        const bool drop_first = scenario == "motion-first";
        const bool late = scenario == "motion-delay";
        const bool busy = scenario == "motion-5ms-busy";
        const bool revoke_detail = scenario == "motion-15ms-still";
        const bool cut = scenario == "motion-5ms-cut";
        const bool slow = scenario == "motion-5ms-slow" || cut;
        static std::atomic<unsigned> blocked{};
        static std::atomic<bool> hold_video{};
        if (busy) {
            synthetic_video_busy = [] {
                static const auto start = Clock::now();
                if (!hold_video && (Clock::now() - start < 1s || Clock::now() - start >= 2s))
                    return false;
                ++blocked;
                return true;
            };
        }
        const bool change = scenario == "motion-switch";
        const bool files = scenario == "motion-5ms-files";
        const bool frozen = scenario == "motion-frozen" || change || files;
        const bool drop_ack = scenario == "motion-ack" || late;
        static std::atomic<bool> hold;
        hold = frozen;
        const bool repair = scenario == "motion-repair" || scenario == "motion-lost" || broken ||
                            drop_first || drop_ack || frozen;
        static std::atomic<int> frames_sent{}, requests{}, acknowledgments{}, suppressed{}, file_packets{};
        static std::atomic<Clock::time_point> first_tx, first_seen, second_tx;
        if (!repair)
            synthetic_wire = motion::record;
        static std::atomic<bool> hold_after_key{}, retired{}, stale{};
        static std::atomic<bool> withhold_receipts{};
        static std::atomic<unsigned> metadata{}, settings{}, grants{};
        static std::atomic<bool> fail_description{}, hold_list{true};
        if (motion::multi) {
            // A full SCTP queue before the first display list and settings.
            // These descriptions can be retried without restarting the call.
            synthetic_sealed = [](string_view data) {
                if (fail_description && data.starts_with('J') &&
                    str(parse(data.substr(1)), "kind") == "display" && fail_description.exchange(false))
                    throw Failure("send");
            };
            synthetic_metadata_busy = [](string_view data) {
                auto kind = str(parse(data), "kind");
                if (kind == "rights")
                    ++grants;
                if (kind == "display") {
                    ++metadata;
                    return hold_list.load();
                }
                if (kind == "settingsState")
                    return ++settings == 1;
                return false;
            };
            synthetic_wire = [](string_view& packet) {
                if (packet.starts_with('V') && hold_video) {
                    ++blocked;
                    return false;
                }
                if (packet.starts_with('J') && withhold_receipts &&
                    str(parse(packet.substr(1)), "kind") == "seen") {
                    ++suppressed;
                    return false;
                }
                return true;
            };
        }
        if (revoke_detail) {
            synthetic_video_busy = [] {
                if (!hold_video)
                    return false;
                ++blocked;
                return true;
            };
            synthetic_wire = [](string_view& packet) {
                if (packet.starts_with('V') && packet.size() > 6) {
                    if (retired && !(packet[6] & 8))
                        stale = true;
                    if ((packet[6] & 1) && hold_after_key.exchange(false))
                        hold_video = true;
                }
                return motion::record(packet);
            };
        }
        if (slow) {
            synthetic_wire = [](string_view& packet) {
                if (packet.starts_with('V') && packet.size() > 6 && (packet[6] & 1) && ++frames_sent == 1) {
                    static string frame;
                    first_tx = Clock::now();
                    // Expand a real IDR with an HEVC filler_data NAL.
                    frame = string(packet) + string("\0\0\1\x4c\1", 5);
                    frame.append(980000, '\xff');
                    frame += '\x80';
                    packet = frame;
                }
                return true;
            };
        }
        if (repair) {
            synthetic_wire = [drop = scenario == "motion-lost", drop_first, drop_ack, late, broken,
                              files](string_view& packet) {
                if (files)
                    motion::record(packet);
                if (packet.front() == 'V') {
                    auto frame = ++frames_sent;
                    if (frame == 1) {
                        first_tx = Clock::now();
                        if (drop_first)
                            return false;
                        if (!drop_ack && !hold)
                            packet = "V"; // corrupted first IDR on an otherwise still desktop
                    } else if (frame == 2)
                        second_tx = Clock::now();
                    if (broken)
                        packet = "V";
                } else if (packet.front() == 'C' && packet.size() >= chunk) {
                    ++file_packets;
                } else if (packet.front() == 'J') {
                    auto kind = str(parse(packet.substr(1)), "kind");
                    if (kind == "seen") {
                        if (++acknowledgments == 1)
                            first_seen = Clock::now();
                        if (hold || (drop_ack &&
                                     (late ? Clock::now() - first_tx.load() < 6s : acknowledgments == 1))) {
                            ++suppressed;
                            return false;
                        }
                    } else if (kind == "keyframe" && ++requests == 1 && drop)
                        return false;
                }
                return true;
            };
        }
        const bool relayed = scenario == "relay-quality";
        if (relayed) {
            h.tell({{"op", "relay_policy"}, {"enabled", true}});
            wait("administrator enabled relay", [&] { return h.relay_allowed() && v.relay_allowed(); });
        }
        v.ask(a.id);
        Clock::time_point cut_at{}, direct_start{};
        wait("motion desktop", [&] {
            if (direct_start == Clock::time_point{} && h.direct() && v.direct())
                direct_start = Clock::now();
            if (broken)
                return frames_sent && idle();
            if (cut && frames_sent && cut_at == Clock::time_point{} &&
                Clock::now() - first_tx.load() >= 3s) {
                cut_at = Clock::now();
                std::cout << "CUT" << std::endl;
            }
            if (cut_at != Clock::time_point{}) {
                check(!viewer.frames && Clock::now() - cut_at < 12s, "interrupted IDR did not expire");
                return !h.direct();
            }
            if (slow && frames_sent && (!h.direct() || !v.direct()))
                throw Failure("retired while the first IDR was still in transit");
            return viewer.starts && viewer.frames &&
                   (relayed ? h.relayed() && v.relayed() : h.direct() && v.direct());
        });
        check((broken || h.same_account()) && !host.invites, "motion call permission");
        if (broken) {
            check(host.error == "hevc_decoder" && viewer.error == host.error && !viewer.frames &&
                      frames_sent >= 3 && requests >= 2 && !acknowledgments,
                  "missing HEVC failure");
            std::cout << "PASS: repeated decoder failure reported to both peers" << std::endl;
        } else if (cut) {
            check(cut_at != Clock::time_point{} && !viewer.frames, "incomplete IDR was presented");
            std::cout << "PASS: progress expired after interrupted IDR in "
                      << motion::ms(Clock::now() - cut_at) << " ms" << std::endl;
        } else {
            check(v.controlling, "motion input grant");
            for (auto side : {&h, &v}) {
                const auto panel = side->quality();
                for (const auto& name : {L"控制端 IP", L"被控端 IP"}) {
                    const auto it = std::find_if(panel.begin(), panel.end(),
                                                 [&](const auto& row) { return row.first == name; });
                    if (!relayed)
                        check(it != panel.end() && it->second.starts_with(L"127."), "live direct IP missing");
                }
                for (const auto& [name, value] : side->quality(true))
                    check(name != L"控制端 IP" && name != L"被控端 IP" &&
                              value.find(L"127.0.") == wstring::npos,
                          "IP leaked into copied diagnostics");
            }
            if (motion::multi) {
                std::cout << "Direct to first picture " << motion::ms(Clock::now() - direct_start) << " ms"
                          << std::endl;
                check(motion::reading_inventory && metadata > 0 && !v.displays.revision,
                      "desktop waited for the display driver or deferred list");
                hold_list = false;
                wait("deferred descriptions", [&] {
                    return v.displays.revision && metadata >= 2 && settings >= 2 &&
                           v.session_settings.allowed;
                });
                check(!v.waiting_display, "a late display list hid the decoded picture");
                // Hold the driver longer than the complete hello-retry window.
                wait("slow catalog with working media", [&] { return Clock::now() - direct_start >= 12s; });
                check(grants == 1 && motion::reading_inventory && h.direct() && v.direct(),
                      "a delayed description restarted the direct path");
                const auto log = h.diagnostics_log();
                for (const auto* event :
                     {"显示器列表暂缓发送", "已补发显示器列表", "会话设置暂缓发送", "已补发会话设置"})
                    check(log.find(event) != string::npos, "missing metadata retry event");
                const auto initial_revision = v.displays.revision;
                motion::delay_inventory = false;
                wait("late inventory", [&] {
                    return v.displays.modes.size() == 2 && v.displays.revision == initial_revision;
                });
                std::cout << "PASS: first decoded picture while display driver blocked; accepted late "
                             "modes without a restart"
                          << std::endl;
                // Use the production Host, video decoder and input gate.
                // Drop video only, retaining ordered control messages as
                // barriers. No delays are needed to prove an input was lost.
                wait("primary picture", [&] {
                    return v.screen_count == 2 && !v.waiting_display && v.session_settings.allowed;
                });
                const Json move{{"kind", "move"}, {"x", 32000}, {"y", 29000}};
                const Json press{{"kind", "key"}, {"key", 90}, {"down", true}};
                v.input(press);
                wait("initial key", [&] { return applied == 1; });
                auto previous = v.displays.revision;
                hold_video = true;
                h.display_changed();
                wait("same-index early catalog", [&] {
                    return blocked > 0 && v.waiting_display && v.displays.revision > previous;
                });
                check(released_by_reset.test(90), "held key survived display replacement");
                v.input({{"kind", "key"}, {"key", 90}, {"down", false}});
                v.input(move);
                v.input({{"kind", "button"}, {"x", 40}, {"y", 40}, {"button", 0}, {"down", true}});
                v.select_screen(1);
                wait("early screen switch", [&] { return v.screen == 1 && v.waiting_display; });
                check(applied == 1, "input before same-index replacement pixels");
                const auto skipped = blocked.load();
                h.permission(false);
                wait("rights skipped video", [&] { return !v.controlling && blocked > skipped; });
                h.permission(true);
                wait("grant before switched pixels", [&] { return v.controlling && v.waiting_display; });
                v.input(move);
                v.select_screen(0);
                wait("old pixels after regrant", [&] { return v.screen == 0 && v.waiting_display; });
                check(applied == 1, "rights watermark counted as a decoded frame");
                secure = true;
                h.desktop_changed();
                wait("secure transition", [&] { return v.locked; });
                secure = false;
                h.desktop_changed();
                wait("unlock before pixels", [&] { return !v.locked && v.waiting_display; });
                v.input(move);
                v.select_screen(1);
                wait("delayed left display", [&] { return v.screen == 1 && v.waiting_display; });
                check(applied == 1, "input before unlocked pixels");
                hold_video = false;
                h.display_changed();
                wait("new pixels on selected display", [&] { return !v.waiting_display && v.screen == 1; });
                check(applied == 1, "stale input replayed");
                v.input(move);
                wait("left monitor input", [&] { return applied == 2; });
                check(motion::input_area.left < 0 && motion::input_area.top == -100,
                      "wrong capture rectangle for negative origin");
                const auto prior_inventory = v.displays.revision;
                motion::miss_scan = true;
                h.display_changed();
                wait("recover temporarily missing catalog", [&] {
                    return !motion::miss_scan && v.displays.revision > prior_inventory &&
                           !v.waiting_display && v.session_settings.allowed;
                });
                check(v.screen == 1, "temporary display outage reset the chosen monitor");
                withhold_receipts = true;
                v.change_settings({{"option", "mode"}, {"width", 1280}, {"height", 720}});
                wait("unacknowledged display", [&] {
                    return v.session_settings.modified && suppressed > 0 && !v.waiting_display;
                });
                v.input(move);
                wait("input despite dropped frame receipt", [&] { return applied == 3; });
                check(v.session_settings.busy && !settings_confirmed && selected_identity,
                      "input confirmed pending display");
                withhold_receipts = false;
                h.display_changed();
                wait("confirmed display", [&] { return !v.session_settings.busy && settings_confirmed == 1; });
                for (bool on : {true, false}) {
                    auto after = Clock::now() + 200ms;
                    wait("settle display", [&] { return Clock::now() >= after && !v.waiting_display; });
                    v.change_settings({{"option", "shade"}, {"value", on}});
                    wait("capture while shaded", [&] {
                        return !v.session_settings.busy && v.session_settings.shade == on &&
                               motion::captured_shade == on && !v.waiting_display;
                    });
                }
                // Hold the settings reply longer than the host watchdog.
                // Slow driver calls may not strand the video worker.
                auto after = Clock::now() + 200ms;
                wait("settle before stalled guard", [&] { return Clock::now() >= after; });
                const auto revision = v.displays.revision;
                delay_setting = true;
                v.change_settings({{"option", "shade"}, {"value", true}});
                wait("resume picture despite stalled guard", [&] {
                    return v.session_settings.error == "slow" && v.displays.revision > revision &&
                           v.session_settings.busy && motion::captured_shade && !v.waiting_display;
                });
                check(!v.session_settings.shade, "unconfirmed privacy shown as enabled");
                delay_setting = false;
                wait("late guard reply", [&] {
                    return !v.session_settings.busy && v.session_settings.shade &&
                           v.session_settings.error.empty() && !v.waiting_display;
                });
                std::cout << "PASS: video resumes on guard deadline, delayed privacy confirmation accepted"
                          << std::endl;
                std::cout << "PASS: display and grant changes, held release, no replay, negative origin, "
                             "independent input and receipt, privacy capture path" << std::endl;
                const auto first_grants = grants.load();
                const auto old_frames = viewer.frames;
                fail_description = true;
                h.display_changed();
                wait("send failure after sealing", [&] { return !fail_description && !h.direct(); });
                wait("fresh catalog after retry", [&] {
                    return h.direct() && v.direct() && grants > first_grants && v.displays.revision &&
                           viewer.frames > old_frames && !v.waiting_display && v.session_settings.allowed;
                });
                std::cout << "PASS: deferred metadata on busy, fresh round after actual send failure"
                          << std::endl;
            } else if (slow) {
                const auto elapsed = Clock::now() - first_tx.load();
                check(elapsed > 6s && viewer.starts == 1 && frames_sent == 1, "slow first IDR");
                std::cout << "PASS: slow IDR over live connection in " << motion::ms(elapsed) << " ms"
                          << std::endl;
            } else if (frozen) {
                if (files) {
                    wait("clipboard during stalled video",
                         [&] { return h.sharing_clipboard() && v.sharing_clipboard(); });
                    auto batch = test::documents(*host.port);
                    std::filesystem::resize_file(batch.files.front(), 3 * 1024 * 1024);
                    host.port->copy(batch);
                    h.clipboard_changed();
                }
                // A permanently unresponsive viewer must still trigger the existing
                // retry. Restore ACKs on the new path and require a fresh picture.
                auto start = first_tx.load();
                wait("stalled viewer", [&] {
                    // At 135 kB/s each repair IDR must clear both the file
                    // window and its own fragments before the ACK deadline.
                    check(Clock::now() - start < (files ? 24s : 16s), "unbounded retries without an ACK");
                    return !h.direct();
                });
                std::cout << "viewer retry ms=" << motion::ms(Clock::now() - start)
                          << " packets=" << frames_sent.load() << " suppressed=" << suppressed.load()
                          << std::endl;
                check(Clock::now() - start >= 10s && suppressed >= 2 && frames_sent <= 7,
                      "video retry budget");
                if (files) {
                    check(file_packets > 8 && !viewer.port->writes,
                          "file traffic did not overlap ACK timeout");
                    const auto report = h.quality(true);
                    check(std::any_of(report.begin(), report.end(),
                                      [](const auto& row) {
                                          return row.first == L"最近失败" &&
                                                 row.second.find(L"视频帧回执超时") != wstring::npos;
                                      }),
                          "file traffic triggered the wrong retry cause");
                    std::cout << "PASS: frame ACK timeout with active transfer of " << file_packets.load()
                              << " blocks" << std::endl;
                }
                if (change)
                    check(SetEnvironmentVariableA("NESTLINK_FIXTURE_LAN", nullptr), "simulate loss of LAN");
                hold = false;
                auto retry = Clock::now();
                auto frames = viewer.frames;
                wait("reconnected viewer", [&] {
                    return h.direct() && v.direct() && viewer.frames > frames &&
                           acknowledgments > suppressed;
                });
                std::cout << "recovery ms=" << motion::ms(Clock::now() - retry) << std::endl;
            } else if (repair) {
                auto start = first_tx.load();
                auto online = [&] {
                    check(h.direct() && v.direct() && v.controlling, "lost healthy desktop path");
                };
                if (drop_ack) {
                    check(suppressed >= 1, "first frame ACK was not intercepted");
                    if (late) {
                        wait("slow viewer", [&] {
                            online();
                            return Clock::now() - start >= 6100ms;
                        });
                    }
                    // The next real change should be drawn without waiting for a
                    // separate retransmission of frame one's cumulative ACK.
                    surface.move_once();
                    wait("first input without independent ACK", [&] {
                        online();
                        return applied == 1;
                    });
                    wait("cumulative ACK", [&] {
                        online();
                        surface.paint();
                        return acknowledgments > suppressed && surface.latest_frame == 1;
                    });
                }
                auto elapsed = motion::ms(Clock::now() - start);
                std::cout << "still recovery ms=" << elapsed << " packets=" << frames_sent.load()
                          << " requests=" << requests.load() << " acks=" << acknowledgments.load()
                          << " suppressed=" << suppressed.load()
                          << " first_seen_ms=" << motion::ms(first_seen.load() - start)
                          << " second_tx_ms=" << motion::ms(second_tx.load() - start) << std::endl;
                check(frames_sent >= 2 && acknowledgments > suppressed && viewer.starts == 1,
                      "incomplete desktop repair");
                if (drop_ack)
                    check(applied == 1 && (late || elapsed < 2400), "stale or delayed first input");
                else
                    check(elapsed < 2400 && (drop_first || requests >= (scenario == "motion-lost" ? 2 : 1)),
                          "delayed still frame repair");
            } else {
                surface.run(h, v, [&] {
                    host.pump();
                    viewer.pump();
                });
                if (busy) {
                    check(blocked >= 10 && viewer.starts == 1 && motion::keys <= 2, "video queue recovery");
                    std::cout << "PASS: transient full video queue, retries=" << blocked.load()
                              << std::endl;
                }
                if (surface.levels) {
                    // The real Host has just sent 4K. Change to HD before the
                    // viewer learns about suspension, then resume a still screen.
                    secure = true;
                    h.desktop_changed();
                    v.set_video(30, 8);
                    wait("hold picture on secure desktop", [&] { return v.locked; });
                    const auto before = viewer.frames;
                    secure = false;
                    h.desktop_changed();
                    wait("first resumed picture", [&] { return !v.locked && viewer.frames > before; });
                    check(surface.received_width() == 1920, "resumed picture ignored requested quality");
                    std::cout << "PASS: first resumed picture reflects the new HD preference\n";
                }
            }
            if (busy) {
                hold_video = true;
                const auto prior = blocked.load();
                h.permission(true); // force a fresh picture into the busy queue
                wait("hold old picture", [&] { return blocked.load() > prior; });
            }
            if (revoke_detail) {
                // A new grant gets a keyframe, then an idle refinement pass.
                // Block the latter in the real video queue until revocation.
                hold_after_key = true;
                h.permission(true);
                wait("hold idle refinement", [&] { return blocked.load() > 0; });
                retired = true;
            }
            h.permission(false);
            wait("motion revoked", [&] { return !v.controlling; });
            hold_video = false;
            if (revoke_detail) {
                wait("new grant picture", [&] { return surface.embedded_pointer(); });
                check(!stale, "idle refinement outlived input grant");
                std::cout << "PASS: blocked detail frame retired on revoke" << std::endl;
            }
            if (busy || scenario == "motion-5ms") {
                const auto start = Clock::now();
                wait("view-only pointer on still frame", [&] { return surface.embedded_pointer(); });
                surface.paint();
                check(!motion::captured_local && !surface.local_pointer(), "double pointer");
                h.permission(true);
                wait("new local pointer", [&] { return v.controlling && !surface.embedded_pointer(); });
                surface.paint();
                check(motion::captured_local && surface.local_pointer() && Clock::now() - start < 3s,
                      "stale view-only pointer");
                std::cout << "PASS: single cursor through two grants on a still desktop in "
                          << motion::ms(Clock::now() - start) << " ms" << std::endl;
                h.permission(false);
                wait("motion revoked again", [&] { return !v.controlling; });
            }
        }
        auto before = applied;
        v.input({{"kind", "move"}, {"x", 100}, {"y", 100}});
        h.end();
        wait("motion end", idle);
        check(applied == before, "revoked pointer");
        for(auto side : {&h,&v})
            for (const auto& [name, value] : side->quality())
                if(name == L"控制端 IP" || name == L"被控端 IP")
                    check(value == L"—", "stale IP after session");
#else
        send_video = true;
        if (scenario == "browser-station") {
            browser_edge = true;
            wchar_t test_secret[64]{};
            check(GetEnvironmentVariableW(L"NESTLINK_TEST_CONTROL", test_secret, 64), "browser test password");
            check(h.guest_listen(true, {}), "enable test station");
            wait("station", [&] { return h.assist.link == guest::Link::online; });
            // Browser opens only after we are listening. The ephemeral test
            // code is piped to the runner and never added to its report.
            check(h.guest_password(utf8(test_secret), 1), "set password");
            wait("password saved", [&] { return !h.assist.saving && h.assist.password; });
            std::cout << "STATION " << h.assist.code << std::endl;
            wait("authenticated browser", [&] { return h.connected() && applied; });
            check(h.password_call() && h.relayed() && !host.invites && h.web_peer &&
                      h.controlling && !h.same_account(), "browser role");
            h.permission(false);
            wait("browser end", idle);
            check(!host.invites, "wrong password prompted the receiver");
            wait("manual web request", [&] { return h.call == CallState::invited; });
            check(!h.controlling && !h.connected(), "visitor needs consent");
            h.answer(false);
            wait("manual web denial", idle);
            std::cout << "PASS guest browser password and manual" << std::endl;
            wait("file-only browser", [&] { return h.files_only && h.relayed(); });
            check(!h.controlling && host.invites == 1, "browser file permission");
            wait("file-only end", idle);
            h.tell({{"op", "revoke"}, {"id", b.id}});
            wait("removed", [&] { return !v.signed_in(); });
            h.tell({{"op", "revoke"}, {"id", a.id}});
            wait("cleanup", [&] { return !h.signed_in(); });
            std::cout << "PASS browser to Windows over relay" << std::endl;
            return;
        }
        if (scenario == "guest-lan") {
            check(!h.relay_allowed(), "use an isolated server with relay off");
            h.tell({{"op", "revoke"}, {"id", b.id}});
            wait("sign out viewer", [&] { return !v.signed_in(); });
            h.tell({{"op", "revoke"}, {"id", a.id}});
            wait("sign out host", [&] { return !h.signed_in(); });
            check(h.guest_listen(true, url), "anonymous host");
            wait("receive device code", [&] {
                return h.assist.link == guest::Link::online && assistance_code(h.assist.code);
            });
            const auto code = h.assist.code;
            for (int i = 1; i <= 2; ++i) {
                const auto before = viewer.frames;
                send_video = true;
                check(v.guest_connect({url, code, "", "auto"}), "manual help");
                wait("local approval", [&] { return h.call == CallState::invited; });
                check(!h.signed_in() && !v.signed_in() && !h.controlling && !v.connected() &&
                          viewer.frames == before && host.invites == i, "consent required each time");
                h.answer(true, i == 2);
                wait("direct guest desktop", [&] {
                    return h.direct() && v.direct() && v.controlling == (i == 2) && viewer.frames > before;
                });
                check(h.temporary && v.temporary && !h.same_account() && !v.same_account() &&
                          !v.sends_directly() && !v.session_settings.allowed && !v.sharing_clipboard(),
                      "manual guest profile");
                if (i == 1) {
                    h.permission(true);
                    wait("local grant", [&] { return v.controlling; });
                }
                const auto inputs = applied;
                v.input({{"kind", "key"}, {"key", 70}, {"down", true}});
                wait("approved input", [&] { return applied > inputs; });
                h.permission(false);
                wait("local revoke", [&] { return !v.controlling; });
                v.end();
                wait("end direct help", idle);
                check(h.assist.code == code && !h.signed_in() && !v.signed_in(), "guest identity changed");
            }
            check(h.guest_listen(false, {}), "disable anonymous host");
            std::cout << "PASS native guest-lan, repeated consent, view only, grant and revoke\n";
            return;
        }
        if (scenario == "guest-access") {
            // Both servers are isolated lookalikes of the HTTPS gateway,
            // each with a separate SQLite store and administrator.
            wchar_t from[256]{}, credentials[256]{};
            check(GetEnvironmentVariableW(L"NESTLINK_ORIGIN_URL", from, 256) &&
                      GetEnvironmentVariableW(L"NESTLINK_ORIGIN_PASSWORD", credentials, 256) &&
                      Endpoint::from(utf8(from)).host == L"127.0.0.1" && url != utf8(from),
                  "second loopback server required");
            h.tell({{"op", "relay_policy"}, {"enabled", true}});
            wait("relay on B", [&] { return h.relay_allowed() && v.relay_allowed(); });
            check(h.guest_listen(true, {}), "enable code");
            auto ready = [&] { return h.assist.link == guest::Link::online && assistance_code(h.assist.code); };
            wait("station ready", ready);
            const auto code = h.assist.code;
            auto set_password = [&](const string& password, int days) {
                check(h.guest_password(password, days), "save control password");
                wait("password saved", [&] { return !h.assist.saving; });
                check(h.assist.password && h.assist.days == days &&
                          (days ? h.assist.until > std::time(nullptr) : h.assist.until == 0),
                      "password expiry");
            };
            const string pass = "TestGuest90A";
            set_password(pass, 1);
            set_password("", 3);
            set_password("", 7);
            auto attempt = [&](const string& password) {
                viewer.error.clear();
                check(v.guest_connect({url, code, password, "relay"}), "guest connect");
            };
            auto denied = [&](const string& password) {
                const int prompts = host.invites;
                attempt(password);
                wait("password denied", idle);
                check(viewer.error == "control_password" && host.invites == prompts && !h.controlling,
                      "bad password opened an invitation");
            };
            auto accept = [&](const string& password, bool expires = false) {
                const int prompts = host.invites, frames = viewer.frames;
                const auto before = applied;
                seen_video = 0;
                send_video = true;
                attempt(password);
                wait("password desktop", [&] {
                    return idle() || (v.controlling && h.relayed() && v.relayed() &&
                                      viewer.frames >= frames + 4 && seen_video == 6);
                });
                if (idle())
                    std::cerr << "viewer error " << viewer.error << " host " << host.error << std::endl;
                check(!idle() && host.invites == prompts && v.temporary && h.temporary && !v.same_account() &&
                          !h.same_account() && v.password_call() && h.password_call(), "password control");
                check(!v.sends_directly() && !v.sharing_clipboard() && !v.session_settings.allowed &&
                          !h.session_settings.allowed, "guest got account privileges");
                check(v.diagnostics_log().find(password) == string::npos &&
                          h.diagnostics_log().find(code) == string::npos, "credentials in log");
                v.input({{"kind", "key"}, {"key", 77}, {"down", true}});
                wait("guest key", [&] { return applied > before; });
                if (expires) {
                    wait("password lifetime ended", idle);
                    check(!v.controlling && !h.controlling && host.invites == prompts &&
                              guest::expired(h.assist, std::time(nullptr)) && ready() && h.assist.code == code,
                          "expired session or changed station");
                    return;
                }
                h.permission(false);
                wait("guest revoke", [&] { return !v.controlling; });
                v.end();
                wait("guest end", idle);
            };
            denied("WrongPass01");
            accept(pass);
            // A recovered signed-in host must re-advertise its device code
            // while the account call still owns the original SID.
            check(v.set_ice(b.ice_policy, b.stun_server, false, "relay"), "set forced route");
            send_video = true;
            v.ask(a.id);
            wait("account call", [&] { return v.relayed() && h.relayed() && v.controlling; });
            const auto current = h.sid;
            h.suspend();
            wait("re-register while recovering", [&] {
                return h.online() && ready() && h.relayed() && v.relayed() && v.controlling;
            });
            check(current == h.sid && h.assist.code == code, "changed code or session after reconnect");
            h.end();
            wait("account call ended", idle);
            accept(pass);
            // Re-enrollment and sign-out must not change the number.
            h.tell({{"op", "revoke"}, {"id", b.id}});
            wait("remove former viewer", [&] { return !v.signed_in(); });
            h.tell({{"op", "relay_policy"}, {"enabled", false}});
            wait("disable before station reconnect", [&] { return !h.relay_allowed(); });
            h.tell({{"op", "revoke"}, {"id", a.id}});
            wait("remove former host", [&] { return !h.signed_in(); });
            check(h.guest_listen(true, url), "anonymous listener");
            wait("signed-out host", ready);
            check(!h.signed_in() && h.assist.code == code && h.assist.password, "host continuity");
            check(!h.relay_allowed(), "host started with stale policy");
            v.sign_in(url, "admin", password);
            wait("manager on B", [&] { return v.online(); });
            v.tell({{"op", "relay_policy"}, {"enabled", true}});
            wait("idle station policy", [&] { return h.relay_allowed() && v.relay_allowed(); });
            v.tell({{"op", "revoke"}, {"id", v.profile.id}});
            wait("remove manager", [&] { return !v.signed_in(); });
            v.sign_in(utf8(from), "admin", utf8(credentials));
            wait("viewer signed in to A", [&] { return v.online() && v.signed_in(); });
            check(!v.relay_allowed(), "relay should be off on A");
            accept(pass);
            check(v.signed_in() && v.online() && v.profile.address == utf8(from) && !v.relay_allowed(),
                  "destination replaced source login or policy");
            v.tell({{"op", "revoke"}, {"id", v.profile.id}});
            wait("signed-out viewer", [&] { return !v.signed_in(); });
            attempt("");
            wait("manual invitation", [&] { return h.call == CallState::invited; });
            check(!h.controlling && !h.same_account() && !v.connected(), "manual access before consent");
            h.answer(false);
            wait("manual declined", idle);
            denied("WrongPass01");
            // Simulate the last seconds of a one-day password in the
            // isolated DPAPI store. Use real time, without changing the OS
            // clock or replacing the runtime's host and viewer checks.
            check(h.guest_listen(false, {}), "stop anonymous listener");
            AssistanceStation saved;
            check(saved.load(url, false) && saved.code == code && saved.days == 7, "station persisted");
            saved.days = 1;
            saved.issued = std::time(nullptr) - 86400 + 20;
            saved.expires = guest::expiry(saved.issued, saved.days);
            check(saved.save() && h.guest_listen(true, url), "reload expiring password");
            wait("reopened station", ready);
            accept(pass, true);
            denied(pass);
            std::cout << "PASS: active password call expires, code persists and expired password is rejected\n";
            const string rotated = "NewControl01";
            set_password(rotated, 0);
            denied(pass);
            accept(rotated);
            check(h.guest_forget(), "disable password");
            denied(rotated);
            check(!v.signed_in() && !h.signed_in() && h.guest_listen(false, {}), "guest close");
            std::cout << "PASS native guest-access on two servers, fixed code, manual, password and revoke\n";
            return;
        }
        const bool assist = scenario.starts_with("assist");
        const bool relay = scenario.starts_with("relay-");
        if (relay) {
            h.tell({{"op", "relay_policy"}, {"enabled", true}});
            wait("administrator enabled relay", [&] { return h.relay_allowed() && v.relay_allowed(); });
        }
        if (assist) {
            check(h.guest_listen(true, {}), "start assistance");
            wait("fixed device code", [&] { return h.assist.link == guest::Link::online && assistance_code(h.assist.code); });
            v.ask("", h.assist.code);
            wait("explicit acceptance", [&] { return h.call == CallState::invited; });
            check(!h.direct() && !h.same_account() && h.temporary && !viewer.frames, "premature assist");
            h.answer(scenario != "assist-denied", false);
        } else
            v.ask(a.id, {}, scenario == "files-blocked");
        if (relay) {
            const auto first = Clock::now();
            wait("relay desktop", [&] { return viewer.starts && viewer.frames == 4 && seen_video == 6; });
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - first);
            std::cout << "desktop ms=" << elapsed.count() << std::endl;
            if (scenario == "relay-lan") {
                check(v.direct() && h.direct(), "auto bypassed direct path");
                send_video = true;
                v.switch_path(true);
                wait("live switch to relay", [&] { return v.relayed() && h.relayed() && viewer.frames >= 8; });
            }
            check(h.relayed() && v.relayed() && !h.direct() && !v.direct() && v.controlling,
                  "expected a relayed desktop");
            check(v.diagnostics_log().find("服务器中转") != string::npos, "missing relay diagnostics");
            v.input({{"kind", "key"}, {"key", 80}, {"down", true}});
            wait("input over relay", [&] { return applied > 0; });
            h.permission(false);
            wait("revoke over relay", [&] { return !v.controlling; });
            const auto before = applied;
            v.input({{"kind", "key"}, {"key", 81}, {"down", true}});
            if (scenario == "relay-lan") {
                send_video = true;
                v.switch_path(false);
                wait("live return to direct", [&] { return v.direct() && h.direct() && viewer.frames >= 12; });
                check(!v.controlling, "switch reinstated revoked input");
            }
            v.end();
            wait("end relayed desktop", idle);
            check(applied == before, "input after relay revoke");
            // The viewer without an eligible adapter used to end the file
            // call on "disabled" before the host's WSS offer arrived.
            if (scenario == "relay-auto")
                check(v.set_ice("fixture-missing", "", false, "auto"), "missing direct adapter");
            else
                check(v.set_ice(b.ice_policy, b.stun_server, false, "relay"), "save relay preference");
            v.ask(a.id, {}, true);
            wait("file-only relay", [&] { return v.relayed() && h.relayed() && !v.file_ticket().empty(); });
            auto files = v.open_files();
            check(files && files->automatic() && !v.controlling, "relayed file grant");
            const string bytes(9 * chunk + 77, 'W');
            std::ofstream(viewer.port->dir / L"relayed.bin", std::ios::binary).write(bytes.data(), bytes.size());
            FileState state;
            files->browse(true);
            wait("relay directory", [&] {
                files->snapshot(state);
                return state.panes[1] && !state.panes[1]->loading && state.panes[1]->error.empty();
            });
            files->enqueue({{{}, false, viewer.port->dir.wstring(), L"", L"relayed.bin"}});
            wait("relay file transfer", [&] {
                files->snapshot(state);
                return !state.jobs.empty() && state.jobs[0].status == FileStatus::done;
            });
            std::ifstream copied(host.port->dir / L"relayed.bin", std::ios::binary);
            check(string(std::istreambuf_iterator<char>(copied), {}) == bytes, "relayed file bytes");
            copied.close();
            h.tell({{"op", "relay_policy"}, {"enabled", false}});
            wait("relay disabled", [&] { return !v.relay_allowed() && !h.relay_allowed() && idle(); });
            check(!files->alive() && v.file_ticket().empty(), "stale file grant");
        } else if (scenario == "files-blocked") {
            wait("file-only direct failure", idle);
            const auto log = v.diagnostics_log();
            check(viewer.error == "direct" && !viewer.frames && !applied && !host.invites &&
                      log.find("直连失败") != string::npos && log.find("文件会话已就绪") == string::npos,
                  "file-only failure hidden by host close");
        } else if (scenario == "assist-denied") {
            wait("denied", idle);
            check(viewer.error == "denied" && !viewer.frames && !applied && host.invites == 1,
                  "declined assistance opened");
        } else {
            wait("authenticated", [&] { return h.hosting() && v.call == CallState::viewing; });
            const auto call_id = h.sid;
            auto first = Clock::now();
            if (scenario == "decline") {
                wait("ready", [&] { return viewer.starting && host.starting; });
                check(v.set_ice(b.ice_policy, b.stun_server, false), "disable while negotiating");
            }
            if (scenario == "churn" || scenario == "manual" || scenario == "quiet") {
                wait("measuring", [&] { return v.measuring(); });
                if (scenario == "churn")
                    check(SetEnvironmentVariableA("NESTLINK_FIXTURE_IPV6", "1"), "fixture change");
                else if (scenario == "quiet")
                    check(SetEnvironmentVariableA("NESTLINK_FIXTURE_UNREADABLE", "1"),
                          "missing adapter snapshot");
                else
                    v.retry_direct();
            }
            if (scenario == "mid-decline") {
                wait("measuring", [&] { return h.measuring() && v.measuring(); });
                const auto change = Clock::now();
                wait("control block", [&] { return Clock::now() - change >= 300ms; });
                check(h.set_ice(a.ice_policy, a.stun_server, false), "stop probing");
                wait("stopped probing", [&] { return !h.measuring() && !v.measuring(); });
            }
            if (scenario == "cancel") {
                wait("cancel", [&] { return h.measuring(); });
                h.end();
                wait("cancelled", idle);
                check(!host.invites && !viewer.frames && !applied, "media before a verified path");
            } else {
                wait("desktop",
                     [&] { return viewer.starts == 1 && seen_video == 6 && viewer.frames == 4; });
                auto opened = Clock::now();
                std::cout << "desktop ms="
                          << std::chrono::duration_cast<std::chrono::milliseconds>(opened - first).count()
                          << std::endl;
                if (scenario == "late-ordinary")
                    check(!v.measuring() && !h.measuring() && opened - first < 12s,
                          "ordinary path was delayed");
                if (scenario == "decline" || scenario == "mid-decline")
                    check(opened - first < 32s, "peer waited for a cancelled upgrade");
                const auto key = Json{{"kind", "key"}, {"key", 65}, {"down", true}};
                check(h.direct() && v.direct(), "direct desktop");
                for (const auto& log : {h.diagnostics_log(), v.diagnostics_log()})
                    check(log.find("直连已建立") != string::npos &&
                              log.find("尚未直连  ·  双向心跳正常") == string::npos,
                          "logged stale media state during direct transition");
                if (scenario == "one-site")
                    check(h.quality(true).at(19).second.ends_with(L"第二站不可用") &&
                              v.quality(true).at(18).second.ends_with(L"第二站不可用"),
                          "one STUN site is not evidence of a stable mapping");
                if (scenario == "auto-wlan" || scenario == "dns-wlan") {
                    auto host_rows = h.quality(true), viewer_rows = v.quality(true);
                    check(host_rows.at(19).second.ends_with(scenario == "dns-wlan" ? L"第二站不可用"
                                                                                   : L"两站端口相同") &&
                              viewer_rows.at(18).second.ends_with(L"两站端口不同") &&
                              host_rows.at(7).second.ends_with(L"WLAN") &&
                              viewer_rows.at(7).second.starts_with(L"有线"),
                          "automatic WLAN host and Ethernet controller");
                }
                if (scenario == "mismatch" || scenario == "both-vary" || scenario == "irregular" ||
                    scenario == "repeat-first") {
                    const auto local = h.quality(true).at(19).second;
                    const auto peer = v.quality(true).at(18).second;
                    check(local.find(L"两站端口不同") != wstring::npos, "missing host comparison");
                    if (scenario == "both-vary")
                        check(local.starts_with(L"两端映射都随目标变化") &&
                                  peer.find(L"两站端口不同") != wstring::npos,
                              "both sides changed ports");
                    else
                        check(peer.find(L"两站端口相同") != wstring::npos, "missing viewer comparison");
                    if (scenario == "mismatch")
                        check(local.starts_with(L"配对时端口复核未通过"), "missing live failure");
                }
                if (assist) {
                    check(!v.controlling && v.temporary && !h.same_account() && host.invites == 1,
                          "temporary viewer gained control");
                    v.input(key);
                    h.permission(true);
                    wait("explicit grant", [&] { return v.controlling; });
                    check(!applied, "input before grant");
                } else
                    check(v.controlling && h.same_account() && !host.invites, "same account desktop");
                v.input(key);
                wait("input", [&] { return applied == 1; });
                const auto prior = last_grant;
                check(hex_id(prior), "missing grant");
                if (scenario == "new-binding")
                    wait("stable session", [&] { return Clock::now() - opened >= 21s; });
                if (scenario == "recovery" || scenario == "rebuild-loss" || scenario == "resume" ||
                    scenario == "readonly" || scenario == "sustain" || scenario == "outage" ||
                    scenario == "new-binding") {
                    const bool restricted = scenario == "readonly" || scenario == "sustain" ||
                                            scenario == "outage" || scenario == "new-binding";
                    if (restricted) {
                        h.permission(false);
                        wait("restricted", [&] { return !v.controlling; });
                    }
                    seen_video = 0;
                    sustained = scenario == "sustain";
                    send_video = true;
                    auto outage = Clock::now();
                    if (scenario == "resume") {
                        std::cout << "RESUME" << std::endl;
                        v.suspend();
                    } else if (scenario == "outage") {
                        std::cout << "OUTAGE" << std::endl;
                    } else {
                        std::cout << "CUT" << std::endl;
                    }
                    wait("lost", [&] { return !h.direct() && !v.direct(); });
                    v.input(key);
                    wait("recovered",
                         [&] { return h.direct() && v.direct() && viewer.frames >= 8 && seen_video >= 6; });
                    std::cout << "recovery ms="
                              << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                                                       outage)
                                     .count()
                              << std::endl;
                    check(h.sid == call_id && v.sid == call_id && !host.invites && applied == 1,
                          "call ownership");
                    if (scenario == "outage")
                        check(viewer.connections >= 2 && viewer.resumes && host.resumes,
                              "WSS did not restart");
                    if (restricted) {
                        check(!v.controlling, "recovery widened view-only access");
                        v.input(key);
                        h.permission(true);
                        wait("local regrant", [&] { return v.controlling; });
                        check(applied == 1, "input without regrant");
                    }
                    v.input(key);
                    wait("fresh input", [&] { return applied == 2; });
                    check(last_grant != prior && hex_id(last_grant), "stale grant");
                }
                h.permission(false);
                wait("revoked", [&] { return !v.controlling; });
                const auto before = applied;
                v.input(key);
                if (sustained) {
                    wait("sustained playback", [&] {
                        check(h.direct() && v.direct() && h.sid == call_id && !v.controlling &&
                                  applied == before,
                              "interrupted or widened view-only session");
                        return last_synthetic > 0 && seen_video == last_synthetic;
                    });
                    auto span = std::chrono::duration_cast<std::chrono::milliseconds>(viewer.last_frame -
                                                                                      viewer.first_frame);
                    std::cout << "post-recovery frames=" << viewer.frames - 4 << " span ms=" << span.count()
                              << " max gap ms=" << viewer.worst_gap.count() << " latest ack=" << seen_video
                              << std::endl;
                    check(span >= 60s && viewer.frames > 400, "sustained native playback");
                }
                h.end();
                wait("end", idle);
                check(applied == before, "revoked input");
                if (scenario.starts_with("remember")) {
                    check(!h.profile.recent->entries.empty() && !v.profile.recent->entries.empty(),
                          "missing path history");
                    seen_video = 0;
                    send_video = true;
                    const auto again = Clock::now();
                    v.ask(a.id);
                    wait("second desktop",
                         [&] { return viewer.starts == 2 && viewer.frames == 8 && seen_video == 6; });
                    std::cout << "new call desktop ms="
                              << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - again)
                                     .count()
                              << std::endl;
                    check(h.sid != call_id && h.direct() && v.direct() && !host.invites,
                          "new call identity");
                    v.input(key);
                    wait("new grant", [&] { return applied == before + 1; });
                    check(last_grant != prior && hex_id(last_grant), "call reused input grant");
                    h.end();
                    wait("second end", idle);
                }
            }
        }
#endif
        h.tell({{"op", "revoke"}, {"id", b.id}});
        wait("removed", [&] { return !v.signed_in(); });
        h.tell({{"op", "revoke"}, {"id", a.id}});
        wait("cleanup", [&] { return !h.signed_in(); });
        std::cout << "PASS native " << scenario << " frames=" << viewer.frames << " input=" << applied
                  << " prompts=" << host.invites << std::endl;
        return;
    }
#endif
    wait("service starting", [&] { return host.service_failures && viewer.service_failures; });
    check(!h.console_ready() && h.lock_state() == "service", "premature console access");
    send_video = true;
    v.ask(a.id);
    wait("first same-account connection", [&] { return host.starts == 1 && viewer.starts == 1; });
    check(v.controlling && h.same_account() && !host.invites, "same-account connection prompted");
    check(!h.fingerprint().empty() && h.fingerprint() == v.fingerprint(), "safety number");
    auto sharing = [&] { return v.sharing_clipboard() && h.sharing_clipboard() &&
                               host.port->listening && viewer.port->listening; };
    auto private_clipboards = [&] { return !v.sharing_clipboard() && !h.sharing_clipboard() &&
                                          !host.port->listening && !viewer.port->listening; };
    wait("default clipboard sharing after mutual consent", sharing);
    check(!host.port->reads && !viewer.port->reads, "read clipboard before new copy");
    {
        check(v.sends_directly() && !h.sends_directly() && v.file_hint().empty(), "send shortcut grant");
        auto session = v.open_files();
        check(session && session->automatic() && !h.open_files(), "file permissions including admin");
        {
            const string data(7 * chunk + 53, 'Z');
            const auto local = viewer.port->dir / L"exchange.bin";
            std::ofstream(local, std::ios::binary).write(data.data(), data.size());
            FileState files;
            session->browse(false);
            session->browse(true, {}, L"新文件夹");
            wait("remote Downloads", [&] {
                session->snapshot(files);
                return files.panes[1] && !files.panes[1]->loading && !files.panes[1]->rows.empty();
            });
            session->enqueue(
                {{{}, false, viewer.port->dir.wstring(), L"新文件夹", L"exchange.bin"},
                 {{}, true, L"新文件夹", viewer.port->dir.wstring(), L"exchange.bin", {}, data.size()}});
            wait("file push and pull", [&] {
                session->snapshot(files);
                return files.jobs.size() == 2 && files.jobs.back().status == FileStatus::done;
            });
            std::ifstream received(viewer.port->dir / L"exchange (2).bin", std::ios::binary);
            check(string(std::istreambuf_iterator<char>(received), {}) == data, "wire file contents");
            check(!host.file_offers && !viewer.file_offers && files.drives[0] && files.drives[1],
                  "unexpected manual offer or missing drive picker");
            // A viewer-only desktop interruption retires our worker while
            // the host can keep its grant. A reopened pane must be usable.
            const auto old_ticket = v.file_ticket();
            const auto old_job = files.jobs.back().id;
            session->stop();
            wait("file ticket retired",
                 [&] { return !v.file_ticket().empty() && v.file_ticket() != old_ticket; });
            auto again = v.open_files();
            check(again && again != session && again->alive() && again->automatic(),
                  "dead viewer file session reused");
            session = std::move(again);
            files = {};
            session->browse(true, L"新文件夹");
            wait("new viewer folder session", [&] {
                session->snapshot(files);
                return files.panes[1] && !files.panes[1]->loading && !files.panes[1]->rows.empty();
            });
            session->enqueue(
                {{{}, true, L"新文件夹", viewer.port->dir.wstring(), L"exchange.bin", {}, data.size()}});
            wait("new viewer file pull", [&] {
                session->snapshot(files);
                return files.jobs.size() == 1 && files.jobs[0].status == FileStatus::done;
            });
            check(files.jobs[0].id != old_job &&
                      test::bytes(viewer.port->dir / L"exchange (3).bin") == data,
                  "replacement viewer file contents or job identity");
            h.permission(false);
            wait("folder access withdrawn", [&] { return !session->alive() && !v.controlling; });
            auto manual = v.open_files();
            check(manual && !manual->automatic(), "view-only session lost the manual confirmation path");
            h.permission(true);
            wait("folder access restored", [&] { return !manual->alive() && sharing(); });
            check(v.open_files() && v.open_files()->automatic(),
                  "authorized folder access needs no extra opt-in");
        }
    }
    host.port->copy({"来自被控端"});
    h.clipboard_changed();
    wait("host to viewer", [&] { return viewer.port->value().text == "来自被控端"; });
    v.set_clipboard(false);
    check(!v.sharing_clipboard() && !Profile::load().share_clipboard, "viewer opt-out not persisted");
    wait("viewer stopped both ends", private_clipboards);
    host.port->copy({"while disabled"});
    h.clipboard_changed();
    v.set_clipboard(true);
    wait("viewer opt-in", sharing);
    h.set_clipboard(false);
    wait("host opt-out", private_clipboards);
    check(!Profile::load().share_clipboard, "host opt-out not persisted");
    viewer.port->copy({"private while disabled"});
    h.set_clipboard(true);
    wait("host opt-in", sharing);
    check(host.port->reads == 1 && !viewer.port->reads && !host.port->writes && viewer.port->writes == 1,
          "old clipboard published on re-enable");

    record_paste = true;
    const auto down = [](int key, bool pressed, bool paste = false) {
        return Json{{"kind", "key"}, {"key", key}, {"down", pressed}, {"paste", paste}};
    };
    auto repeat_paste = [&](bool share) {
        for (int key : {'V', char(VK_INSERT)}) {
            const int modifier = key == 'V' ? VK_CONTROL : VK_SHIFT;
            v.input(down(modifier, true));
            v.input(down(key, true, true));
            auto repeat = down(key, true, true);
            repeat["repeat"] = true;
            for (int i = 0; i < 10; ++i)
                v.input(repeat);
            v.input(down(key, false));
            v.input(down(modifier, false));
            wait("repeated paste", [&] { return !paste_keys.empty() && paste_keys.back() == -modifier; });
            check(std::count(paste_keys.begin(), paste_keys.end(), key) == (share ? 1 : 11),
                  "paste repeats and sharing");
            paste_keys.clear();
        }
    };
    repeat_paste(true);
    check(host.port->writes == 1 && host.port->value().text == "private while disabled",
          "explicit cross-device paste did not use the current viewer copy");
    const int previous_writes = host.port->writes;
    v.set_clipboard(false);
    wait("disable for repeats", private_clipboards);
    repeat_paste(false);
    v.set_clipboard(true);
    wait("resume after repeats", sharing);
    host.port->busy_writes = 10;
    viewer.port->copy({"paste now"}, ClipResult::ok, true);
    v.input(down(VK_CONTROL, true));
    v.input(down('V', true, true)); // Before WM_CLIPBOARDUPDATE.
    v.input(down('V', false));
    v.input(down(VK_CONTROL, false));
    wait("paste was held", [&] { return host.port->busy_writes < 10 && !paste_keys.empty(); });
    check(paste_keys == std::vector<int>{VK_CONTROL} && host.port->writes == previous_writes,
          "pasted an old clipboard");
    wait("paste after destination commit", [&] { return paste_keys.size() == 4; });
    check(paste_keys == std::vector<int>{VK_CONTROL, 'V', -'V', -VK_CONTROL} &&
              host.port->value().text == "paste now", "paste order or contents");
    paste_keys.clear();
    viewer.port->copy({"protected while Ctrl is held"}, ClipResult::ignored);
    v.input(down(VK_CONTROL, true));
    v.input(down('V', true, true));
    v.input(down('V', false));
    wait("protected paste blocked", [&] { return v.transfer_label() == L"未粘贴"; });
    v.input(down('C', true));
    v.input(down('C', false));
    v.input(down(VK_CONTROL, false));
    wait("next shortcut", [&] { return !paste_keys.empty() && paste_keys.back() == -VK_CONTROL; });
    check(paste_keys == std::vector<int>{VK_CONTROL, -'V', 'C', -'C', -VK_CONTROL},
          "failed paste released Ctrl before the next shortcut");
    paste_keys.clear();
    viewer.port->copy({"not transferable"}, ClipResult::ignored);
    v.input(down(VK_CONTROL, true));
    v.input(down('V', true, true));
    v.input(down('V', false));
    v.input(down(VK_CONTROL, false));
    wait("release on failed paste", [&] { return paste_keys.size() >= 3; });
    check(paste_keys == std::vector<int>{VK_CONTROL, -'V', -VK_CONTROL} &&
              host.port->writes == previous_writes + 1,
          "stale paste or stuck key after exclusion");
    for (int modifier : {VK_CONTROL, VK_SHIFT, VK_RCONTROL, VK_LSHIFT}) {
        const int key = modifier == VK_CONTROL || modifier == VK_RCONTROL ? 'V' : VK_INSERT;
        paste_keys.clear();
        viewer.port->copy({"protected during a second shortcut"}, ClipResult::ignored);
        v.input(down(modifier, true));
        v.input(down(key, true, true));
        v.input(down(key, false));
        v.input(down(modifier, false));
        v.input(down(VK_MENU, true));
        v.input(down(VK_MENU, false));
        v.input(down(modifier, true));
        auto releases = [&] { return std::count(paste_keys.begin(), paste_keys.end(), -modifier); };
        wait("flush rejected paste", [&] { return releases() == 1; });
        v.input(down('C', true));
        v.input(down('C', false));
        v.input(down(modifier, false));
        wait("shortcut after re-press", [&] { return releases() == 2; });
        check(paste_keys == std::vector<int>{modifier, -key, -modifier, -VK_MENU, modifier, 'C', -'C', -modifier},
              "lost a held modifier or replayed a completed shortcut after a failed paste");
    }
    for (bool held : {true, false}) {
        paste_keys.clear();
        viewer.port->copy({"protected before Win+E"}, ClipResult::ignored);
        v.input(down(VK_LCONTROL, true));
        v.input(down('V', true, true));
        v.input(down('V', false));
        v.input(down(VK_LCONTROL, false));
        v.input(down(VK_LWIN, true));
        auto rest = [&] {
            v.input(down('E', true));
            v.input(down('E', false));
            v.input(down(VK_LWIN, false));
        };
        if (!held)
            rest();
        wait("paste before Windows shortcut", [&] { return paste_keys.size() >= 3; });
        if (held)
            rest();
        wait("end of Windows shortcut", [&] { return paste_keys.back() == -VK_LWIN; });
        const std::vector<int> completed{VK_LCONTROL, -'V', -VK_LCONTROL, -'E', -VK_LWIN};
        const std::vector<int> continued{VK_LCONTROL, -'V', -VK_LCONTROL, VK_LWIN, 'E', -'E', -VK_LWIN};
        check(paste_keys == (held ? continued : completed), "Windows shortcut split across rejected paste");
    }
    record_paste = false;
    auto first_files = test::documents(*viewer.port);
    viewer.port->copy(first_files);
    v.clipboard_changed();
    wait("viewer to host files", [&] { return host.port->writes == previous_writes + 2; });
    test::verify_documents(first_files, *host.port);
    auto more_files = test::documents(*host.port);
    std::ofstream(std::filesystem::path(more_files.files[0]), std::ios::binary)
        << string(6 * 1024 * 1024 + 3, 'z');
    host.port->copy(more_files);
    h.clipboard_changed();
    wait("reverse clipboard streaming", [&] {
        const auto label = h.transfer_label();
        return label.ends_with(L"%") && label != L"0%" && label != L"100%";
    });
    check(viewer.port->writes == 1, "reverse paste must exercise an active transfer");
    paste_keys.clear();
    record_paste = true;
    v.input(down(VK_CONTROL, true));
    v.input(down('V', true, true));
    v.input(down('V', false));
    v.input(down(VK_CONTROL, false));
    wait("host paste during reverse download",
         [&] { return paste_keys.size() >= 3 && paste_keys.back() == -VK_CONTROL; });
    record_paste = false;
    check(paste_keys == std::vector<int>{VK_CONTROL, 'V', -'V', -VK_CONTROL} &&
              host.port->value().files == more_files.files,
          "host paste blocked by reverse stream");
    paste_keys.clear();
    wait("host to viewer files", [&] { return viewer.port->writes == 2; });
    test::verify_documents(more_files, *viewer.port);
    std::cout << "PASS: default sharing, both opt-outs, paste order and bidirectional multi-file clipboard\n";
    wait("host settings capability", [&] {
        return v.displays.revision == 1 && v.session_settings.allowed && viewer.frames == 4 && seen_video == 6;
    });
    check(v.displays.monitors.size() == 2 && v.displays.monitors.at(1).name == L"Left",
          "named multi-monitor inventory");
    {
        std::optional<wstring> destination;
        auto receive = [&](wstring path) { destination = std::move(path); };
        check(v.locate_drop({65535, 65535}, receive), "location request");
        wait("remote drop target", [&] { return destination.has_value(); });
        check(*destination == L"C:\\fixture\\destination", "wrong monitor or position");
        destination.reset();
        check(v.locate_drop({0, 0}, receive), "unsupported location");
        wait("drop refused", [&] { return destination.has_value(); });
        check(destination->empty(), "invalid target became a directory");
        std::cout << "PASS: authenticated drop position and unsupported surface\n";
    }
    v.select_screen(1);
    wait("select left monitor", [&] { return v.screen == 1 && v.displays.revision == 2; });
    --v.displays.revision;
    v.change_settings({{"option", "mute"}, {"value", true}});
    wait("stale monitor rejected", [&] { return v.session_settings.error == "changed"; });
    check(!settings_calls && !v.session_settings.mute, "stale monitor mutated host");
    ++v.displays.revision;
    v.change_settings({{"option", "mute"}, {"value", true}});
    wait("confirmed mute", [&] { return !v.session_settings.busy && v.session_settings.mute; });
    check(settings_calls == 1 && !v.session_settings.lock, "mute coupled to lock");
    auto next_request = Clock::now() + 220ms;
    wait("settle mute", [&] { return Clock::now() >= next_request; });
    v.change_settings({{"option", "lock"}, {"value", true}});
    wait("confirmed lock", [&] { return !v.session_settings.busy && v.session_settings.lock; });
    check(settings_calls == 2 && v.session_settings.mute, "state not preserved across requests");
    next_request = Clock::now() + 220ms;
    wait("settle lock", [&] { return Clock::now() >= next_request; });
    v.change_settings({{"option", "mode"}, {"width", 1280}, {"height", 720}});
    wait("selected resolution", [&] { return !v.session_settings.busy && v.session_settings.modified; });
    check(selected_identity && settings_calls == 3, "resolution targeted the wrong display");
    h.permission(false);
    wait("view only", [&] { return !v.controlling; });
    v.change_settings({{"option", "mute"}, {"value", true}});
    check(settings_revoked == 1 && !settings_ended && !v.session_settings.allowed &&
              !v.session_settings.lock && !v.session_settings.mute && settings_calls == 3,
          "local revoke did not disarm guard");
    std::cout << "PASS: named monitor switching, stale topology rejection, scoped settings and local revoke"
              << std::endl;
    check(private_clipboards(), "view-only clipboard access");
    wait("native H.265 playback and repair", [&] { return seen_video == 6 && viewer.frames == 4; });
    wait("native direct", [&] { return h.direct() && v.direct(); });
    check(!h.console_ready() && host.service_failures == 1, "desktop depends on console service");
    unlocked = false;
    h.desktop_changed();
    check(h.lock_state() == "authorization", "locked without a permit advertised service recovery");
    broker_ok = true;
    const auto locked_at = Clock::now();
    wait("broker restored before first approval", [&] {
        check(!h.console_ready() && h.lock_state() == "authorization", "first approval while locked");
        return v.locked && Clock::now() - locked_at >= 3200ms;
    });
    // The secure desktop can close while the permit reply is dispatched,
    // without a separate Windows session notification.
    auto receive = h.notify;
    bool resumed_desktop = false;
    h.notify = [&](const Json& event) {
        receive(event);
        if (str(event, "op") == "console_ready")
            secure = false;
        if (str(event, "op") == "rights" && h.console_ready() && !secure)
            resumed_desktop = true;
    };
    unlocked = true;
    h.desktop_changed();
    secure = true;
    h.desktop_changed();
    wait("automatic approval from unlocked session", [&] { return h.console_ready(); });
    h.notify = std::move(receive);
    check(resumed_desktop, "service reply swallowed the secure desktop transition");
    wait("desktop after service reply", [&] { return !v.locked; });
    check(!v.controlling && h.direct() && host.service_failures == 1, "service changed access");
    auto unchanged = v.sid;
    check(!v.set_ice("relay", ""), "relay paths are not supported");
    check(v.set_ice("missing", ""), "switch to unavailable adapter");
    wait("live opt-out", [&] { return !h.direct() && !v.direct() && !h.can_retry_direct(); });
#ifdef NL_DIRECT_LOOPBACK
    check(v.set_ice(b.ice_policy, b.stun_server, true), "enable loopback");
#else
    check(v.set_ice("system", ""), "enable direct");
#endif
    wait("live opt-in", [&] { return h.direct() && v.direct() && v.displays.revision > 0; });
    const auto before_lock = v.displays.revision;
    check(unchanged == v.sid && host.invites == 0 && !v.controlling, "route change widened access");
    check(!v.sends_directly() && !h.sends_directly(), "view-only direct send");
    std::cout << "PASS: native H.265 playback, missing frame repair and live route changes\n";
    auto key = Json{{"kind", "key"}, {"key", 65}, {"down", true}};
    v.input(key);
    clock_visible = true;
    unlocked = false;
    h.desktop_changed();
    wait("same account view-only lock", [&] { return v.locked && v.desktop == "locked"; });
    v.show_login();
    check(!v.sends_directly() && v.file_ticket().empty(), "locked desktop direct send");
    check(h.console_ready() && !v.controlling && !console_inputs && !clock_presses &&
              v.lock_reason != "curtain" && !simulated_console.lock(),
          "view only reached console");
    clock_visible = false;
    hold_catalog = true;
    unlocked = true;
    h.desktop_changed();
    wait("return to view only", [&] { return !v.locked && !v.controlling; });
    h.permission(true);
    wait("control granted", [&] { return v.controlling && sharing(); });
    check(v.screen == 0 && v.screen_count == 1 && !v.displays.revision,
          "stale display ordinal survived the route and desktop transition");
    record_paste = true;
    paste_keys.clear();
    v.input(down('Q', true));
    v.input(down('Q', false));
    hold_catalog = false;
    h.display_changed();
    wait("catalog after rights", [&] { return v.displays.revision > before_lock; });
    const int fresh = v.displays.revision;
    v.select_screen(1);
    wait("reselect left", [&] { return v.screen == 1 && v.displays.revision > fresh; });
    v.input(down('W', true));
    v.input(down('W', false));
    wait("input on left", [&] { return paste_keys.size() >= 2; });
    check(paste_keys == std::vector<int>{'W', -'W'}, "input crossed missing catalog");
    std::cout << "PASS: missing and late catalog block input until a new selected desktop" << std::endl;
    // New rights invalidate the viewer's key-up. On the same desktop the
    // host must release a held modifier before accepting the new grant.
    for (const int modifier : {VK_LSHIFT, VK_LWIN}) {
        paste_keys.clear();
        released_by_reset.reset();
        v.input(down(modifier, true));
        wait("held before grant rotation", [&] { return !paste_keys.empty(); });
        check(paste_keys.front() == modifier && !released_by_reset.test(modifier), "modifier not held");
        h.permission(true);
        check(released_by_reset.test(modifier), "grant rotation left a modifier held");
        wait("sharing after grant rotation", sharing);
    }
    record_paste = false;
    v.input(key);
    wait("one input", [&] { return applied == 1; });
    secure = true;
    h.desktop_changed();
    // The viewer hasn't received the new rights yet. This preference will
    // be handled on the protected desktop and must survive the transition.
    v.set_video(90, 8);
    wait("secure desktop", [&] { return v.locked && v.desktop == "secure"; });
    check(private_clipboards(), "secure desktop shared clipboard");
    v.input(key);
    check(console_inputs == 0, "secure desktop granted logon access");
    secure = false;
    unlocked = false;
    hold_login = true;
    h.desktop_changed();
    wait("waiting without input grant", [&] { return v.locked && v.lock_reason == "waiting"; });
    auto pending = simulated_console.lock();
    check(pending && pending->stage == ConsoleStage::probing, "probe before granting control");
    v.input({{"kind", "reset"}});
    v.input(key);
    auto held = Clock::now();
    wait("slow sign-in surface", [&] {
        check(!console_inputs && v.locked && simulated_console.lock() == pending, "early input or restart");
        return Clock::now() - held > 1200ms;
    });
    accept_clock = false;
    clock_visible = true;
    wait("automatic attempt on a verified Windows clock", [&] { return clock_presses == 1; });
    check(private_clipboards() && v.locked && v.lock_reason == "waiting" && !console_inputs && applied == 1,
          "clock exposed normal desktop");
    accept_clock = true;
    clock_presses = 0;
    v.input(key);
    v.input({{"kind", "button"}, {"button", 0}, {"x", 200}, {"y", 100}, {"down", true}});
    wait("automatic retry without a viewer click", [&] { return !clock_visible && clock_presses == 1; });
    check(v.locked && v.lock_reason == "waiting" && !console_inputs && applied == 1 &&
              simulated_console.lock() == pending,
          "clock input reached protected or user desktop");
    hold_login = false;
    wait("lock during same-account session", [&] { return !v.locked && v.desktop == "console"; });
    check(private_clipboards(), "console clipboard access");
    host.port->copy({"private while locked"});
    v.input(key);
    wait("lock screen input", [&] { return console_inputs == 1; });
    check(hex_id(console_grant) && console_grant != last_grant && applied == 1, "lock isolation");
    auto old_console_grant = console_grant;
    hold_login = true;
    pending->stage = ConsoleStage::interrupted;
    wait("lock wallpaper transition", [&] { return v.locked && v.lock_reason == "waiting"; });
    v.input(key);
    check(console_inputs == 1 && private_clipboards(), "input or clipboard while waiting");
    hold_login = false;
    wait("login surface restored", [&] { return !v.locked && v.desktop == "console"; });
    check(simulated_console.lock() == pending, "ordinary transition restarted helper");
    v.input(key);
    wait("new login grant", [&] { return console_inputs == 2; });
    check(hex_id(console_grant) && console_grant != old_console_grant, "grant survived foreground loss");
    old_console_grant = console_grant;
    broker_ok = false;
    wait("service loss", [&] { return v.locked && v.lock_reason == "service" && !h.console_ready(); });
    pending.reset();
    v.input(key);
    check(console_inputs == 2, "retained permission after service loss");
    broker_ok = true;
    wait("restore prior session approval while locked",
         [&] { return h.console_ready() && !v.locked && v.desktop == "console"; });
    v.input(key);
    wait("fresh grant after service recovery", [&] { return console_inputs == 3; });
    check(!console_grant.empty() && old_console_grant != console_grant, "old grant after service restart");
    broker_ok = false;
    wait("service interrupted again", [&] { return v.locked && v.lock_reason == "service"; });
    auto stale = console_approval.lock();
    check(stale && SetEvent(stale->event.value), "revoke interrupted console approval");
    wait("viewer notified of lost approval",
         [&] { return v.locked && v.lock_reason == "authorization" && !h.console_ready(); });
    broker_ok = true;
    unlocked = true;
    h.desktop_changed();
    wait("restored control", [&] { return h.console_ready() && !v.locked && v.desktop.empty() && sharing(); });
    check(v.video_fps() == 90 && desktop_fps == 90 && v.video_mbps() == 8 && desktop_mbps == 8,
          "video preferences lost across secure desktop");
    check(viewer.port->writes == 2, "published clipboard from a locked session");
    h.permission(false);
    wait("control revoked", [&] { return !v.controlling; });
    check(private_clipboards(), "clipboard retained after revocation");
    v.input(key);
    v.end();
    wait("end", idle);
    check(applied == 1, "input after revocation");

    v.ask(a.id);
    wait("auto connect", [&] { return host.starts == 2 && viewer.starts == 2; });
    check(v.controlling && !host.invites, "new same-account connection");
    // Stop the direct route between UI ticks, before the old grant and
    // clipboard have been retired by pause_media(). Revoke must be local
    // and immediate even when publishing the new rights is impossible.
    wait("clipboard before interrupted revoke", sharing);
    const auto policy = h.profile.ice_policy;
    const auto stun = h.profile.stun_server;
    check(h.set_ice("missing", ""), "interrupt the host route");
    const int old_writes = viewer.port->writes;
    const int old_reads = host.port->reads;
    const auto old_inputs = applied;
    h.permission(false);
    check(!h.controlling, "interrupted revoke ignored");
    check(!h.sharing_clipboard(), "clipboard worker survived revoke");
    check(!host.port->listening, "clipboard listener survived revoke");
    h.permission(true);
    check(!h.controlling, "lost route accepted a grant before the next tick");
    host.port->copy({"copied after interrupted revoke"});
    h.clipboard_changed();
    wait("offline route after revoke", [&] { return !h.direct() && !v.direct(); });
    const auto id = v.sid;
    check(v.controlling, "missing prior grant before transport recovery");
    check(h.set_ice(policy, stun), "restore host route");
    // The synthetic source sends video on the first call only. The change
    // from control to view-only on this same session marks fresh rights.
    wait("restrict before reconnect", [&] { return h.direct() && v.direct() && !v.controlling; });
    check(v.sid == id && private_clipboards(), "old clipboard resumed after interrupted revoke");
    host.port->copy({"copied while view-only"});
    h.clipboard_changed();
    v.input(key);
    v.suspend();
    wait("same authorized session", [&] { return host.resumes == 1 && viewer.resumes == 1; });
    check(v.sid == id && !v.controlling && host.invites == 0, "recover without widening");
    check(private_clipboards() && viewer.port->writes == old_writes && host.port->reads == old_reads,
          "clipboard used after interrupted revoke");
    check(applied == old_inputs, "input after interrupted revoke");
    h.suspend();
    check(h.call == CallState::recovering, "host was not recovering");
    h.allow(false);
    wait("pause closes the interrupted session", [&] { return h.online() && idle(); });
    check(host.resumes == 1 && viewer.resumes == 1, "paused host resumed a call");
    check(!Profile::load().allow && !h.console_ready(), "pause did not persist or revoke approval");
    // No UI dispatch between toggles. Even if the first service request
    // succeeds, its reply must not authorize the next remote-control grant.
    const int before = host.approvals;
    h.allow(true);
    h.allow(false);
    h.allow(true);
    wait("enabled again", [&] {
        if (!h.console_ready())
            return false;
        for (auto& row : v.state["devices"])
            if (str(row, "id") == a.id)
                return flag(row, "allow");
        return false;
    });
    const auto prior_frames = viewer.frames;
    send_video = true;
    seen_video = 0;
    v.ask(a.id);
    wait("new full grant", [&] {
        return viewer.starts == 4 && v.controlling && v.displays.revision &&
               viewer.frames > prior_frames && seen_video == 6;
    });
    v.input(key);
    wait("first input in fresh call", [&] { return applied == 2; });
    const string old_grant = last_grant;
    check(hex_id(old_grant), "missing input grant");
    wait("pre-lock settings", [&] { return v.session_settings.allowed; });
    v.change_settings({{"option", "lock"}, {"value", true}});
    wait("arm on new session", [&] { return v.session_settings.lock && !v.session_settings.busy; });
    unlocked = false;
    h.desktop_changed();
    v.set_video(120, 14);
    v.set_video(144, 30);
    wait("lock after re-enabling remote control", [&] { return !v.locked && v.desktop == "console"; });
    check(h.console_ready() && v.controlling && host.approvals == before + 1,
          "remote access did not restore only the latest approval");
    v.input(key);
    wait("console input after re-enabling", [&] { return console_inputs == 4; });
    check(console_grant != old_grant, "desktop input grant survived lock");
    unlocked = true;
    h.desktop_changed();
    wait("continue after lock", [&] { return !v.locked && v.desktop.empty() && v.displays.revision; });
    check(v.video_fps() == 144 && desktop_fps == 144 && v.video_mbps() == 30 && desktop_mbps == 30,
          "latest video preferences lost across lock");
    check(applied == 2 && v.call == CallState::viewing, "lock preserves call without input");
    v.input(key);
    wait("input after unlock", [&] { return applied == 3; });
    check(hex_id(last_grant) && last_grant != old_grant, "reused input grant after lock");
    const string unlocked_grant = last_grant, active_call = v.sid;
    wait("post-unlock settings", [&] { return v.session_settings.allowed; });
    check(v.session_settings.lock && h.session_settings.lock && settings_revoked == 1,
          "Windows sign-in during the same call disarmed auto-lock");
    secure = true;
    h.desktop_changed();
    wait("settings suspended by secure prompt", [&] { return v.locked && !v.session_settings.allowed; });
    check(h.session_settings.lock && settings_revoked == 1, "secure prompt disarmed auto-lock");
    secure = false;
    h.desktop_changed();
    wait("resume settings after secure prompt", [&] { return v.session_settings.allowed && v.session_settings.lock; });
    h.suspend();
    check(settings_ended == 1 && !h.session_settings.lock, "disconnect lost armed guard");
    check(!h.sharing_clipboard() && !host.port->listening, "clipboard live after suspend");
    wait("resume with control", [&] {
        return host.resumes == 2 && viewer.resumes == 2 && sharing() && v.displays.revision;
    });
    check(!v.session_settings.lock && settings_calls == 4, "setting revived after resume");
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
    wait("still authorized after reconnect", [&] { return h.console_ready(); });
    attached = false;
    h.desktop_changed();
    check(!h.console_ready(), "permit survived user switch");
    attached = true;
    unlocked = false;
    h.desktop_changed();
    check(!h.console_ready() && h.lock_state() == "authorization", "first approval while locked");
    unlocked = true;
    h.desktop_changed();
    wait("return to signed-in console", [&] { return h.console_ready(); });
    unlocked = false;
    h.desktop_changed();
    auto advertised = [&](string_view expected) {
        for (auto& d : v.state["devices"])
            if (str(d, "id") == a.id)
                return flag(d, "online") && flag(d, "locked") && str(d, "lockState") == expected;
        return false;
    };
    auto ready_locked = [&] { return advertised("ready"); };
    wait("advertised lock", ready_locked);
    h.suspend();
    check(!h.online() && h.console_ready(), "transport loss revoked console approval");
    wait("locked host reconnected", [&] { return h.online() && h.console_ready() && ready_locked(); });
    hold_login = true;
    clock_visible = false;
    v.ask(a.id);
    wait("already locked without a trusted surface",
         [&] { return viewer.starts == 6 && v.locked && v.lock_reason == "waiting"; });
    check(clock_presses == 1 && private_clipboards(), "unverified clock action");
    auto failed_view = simulated_console.lock();
    check(bool(failed_view), "clock view");
    failed_view->stage = ConsoleStage::failed;
    wait("clock interrupted", [&] { return v.locked && v.lock_reason == "service"; });
    clock_visible = true;
    wait("clock restored automatically",
         [&] { return !clock_visible && clock_presses == 2 && simulated_console.lock() != failed_view; });
    failed_view.reset();
    hold_login = false;
    wait("trusted locked connection",
         [&] { return viewer.starts == 6 && !v.locked && v.desktop == "console"; });
    check(host.invites == 0 && v.controlling && clock_presses == 2, "no unattended grant");
    // A local revoke can race a route change before the next media tick.
    // Check the actual cancellation event shared with queued pipe writes.
    auto active_login = simulated_console.lock();
    check(active_login && active_login->stage == ConsoleStage::streaming && !active_login->cancelled(),
          "expected an active sign-in view");
    const auto login_sid = h.sid;
    check(h.set_ice("missing", ""), "interrupt sign-in route");
    check(!active_login->cancelled(), "test missed the window before media cleanup");
    h.permission(false);
    check(!h.controlling && active_login->cancelled(), "sign-in view survived interrupted revoke");
    check(active_login->cancelled(), "cancellation was consumed by its first observer");
    active_login.reset();
    wait("offline sign-in route", [&] { return !h.direct() && !v.direct(); });
    check(h.set_ice(policy, stun), "restore host route after sign-in");
    wait("locked view-only after interrupted revoke",
         [&] { return h.direct() && v.direct() && v.locked && !v.controlling && v.desktop == "locked"; });
    check(h.sid == login_sid && v.sid == login_sid && !h.controlling && !simulated_console.lock() &&
              private_clipboards(),
          "restarted sign-in after interrupted revoke");
    h.allow(false);
    wait("pause all", idle);
    check(!h.console_ready(), "permit survived disabling remote access");
    unlocked = true;
    h.desktop_changed();
    h.allow(true);
    check(h.guest_listen(true, {}), "start assistance");
    wait("assistance code", [&] { return h.assist.link == guest::Link::online && assistance_code(h.assist.code); });
    auto code = h.assist.code;
    v.ask("", code);
    wait("temporary consent", [&] { return h.call == CallState::invited; });
    check(!h.same_account() && h.temporary && h.assist.code == code, "the device code changed on use");
    h.answer(true, false);
    wait("temporary view", [&] { return viewer.starts == 7; });
    check(!v.controlling && !h.same_account() && host.invites == 1, "temporary trust");
    h.permission(true);
    wait("temporary operator", [&] { return v.controlling && v.temporary; });
    v.change_settings({{"option", "lock"}, {"value", true}});
    check(!v.session_settings.allowed && !h.session_settings.allowed && settings_calls == 4,
          "temporary assistance received settings access");
    check(!v.sends_directly() && !h.sends_directly(), "temporary assistance direct send");
    check(private_clipboards(), "automatic clipboard access for temporary control");
    wait("local permission restored", [&] { return h.console_ready(); });
    clock_visible = true;
    unlocked = false;
    h.desktop_changed();
    wait("temporary sessions cannot operate lock", [&] { return v.locked && v.desktop == "locked"; });
    v.input(key);
    v.show_login();
    check(console_inputs == 4 && v.lock_reason != "curtain" && clock_presses == 2 &&
              !simulated_console.lock(),
          "temporary session reached console");
    clock_visible = false;
    unlocked = true;
    h.desktop_changed();
    wait("temporary access resumed", [&] { return !v.locked && v.controlling; });
    const auto assisted = h.sid;
    const int vr = viewer.resumes, hr = host.resumes;
    h.suspend();
    check(h.call == CallState::recovering, "host not recovering");
    h.permission(false);
    check(!h.controlling, "card ignored revoke while reconnecting");
    h.permission(true);
    check(!h.controlling, "unverified recovery allowed a grant");
    check(v.controlling, "missing previous temporary grant");
    wait("reconnect as view-only after local revoke", [&] {
        return viewer.resumes == vr + 1 && host.resumes == hr + 1 && h.direct() && v.direct() &&
               !v.controlling;
    });
    check(v.sid == assisted && v.temporary && !h.controlling && private_clipboards(),
          "recovery lost access limits");
    host.history.clear();
    h.tell({{"op", "history"}});
    wait("offline revoke audit", [&] { return !host.history.empty(); });
    check(number(host.history[0], "temporary") == 1 && number(host.history[0], "control", -1) == 0 &&
              host.history[0]["ended"].is_null(),
          "access history lost the offline revoke");
    host.history.clear();

    h.permission(true);
    wait("grant after recovery", [&] { return v.controlling; });
    v.suspend();
    wait("host awaiting viewer", [&] { return h.call == CallState::recovering; });
    h.permission(false);
    wait("late revoke survives resume", [&] {
        return viewer.resumes == vr + 2 && host.resumes == hr + 2 && h.direct() && v.direct() &&
               !v.controlling;
    });
    check(v.sid == assisted && !h.controlling, "late revoke lost during resume");
    h.permission(true);
    wait("grant before lock", [&] { return v.controlling; });
    unlocked = false;
    h.desktop_changed();
    wait("locked temporary session", [&] { return v.locked; });
    h.permission(false);
    check(!h.controlling, "blocked revoke ignored");
    h.permission(true);
    check(!h.controlling, "blocked grant accepted");
    unlocked = true;
    h.desktop_changed();
    wait("view-only after unlock", [&] { return !v.locked && !v.controlling; });
    v.suspend();
    v.end();
    wait("cancel while offline", [&] { return v.online() && idle(); });
    check(viewer.resumes == vr + 2, "resurrected ended session");
    check(h.guest_listen(false, {}), "disable assistance");
    wait("assistance disabled", [&] { return h.assist.link == guest::Link::off; });
    v.ask("", code);
    wait("disabled code", idle);
    check(viewer.error == "assist", "disabled code reused");
    check(h.guest_listen(true, {}), "start assistance");
    wait("fresh assistance code", [&] { return h.assist.link == guest::Link::online && assistance_code(h.assist.code); });
    check(h.assist.code == code, "assistance number changed on re-enable");
    v.ask("", h.assist.code);
    wait("assistance requires consent", [&] { return h.call == CallState::invited; });
    h.answer(false);
    wait("declined", idle);
    check(viewer.error == "denied", "declined assistance");
    h.tell({{"op", "history"}});
    wait("history", [&] { return host.history.size() >= 5; });
    check(number(host.history[0], "temporary") == 1 && !host.history[0]["ended"].is_null(), "audit");
    const auto frames_before_files = viewer.frames;
    const auto input_before_files = applied;
    const auto invites_before_files = host.invites;
    v.ask(a.id, {}, true);
    wait("standalone files", [&] { return h.direct() && !v.file_ticket().empty(); });
    check(v.drop_ticket().empty() && !v.locate_drop({}, [](wstring) {}), "file grant permits screen lookup");
    check(v.files_only && h.files_only && !v.controlling && !h.controlling && !h.card_control() &&
              private_clipboards() && host.invites == invites_before_files,
          "unexpected file-only grant");
    check(v.sends_directly() && !h.sends_directly() && v.file_hint().empty(), "file-only send shortcut");
    const auto files = v.open_files();
    check(files && files->automatic(), "file-only download grant including admin");
#ifdef NL_DIRECT_LOOPBACK
    const auto opened_files = Clock::now();
    wait("file-only idle beyond hello retry", [&] { return Clock::now() - opened_files >= 16s; });
    check(files->alive() && v.direct() && h.direct(), "file-only hello did not settle");
#endif
    for (const auto& [field, value] : v.quality(true))
        check(field != L"传输画面" && field != L"屏幕采集" && field != L"帧率", "video stats in file mode");
    h.permission(true);
    v.input({{"kind", "key"}, {"key", 90}, {"down", true}});
    v.change_settings({{"option", "lock"}, {"value", true}});
    {
        const auto offers = host.file_offers;
        const string bytes(3 * chunk + 11, 'Q');
        std::ofstream(viewer.port->dir / L"only.bin", std::ios::binary).write(bytes.data(), bytes.size());
        FileState state;
        files->browse(true);
        wait("file-only browser", [&] {
            files->snapshot(state);
            return state.panes[1] && !state.panes[1]->loading && state.panes[1]->error.empty();
        });
        files->enqueue({{{}, false, viewer.port->dir.wstring(), L"", L"only.bin"},
                        {{}, true, L"", viewer.port->dir.wstring(), L"only.bin", {}, bytes.size()}});
        wait("file-only round trip", [&] {
            files->snapshot(state);
            return state.jobs.size() == 2 && state.jobs.back().status == FileStatus::done;
        });
        check(test::bytes(viewer.port->dir / L"only (2).bin") == bytes, "file-only bytes");
        check(host.file_offers == offers && state.drives[1], "standalone listing or unwanted prompt");
    }
    check(!v.controlling && !h.controlling && !v.session_settings.allowed &&
              viewer.frames == frames_before_files && applied == input_before_files &&
              !simulated_console.lock(),
          "file-only desktop activity");
    unlocked = false;
    h.desktop_changed();
    wait("standalone revoked on lock",
         [&] { return idle() && !files->alive() && v.file_ticket().empty(); });
    const auto log = v.diagnostics_log();
    check(log.find("文件会话已就绪") != string::npos && log.find(a.id) == string::npos &&
              log.find(a.identity.public_key) == string::npos && log.find(a.token) == string::npos &&
              log.find("only.bin") == string::npos && log.find("127.0.") == string::npos &&
              log.find("Test Host") == string::npos && log.find("candidate:") == string::npos &&
              log.find("来自被控端") == string::npos,
          "redacted diagnostic log");
    std::cout << "PASS: standalone files, no desktop grants, lock revocation and retained sanitized log\n";
    wait("ready for locked reconnect", ready_locked);
    fail_console_capture = true;
    v.ask(a.id);
    wait("helper failure must not report a system prompt",
         [&] { return v.locked && v.lock_reason == "service" && advertised("service"); });
    fail_at_grant = true;
    wait("failure racing the login grant", [&] { return !fail_at_grant; });
    wait("raced failure retained",
         [&] { return v.locked && v.lock_reason == "service" && advertised("service"); });
    wait("automatically retry helper", [&] {
        auto current = simulated_console.lock();
        return current && current->stage == ConsoleStage::streaming && !v.locked && v.desktop == "console";
    });
    auto active = simulated_console.lock();
    check(bool(active), "missing retried console");
    active->stage = ConsoleStage::failed;
    wait("helper retry while locked",
         [&] { return v.locked && v.lock_reason == "service" && advertised("service"); });
    active.reset();
    h.end();
    wait("clear capture retry on call end", [&] { return idle() && ready_locked(); });
    h.tell({{"op", "revoke"}, {"id", b.id}});
    wait("removed", [&] { return !v.signed_in(); });
    h.tell({{"op", "revoke"}, {"id", a.id}});
    wait("cleanup", [&] { return !h.signed_in(); });
    check(!h.console_ready(), "permit survived sign out");
    std::cout << "PASS: two Windows runtimes, consent, input grants, recovery, automatic lock access, "
                 "reusable assistance, history and removal\n";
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
