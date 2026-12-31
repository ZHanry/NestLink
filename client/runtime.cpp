#include "runtime.hpp"
#include "clipboard_cache.hpp"

namespace nl::win {
void Runtime::init(HWND owner, std::shared_ptr<ClipboardPort> port, wstring downloads) {
    download_path = std::move(downloads);
    clipboard = std::move(port);
    if (clipboard)
        tasks.start([source = clipboard] {
            Com apartment;
            clean_clipboard_cache(source->root());
        });
    window = owner;
    profile = Profile::load();
    load_station();
    record(administrator ? L"启动 · 管理员模式" : L"启动 · 普通模式");
    if (signed_in() || profile.anonymous)
        connect();
}

// Called with queue_lock held. A nested Win32 message loop must be able
// to drain the remaining work even while the current callback is still open.
void Runtime::signal_mailbox() {
    if (window && !dispatch_posted && !mailbox.empty())
        dispatch_posted = PostMessageW(window, dispatch_message, 0, 0) != FALSE;
}

bool Runtime::post(std::function<void()> fn, size_t weight) {
    std::lock_guard lock(queue_lock);
    if (quitting)
        return false;
    if (weight && (mailbox.size() >= link_queue_count || pending_bytes + weight > 16 * 1024 * 1024))
        return false;
    mailbox.emplace_back(std::move(fn), weight);
    pending_bytes += weight;
    signal_mailbox();
    return true;
}

void Runtime::dispatch() {
    // A callback can enter a modal Win32 loop. Keep the unprocessed tail
    // in the same FIFO so a nested dispatch cannot overtake a revoke.
    std::unique_lock lock(queue_lock);
    dispatch_posted = false;
    for (auto left = mailbox.size(); left && !mailbox.empty(); --left) {
        auto [fn, weight] = std::move(mailbox.front());
        mailbox.pop_front();
        pending_bytes -= weight;
        signal_mailbox();
        lock.unlock();
        if (!quitting)
            fn();
        fn = {};
        lock.lock();
    }
}

void Runtime::error(const string& code) {
    record_error(code);
    notify({{"op", "error"}, {"code", code}});
}

void Runtime::persist() {
    if (!profile.save())
        error("save");
}

void Runtime::sign_in(string url, string user, string password) {
    if (status != Status::signed_out || visit || call != CallState::idle)
        return;
    auto ticket = ++generation;
    status = Status::signing_in;
    problem.clear();
    tasks.start([this, ticket, url = std::move(url), user = std::move(user),
                 password = std::move(password)]() mutable {
        Profile next;
        string failure;
        try {
            auto ep = Endpoint::from(url);
            next = Profile::device(ep.url, user);
            auto r = login(ep, next, password, machine_name());
            next.bind(str(r, "id"));
            next.token = str(r, "token");
        } catch (const std::exception& e) {
            failure = e.what();
        }
        if (!password.empty())
            SecureZeroMemory(password.data(), password.size());
        post([this, ticket, next = std::move(next), failure]() mutable {
            if (ticket != generation)
                return;
            if (!failure.empty()) {
                status = Status::signed_out;
                problem = failure;
                error(failure);
                return;
            }
            profile = std::move(next);
            load_station();
            persist();
            notify({{"op", "signed_in"}});
            connect();
        });
    });
}

bool Runtime::cancel_login() {
    if (status != Status::signing_in)
        return false;
    ++generation;
    status = Status::signed_out;
    return true;
}

void Runtime::connect() {
    if (quitting || (!signed_in() && !profile.anonymous))
        return;
    if (profile.anonymous && !station_ready()) {
        assist.link = guest::Link::failed;
        assist.error = "save";
        error("save");
        return;
    }
    auto session = std::make_shared<Link>();
    link = session;
    status = Status::connecting;
    auto ticket = ++generation;
    tasks.start([this, ticket, session, url = profile.address, token = profile.token,
                 key = profile.identity.public_key, service = profile.anonymous ? station.secret : string{}] {
        Com com;
        string fault = "disconnect";
        try {
            session->connect(
                Endpoint::from(url), token,
                [&](Message m) {
                    check(ticket == generation && !quitting, "disconnect");
                    if (m.binary && signal_packet(m.data) && m.data.starts_with('P')) {
                        auto active = mesh.load();
                        if (active && !active->receive(m.data)) {
                            // The first encrypted packet can arrive while pair_start is still
                            // queued for the UI thread. Retry in the same ordered mailbox.
                            auto size = m.data.size();
                            post(
                                [this, active, ticket, data = std::move(m.data)] {
                                    if (generation == ticket && active == mesh.load())
                                        active->receive(data);
                                },
                                size);
                        }
                        return;
                    }
                    if (m.binary && signal_packet(m.data) && m.data.starts_with('R')) {
                        // Keep proof and later ICE messages ordered with start, end and
                        // resume. Switching queues while start is pending can reorder them.
                        const auto weight = m.data.size();
                        check(post(
                                  [this, ticket, data = std::move(m.data)] {
                                      if (generation != ticket || visit || data.compare(1, sid_size, sid) != 0)
                                          return;
                                      if (auto channel = remote.load()) {
                                          channel->receive(string_view(data).substr(1 + sid_size));
                                          if (wake)
                                              wake();
                                      }
                                  },
                                  weight),
                              "disconnect");
                    } else if (!m.binary) {
                        auto j = parse(m.data, max_snapshot);
                        check(!j.empty(), "server");
                        if (str(j, "op") != "pong")
                            check(post(
                                      [this, ticket, j = std::move(j)]() mutable {
                                          if (ticket == generation)
                                              receive(std::move(j));
                                      },
                                      m.data.size()),
                                  "disconnect");
                    }
                },
                key, service);
        } catch (const std::exception& e) {
            fault = e.what();
        }
        post([this, ticket, fault] {
            if (ticket == generation)
                disconnected(fault);
        });
    });
}

void Runtime::disconnected(const string& code) {
    record(L"信令连接中断");
    record_error(code);
    ++generation;
    problem = code;
    if (code == "unauthorized" || code == "version" || code == "identity") {
        sign_out();
        problem = code;
        error(code);
        return;
    }
    status = Status::offline;
    if (link)
        link->stop();
    link.reset();
    if (!visit)
        disconnect_call();
    if (profile.listening) {
        assist.link = guest::Link::failed;
        assist.error = code;
    }
    stop_tunnels();
    stop_mesh();
    if (auto card = adapter.load()) {
        card->bind(nullptr);
        if (!card->ready || card->network != profile.network)
            stop_adapter();
        else if (drop_at == Clock::time_point{})
            drop_at = Clock::now() + 60s;
    }
    joining = 0;
    network = 0;
    address.clear();
    publishing = false;
    publication.reset();
    auto seconds = std::min(30, 1 << std::min(retries++, 5));
    retry_at =
        Clock::now() + std::chrono::seconds(seconds) + std::chrono::milliseconds(GetTickCount64() % 600);
    notify({{"op", "offline"}, {"code", code}});
}

void Runtime::reconnect() {
    if (status == Status::offline)
        connect();
}

unsigned Runtime::tick() {
    // Retry a post rejected by a full Win32 queue. Run callbacks on their
    // own dispatch message, outside the one-shot timer's Turn.
    {
        std::lock_guard guard(queue_lock);
        signal_mailbox();
    }
    tasks.collect();
    auto now = Clock::now();
    if (remote.load() && last_tick != Clock::time_point{} && now - last_tick > 1200ms)
        record(L"主线程调度间隔 " +
               std::to_wstring(
                   std::chrono::duration_cast<std::chrono::milliseconds>(now - last_tick).count()) +
               L" ms");
    last_tick = now;
    if (recovery_due != Clock::time_point{} && now >= recovery_due) {
        recovery_due = {};
        if (!settings_guard && !pending_settings().is_null()) {
            // Some audio drivers publish the endpoint after WM_DEVICECHANGE,
            // without a second notification when the mixer is ready.
            recovery_due = now + 30s;
            tasks.start([] {
                Com com(COINIT_APARTMENTTHREADED);
                recover_settings();
            });
        }
    }
    if ((remote.load() || mesh.load()) && now >= check_interfaces) {
        check_interfaces = now + 5s;
        if (ice.refresh_local())
            update_ice(IceChange::network);
    }
    tick_call();
    poll_drop();
    tick_clipboard();
    probe_routes();
    unsigned interval = !paste_input.empty() ? 15 : sync || console ? 100 : 500;
    if (auto active = mesh.load()) {
        auto poll = active->tick();
        interval = std::min(interval, poll.interval);
        if (poll.changed)
            notify({{"op", "connectivity"}});
    }
    std::erase_if(streams, [](auto& p) { return p.expired(); });
    if (signed_in() && std::exchange(profile.recent->dirty, false))
        profile.save_routes(); // Independent of the login and permission records.
    if (status == Status::offline && now >= retry_at)
        connect();
    if (drop_at != Clock::time_point{} && now >= drop_at)
        stop_adapter();
    if (call != CallState::idle && call != CallState::hosting && call != CallState::viewing &&
        now > call_timeout) {
        end();
        error("timeout");
    }
    if (auto channel = remote.load(); channel && verified)
        interval = std::min(interval, channel->poll_ms());
    if (!placement.id.empty())
        interval = std::min(interval, 40u);
    if (settings_retry != Clock::time_point{})
        interval = std::min(interval, 250u);
    return interval;
}

void Runtime::release() {
    ++generation;
    ++dns_ticket;
    ice = {};
    server_stun.clear();
    stun_hint.clear();
    clear_call();
    drop_console();
    stop_adapter();
    stop_tunnels();
    link.reset();
    retries = 0;
    joining = network = 0;
    publishing = false;
    publication.reset();
    address.clear();
    state = nullptr;
    ++password_ticket;
    assist = {};
    station = {};
    status = Status::signed_out;
}

void Runtime::sign_out() {
    if (link)
        link->stop(true);
    release();
    profile.forget();
    problem.clear();
    notify({{"op", "signed_out"}});
}

void Runtime::shutdown() {
    if (quitting.exchange(true))
        return;
    if (link)
        link->stop();
    release();
    tasks.finish();
}

bool Runtime::tell(const Json& j) {
    // No account operations ever go to the guest server.
    if (visit && (str(j, "op") == "path" || str(j, "op") == "end") && str(j, "sid") == sid)
        return visit->session->tell(j);
    return link && online() && link->tell(j);
}

void Runtime::join(int id, const string& name) {
    if (!online() || joining || network)
        return;
    if (!installed()) {
        error("install");
        return;
    }
    joining = id > 0 ? id : -1;
    if (id > 0)
        tell({{"op", "join"}, {"network", id}});
    else
        tell({{"op", "create"}, {"name", name}});
}

void Runtime::stop_mesh() {
    ++check_number;
    if (auto active = mesh.exchange(nullptr))
        active->stop();
}

void Runtime::stop_adapter() {
    stop_mesh();
    drop_at = {};
    if (auto card = adapter.exchange(nullptr))
        card->stop();
}

void Runtime::leave() {
    joining = network = 0;
    address.clear();
    profile.network = 0;
    stop_adapter();
    tell({{"op", "leave"}});
    persist();
}

void Runtime::adapter_ready() {
    auto card = adapter.load();
    if (!card || !card->ready || card->network != joining || !online())
        return;
    network = card->network;
    joining = 0;
    address = format_ip(card->address);
    drop_at = {};
    auto active = std::make_shared<Mesh>(
        profile.identity, profile.id, profile.user, ice, card->address, network,
        [session = link](string bytes) { return session->send(std::move(bytes), true); },
        [weak = std::weak_ptr<Adapter>(card)](string packet) {
            if (auto device = weak.lock())
                device->feed(std::move(packet));
        },
        &tasks);
    active->set_gateway(link);
    mesh.store(active);
    card->bind([active](string bytes) { active->send(std::move(bytes)); });
    tell({{"op", "ready"}, {"network", network}, {"ip", address}});
    profile.network = network;
    persist();
    notify({{"op", "joined"}});
}

void Runtime::assigned(const Json& j) {
    auto ip = parse_ip(str(j, "ip"));
    int id = number(j, "network");
    if (!joining)
        return;
    if (id < 1 || (joining > 0 && joining != id) || !ip || !installed()) {
        leave();
        error("route");
        return;
    }
    joining = id;
    notify(j);
    if (auto card = adapter.load(); card && card->ready && card->address == *ip && card->network == id) {
        adapter_ready();
        return;
    }
    stop_adapter();
    auto card = std::make_shared<Adapter>(id, *ip);
    adapter.store(card);
    tasks.start([this, card] {
        card->run([this, card](Json event) {
            post([this, card, event = std::move(event)] {
                if (adapter.load() != card)
                    return;
                if (str(event, "op") == "adapter_ready")
                    adapter_ready();
                else {
                    leave();
                    error(str(event, "code"));
                }
            });
        });
    });
}

Connectivity Runtime::connectivity(const string& device) const {
    auto active = mesh.load();
    return active ? active->status(device) : Connectivity{};
}

void Runtime::probe(const string& id) {
    if (auto active = mesh.load())
        active->probe(id);
}

void Runtime::check_application(const string& id, int port, bool udp) {
    auto active = mesh.load();
    auto local = parse_ip(address);
    if (!active || !local || !online()) {
        error("offline");
        return;
    }
    if (udp) {
        if (!active->observe_udp(id, port))
            error("service");
        return;
    }
    auto target = active->destination(id, port);
    if (!target) {
        error("service");
        return;
    }
    auto current = ++check_number;
    tasks.start([this, active, current, id, port, ip = *local, dest = *target] {
        auto result = service_check(ip, dest, port);
        post([this, active, current, id, port, result] {
            if (current != check_number || active != mesh.load())
                return;
            notify({{"op", "application"},
                    {"id", id},
                    {"port", port},
                    {"result", active->destination(id, port) ? result : "service"}});
        });
    });
}
} // namespace nl::win
