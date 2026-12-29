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
    if (signed_in())
        connect();
}

bool Runtime::post(std::function<void()> fn, size_t weight) {
    std::lock_guard lock(queue_lock);
    if (quitting)
        return false;
    if (weight && (mailbox.size() >= link_queue_count || pending_bytes + weight > 16 * 1024 * 1024))
        return false;
    bool wake = mailbox.empty();
    pending_bytes += weight;
    mailbox.push_back(std::move(fn));
    if (wake && window)
        PostMessageW(window, dispatch_message, 0, 0);
    return true;
}

void Runtime::dispatch() {
    std::deque<std::function<void()>> work;
    {
        std::lock_guard lock(queue_lock);
        work.swap(mailbox);
        pending_bytes = 0;
    }
    for (auto& fn : work)
        if (!quitting)
            fn();
}

void Runtime::error(const string& code) {
    notify({{"op", "error"}, {"code", code}});
}

void Runtime::persist() {
    if (!profile.save())
        error("save");
}

void Runtime::sign_in(string url, string user, string password, bool remember) {
    if (status != Status::signed_out)
        return;
    auto ticket = ++generation;
    status = Status::signing_in;
    problem.clear();
    tasks.start([this, ticket, url = std::move(url), user = std::move(user), password = std::move(password),
                 remember]() mutable {
        Profile next;
        string failure;
        try {
            auto ep = Endpoint::from(url);
            next = Profile::device(ep.url, user);
            auto r = login(ep, next, password, machine_name());
            next.bind(str(r, "id"));
            next.token = str(r, "token");
            next.remember = remember;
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
    if (quitting || !signed_in())
        return;
    auto session = std::make_shared<Link>();
    link = session;
    status = Status::connecting;
    auto ticket = ++generation;
    tasks.start([this, ticket, session, url = profile.address, token = profile.token,
                 key = profile.identity.public_key] {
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
                        auto weight = m.data.size();
                        if (auto channel = remote.load())
                            channel->receive(string_view(m.data).substr(1 + sid_size));
                        else
                            check(post(
                                      [this, ticket, data = std::move(m.data)] {
                                          if (generation == ticket && data.compare(1, sid_size, sid) == 0)
                                              if (auto channel = remote.load())
                                                  channel->receive(string_view(data).substr(1 + sid_size));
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
                key);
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
    disconnect_call();
    assist_code.clear();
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
    tasks.collect();
    auto now = Clock::now();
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
    assist_code.clear();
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
        link->stop(!profile.remember);
    release();
    tasks.finish();
}

bool Runtime::tell(const Json& j) {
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
