#include "runtime.hpp"

namespace nl::win {
void Runtime::init(HWND owner) {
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
    if (wake)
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
            auto r = login(ep, user, password, machine_name());
            next.address = ep.url;
            next.user = user;
            next.token = str(r, "token");
            next.id = str(r, "id");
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
    tasks.start([this, ticket, session, url = profile.address, token = profile.token] {
        Com com;
        string fault = "disconnect";
        try {
            session->connect(Endpoint::from(url), token, [&](Message m) {
                check(ticket == generation && !quitting, "disconnect");
                if (m.binary && m.data.starts_with('P')) {
                    if (m.data.size() <= 1 + mtu)
                        if (auto card = adapter.load())
                            card->feed(m.data.substr(1));
                    return;
                }
                if (m.binary && m.data.starts_with('F') && m.data.size() > sid_size + 1) {
                    auto id = m.data.substr(1, sid_size);
                    auto picture = decode_jpeg(string_view(m.data).substr(1 + sid_size));
                    auto weight = picture.bgra.size();
                    check(post(
                              [this, ticket, id, picture = std::move(picture)]() mutable {
                                  if (ticket != generation || call != CallState::viewing || sid != id)
                                      return;
                                  frame(std::move(picture));
                                  tell({{"op", "seen"}, {"sid", id}});
                              },
                              weight),
                          "disconnect");
                } else if (!m.binary) {
                    auto j = parse(m.data);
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
            });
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
    if (code == "unauthorized" || code == "version") {
        sign_out();
        problem = code;
        error(code);
        return;
    }
    status = Status::offline;
    if (link)
        link->stop();
    link.reset();
    clear_call();
    stop_tunnels();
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

void Runtime::tick() {
    tasks.collect();
    std::erase_if(streams, [](auto& p) { return p.expired(); });
    auto now = Clock::now();
    if (status == Status::offline && now >= retry_at)
        connect();
    if (drop_at != Clock::time_point{} && now >= drop_at)
        stop_adapter();
    if (call != CallState::idle && call != CallState::hosting && call != CallState::viewing &&
        now > call_timeout) {
        end();
        error("timeout");
    }
}

void Runtime::release() {
    ++generation;
    clear_call();
    stop_adapter();
    stop_tunnels();
    link.reset();
    retries = 0;
    joining = network = 0;
    publishing = false;
    publication.reset();
    address.clear();
    state = nullptr;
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

void Runtime::clear_call() {
    if (host)
        host->stop();
    host.reset();
    control.reset();
    auto previous = std::exchange(call, CallState::idle);
    if (previous != CallState::idle && !quitting)
        notify({{"op", "call_closed"}});
    sid.clear();
    peer.clear();
    web_peer = false;
}

void Runtime::allow(bool enabled) {
    profile.allow = enabled;
    persist();
    if (!enabled &&
        (call == CallState::hosting || call == CallState::invited || call == CallState::accepting))
        end();
    tell({{"op", "allow"}, {"enabled", enabled}});
}

void Runtime::ask(const string& id) {
    if (call != CallState::idle)
        return;
    if (tell({{"op", "ask"}, {"id", id}})) {
        call = CallState::requesting;
        call_timeout = Clock::now() + 38s;
    } else
        error("offline");
}

void Runtime::answer(bool consent) {
    if (call != CallState::invited)
        return;
    auto ok = consent && profile.allow && accessible_desktop();
    if (tell({{"op", "answer"}, {"sid", sid}, {"accept", ok}}) && ok)
        call = CallState::accepting;
    else
        clear_call();
}

void Runtime::end() {
    if (!sid.empty())
        tell({{"op", "end"}, {"sid", sid}});
    clear_call();
}

void Runtime::input(Json command) {
    if (call != CallState::viewing)
        return;
    command["op"] = "input";
    command["sid"] = sid;
    tell(command);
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

void Runtime::stop_adapter() {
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
    card->bind([session = link](string bytes) { session->send("P" + bytes, true); });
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

void Runtime::publish(string name, Target target) {
    if (publishing || !online())
        return;
    if (!label(name) || !Target::from(target.display())) {
        error("target");
        return;
    }
    publishing = true;
    publication = std::pair{name, target};
    tasks.start([this, ticket = generation.load(), name, target] {
        bool ok = reachable(target);
        post([this, ticket, name, port_number = target.port, ok] {
            if (ticket != generation || !publication)
                return;
            if (!ok) {
                publication.reset();
                publishing = false;
                error("unreachable");
                return;
            }
            tell({{"op", "publish"}, {"label", name}, {"port", port_number}});
        });
    });
}

void Runtime::unpublish(const string& id) {
    stop_tunnels(id);
    auto& list = profile.tunnels;
    list.erase(std::remove_if(list.begin(), list.end(), [&](const auto& t) { return str(t, "id") == id; }),
               list.end());
    persist();
    tell({{"op", "unpublish"}, {"id", id}});
}

void Runtime::stop_tunnels(const string& id) {
    for (auto& weak : streams)
        if (auto t = weak.lock(); t && (id.empty() || t->id == id))
            t->stop();
}

void Runtime::resume_tunnels(const Json& routes) {
    Json kept = Json::array();
    for (const auto& local : profile.tunnels) {
        auto id = str(local, "id");
        auto match = std::find_if(routes.begin(), routes.end(), [&](const Json& item) {
            return str(item, "device") == profile.id && str(item, "id") == id &&
                   str(item, "label") == str(local, "label") &&
                   number(item, "port") == number(local, "port");
        });
        if (match == routes.end()) {
            stop_tunnels(id);
            continue;
        }
        kept.push_back(local);
        if (restoring && !flag(*match, "active")) {
            tell({{"op", "enable"},
                  {"id", id},
                  {"label", str(local, "label")},
                  {"port", number(local, "port")}});
        }
    }
    if (kept != profile.tunnels) {
        profile.tunnels = std::move(kept);
        persist();
    }
}

void Runtime::open_stream(const Json& j) {
    auto id = str(j, "id"), ticket = str(j, "ticket");
    auto local = profile.target(id);
    std::erase_if(streams, [](auto& p) { return p.expired(); });
    if (local.empty() || !hex_id(ticket, 64) || streams.size() >= 32)
        return;
    auto stream = std::make_shared<Tunnel>(id);
    streams.push_back(stream);
    Target target{str(local, "host"), number(local, "port")};
    tasks.start([this, ticket, stream, target, url = profile.address, g = generation.load()] {
        if (!stream->run(Endpoint::from(url), ticket, target))
            post([this, g] {
                if (generation == g)
                    error("unreachable");
            });
    });
}
} // namespace nl::win
