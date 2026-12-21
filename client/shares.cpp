#include "runtime.hpp"

namespace nl::win {
string public_address(const Json& route, const string& domain) {
    if (website(str(route, "protocol")))
        return "https://" + str(route, "label") + ".tunnel." + domain;
    return domain + ":" + std::to_string(number(route, "outside"));
}

void Runtime::publish(string name, Target target, const string& protocol, bool open, const string& source,
                      const string& id) {
    if (publishing || !online())
        return;
    bool web = website(protocol);
    int outside = web ? 0 : decimal(name);
    if (!Target::from(target.display(), protocol) ||
        (web ? !label(name) || !open
             : ((protocol != "tcp" && protocol != "udp") || !mapping_port(outside) ||
                (!open && !source_address(source))))) {
        error("target");
        return;
    }
    if (!web)
        name = protocol + ":" + std::to_string(outside);
    auto previous = profile.target(id);
    auto revision = str(previous, "revision");
    if (!id.empty() && previous.empty()) {
        for (const auto& row : state["tunnels"])
            if (str(row, "id") == id && str(row, "device") == profile.id)
                revision = str(row, "revision");
        if (revision.empty()) {
            error("missing");
            return;
        }
    }
    // Keep the private host and its TLS mode exclusively on the publishing device.
    Json settings = {{"id", id},
                     {"revision", revision},
                     {"label", name},
                     {"protocol", protocol},
                     {"port", target.port},
                     {"outside", outside},
                     {"public", open},
                     {"source", open ? "" : source}};
    publication = settings;
    (*publication)["host"] = target.host;
    (*publication)["originTls"] = target.tls;
    settings["op"] = "publish";
    publishing = true;
    if (!tell(settings)) {
        publication.reset();
        publishing = false;
        error("offline");
    }
}

void Runtime::published(const Json& result) {
    auto id = str(result, "id");
    if (!publication)
        return;
    auto saved = std::move(*publication);
    publication.reset();
    publishing = false;
    if (!hex_id(id) || !hex_id(str(result, "revision")) ||
        (!str(saved, "id").empty() && str(saved, "id") != id) ||
        str(result, "protocol") != str(saved, "protocol") || str(result, "label") != str(saved, "label") ||
        number(result, "port") != number(saved, "port")) {
        error("server");
        return;
    }
    const bool created = str(saved, "id").empty();
    saved["id"] = id;
    saved["revision"] = str(result, "revision");
    stop_tunnels(id);
    auto& list = profile.tunnels;
    list.erase(
        std::remove_if(list.begin(), list.end(), [&](const auto& row) { return str(row, "id") == id; }),
        list.end());
    list.push_back(std::move(saved));
    if (!profile.save()) {
        list.erase(list.end() - 1);
        if (created)
            tell({{"op", "unpublish"}, {"id", id}});
        else
            tell({{"op", "pause_route"},
                  {"id", id},
                  {"revision", str(result, "revision")},
                  {"paused", true}});
        error("save");
        return;
    }
    notify(result);
}

void Runtime::pause_route(const Json& route) {
    auto id = str(route, "id");
    bool pause = !flag(route, "paused");
    if (pause)
        stop_tunnels(id);
    if (!tell({{"op", "pause_route"}, {"id", id}, {"revision", str(route, "revision")}, {"paused", pause}}))
        error("offline");
}

void Runtime::unpublish(const string& id) {
    stop_tunnels(id);
    if (!tell({{"op", "unpublish"}, {"id", id}}))
        error("offline");
}

void Runtime::stop_tunnels(const string& id) {
    standby.cancel();
    if (id.empty())
        pending_routes.clear();
    else
        pending_routes.erase(id);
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
                   str(item, "revision") == str(local, "revision") &&
                   str(item, "protocol") == str(local, "protocol") &&
                   str(item, "label") == str(local, "label") &&
                   number(item, "port") == number(local, "port") &&
                   flag(item, "restricted") == !str(local, "source").empty();
        });
        if (match == routes.end() || profile.target(id).empty()) {
            stop_tunnels(id);
            continue;
        }
        kept.push_back(local);
        if (flag(*match, "paused"))
            stop_tunnels(id);
        else if (flag(*match, "active"))
            pending_routes.erase(id);
        else {
            auto& probe = pending_routes[id];
            auto revision = str(local, "revision");
            if (probe.revision != revision) {
                probe = {};
                probe.revision = revision;
            }
        }
    }
    if (kept != profile.tunnels) {
        profile.tunnels = std::move(kept);
        persist();
    }
}

string Runtime::route_health(const string& id) const {
    auto it = pending_routes.find(id);
    return it == pending_routes.end() ? "" : it->second.health;
}

// A snapshot authorizes one exact local revision. Only activate it after it
// has been saved and its target is ready. Pausing or editing retires the ticket.
void Runtime::probe_routes() {
    if (!online() || pending_routes.empty())
        return;
    const auto now = Clock::now();
    for (auto& [key, probe] : pending_routes) {
        if (route_workers >= 2)
            break;
        if (now < probe.due)
            continue;
        auto local = profile.target(key);
        if (local.empty() || str(local, "revision") != probe.revision)
            continue;
        probe.due = Clock::time_point::max();
        probe.ticket = ++probe_ticket;
        ++route_workers;
        tasks.start([this, ticket = probe.ticket, local = std::move(local)] {
            auto health =
                local_status({str(local, "host"), number(local, "port"), flag(local, "originTls")},
                             str(local, "protocol"));
            post([this, ticket, health, local] {
                --route_workers;
                auto id = str(local, "id");
                auto it = pending_routes.find(id);
                if (!online() || it == pending_routes.end() || it->second.ticket != ticket)
                    return;
                auto& current = it->second;
                if ((health == "connected" || health == "udp") &&
                    tell({{"op", "enable"},
                          {"id", id},
                          {"label", str(local, "label")},
                          {"protocol", str(local, "protocol")},
                          {"revision", current.revision},
                          {"port", number(local, "port")}}))
                    return;
                current.due = Clock::now() +
                              std::chrono::seconds(std::min(30u, 1u << std::min(5u, current.attempt++)));
                if (current.health != health) {
                    current.health = health;
                    notify({{"op", "state"}});
                }
            });
        });
    }
}

void Runtime::check_share(const Json& request) {
    auto id = str(request, "id");
    auto local = profile.target(id);
    if (local.empty() || str(local, "revision") != str(request, "revision"))
        return;
    auto domain = str(state, "domain");
    tasks.start([this, id, domain, local, server = profile.address, ticket = generation.load()] {
        Target target{str(local, "host"), number(local, "port"), flag(local, "originTls")};
        auto protocol = str(local, "protocol");
        auto health = local_status(target, protocol);
        int status = 0;
        if (health == "connected" && website(protocol)) {
            try {
                check(utf8(Endpoint::from(server).host) == domain, "gateway");
                status = check_site(public_address(local, domain));
                health = (status == 502 || status == 503 || status == 504) ? "gateway" : "http";
            } catch (const std::exception& e) {
                health = e.what();
                if (health != "dns" && health != "certificate" && health != "timeout")
                    health = "gateway";
            }
        }
        post([this, id, ticket, revision = str(local, "revision"), health, status] {
            if (ticket == generation && str(profile.target(id), "revision") == revision)
                tell({{"op", "route_health"},
                      {"id", id},
                      {"revision", revision},
                      {"health", health},
                      {"status", status}});
        });
    });
}

void Runtime::open_stream(const Json& j) {
    auto id = str(j, "id"), ticket = str(j, "ticket");
    auto local = profile.target(id);
    std::erase_if(streams, [](auto& p) { return p.expired(); });
    if (local.empty() || !hex_id(ticket, 64) || streams.size() >= 32 ||
        str(local, "revision") != str(j, "revision"))
        return;
    auto& routes = state["tunnels"];
    if (std::none_of(routes.begin(), routes.end(), [&](const Json& row) {
            return str(row, "id") == id && str(row, "device") == profile.id &&
                   str(row, "revision") == str(local, "revision") &&
                   str(row, "protocol") == str(local, "protocol") && flag(row, "active") &&
                   !flag(row, "paused");
        }))
        return;
    auto stream = std::make_shared<Tunnel>(id);
    streams.push_back(stream);
    Target target{str(local, "host"), number(local, "port"), flag(local, "originTls")};
    auto ep = Endpoint::from(profile.address);
    auto protocol = str(local, "protocol");
    auto pending = standby.take(tasks, ep, protocol);
    tasks.start([this, ticket, stream, target, protocol, ep, pending = std::move(pending),
                 g = generation.load()]() mutable {
        if (!stream->run(ep, ticket, target, protocol, std::move(pending)))
            post([this, g] {
                if (generation == g)
                    error("unreachable");
            });
    });
}
} // namespace nl::win
