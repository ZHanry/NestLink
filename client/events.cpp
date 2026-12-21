#include "runtime.hpp"

namespace nl::win {
bool Runtime::set_ice(const string& policy, const string& server) {
    if (policy.empty() || (!server.empty() && !stun_endpoint(server)))
        return false;
    auto previous = std::exchange(profile.ice_policy, policy);
    auto old_server = std::exchange(profile.stun_server, server);
    if (!profile.save()) {
        profile.ice_policy = std::move(previous);
        profile.stun_server = std::move(old_server);
        return false;
    }
    ice.interfaces = network_interfaces();
    update_ice(true);
    return true;
}

void Runtime::update_ice(bool restart) {
    ice.policy = profile.ice_policy;
    ice.server = profile.stun_server.empty() ? server_stun : profile.stun_server;
    ice.hint = profile.stun_server.empty() ? stun_hint : "";
    route_index = ice.route_index();
    ice.dns = ice.policy == "relay" || ice.server.empty() ? "off" : "pending";
    if (ice.dns == "pending" && source_address(ice.server.substr(0, ice.server.find(':'))))
        ice.dns = stun_resolution(ice.server);
    auto apply = [this](bool reset) {
        if (auto call = remote.load())
            call->configure(ice, reset);
        if (auto active = mesh.load())
            active->configure(ice, reset);
    };
    if (restart)
        apply(true);
    auto id = ++dns_ticket;
    if (ice.dns != "pending")
        return;
    // DNS is diagnostic only. Never block the first relayed frame or UI on it.
    tasks.start([this, id, apply, endpoint = ice.server] {
        auto dns = stun_resolution(endpoint);
        post([this, id, dns, apply] {
            if (id != dns_ticket)
                return;
            ice.dns = dns;
            apply(false);
            notify({{"op", "ice"}});
        });
    });
}

void Runtime::receive(Json j) {
    auto op = str(j, "op");
    if (op == "welcome") {
        if (str(j, "id") != profile.id) {
            sign_out();
            error("unauthorized");
            return;
        }
        status = Status::online;
        if (call == CallState::recovering && str(j, "resume") != sid) {
            clear_call();
            error("expired_call");
        }
        problem.clear();
        retries = 0;
        restoring = true;
        server_stun = str(j, "stunServer");
        stun_hint = str(j, "stunAddress");
        ice.interfaces = network_interfaces();
        update_ice(false);
        local_locked = !accessible_desktop();
        announce();
        notify(j);
    } else if (op == "state") {
        if (!j["tunnels"].is_array() || !j["networks"].is_array() || !j["devices"].is_array() ||
            str(j, "me") != profile.id || str(j, "user") != profile.user) {
            disconnected("server");
            return;
        }
        state = std::move(j);
        auto before = profile.trusted.size();
        for (auto it = profile.trusted.begin(); it != profile.trusted.end();) {
            const auto& devices = state["devices"];
            if (std::none_of(devices.begin(), devices.end(),
                             [&](const auto& row) { return str(row, "id") == it.key(); }))
                it = profile.trusted.erase(it);
            else
                ++it;
        }
        if (before != profile.trusted.size())
            persist();
        resume_tunnels(state["tunnels"]);
        if (restoring && profile.network > 0) {
            bool present = false;
            for (const auto& group : state["networks"])
                if (number(group, "id") == profile.network)
                    present = true;
            if (present)
                join(profile.network);
            else
                leave();
        }
        restoring = false;
        notify({{"op", "state"}});
    } else if (op == "invite" || op == "waiting" || op == "start" || op == "ended" || op == "suspended" ||
               op == "assist") {
        remote_event(j);
    } else if (op == "history") {
        notify(j);
    } else if (op == "published")
        published(j);
    else if (op == "check_route")
        check_share(j);
    else if (op == "stream")
        open_stream(j);
    else if (op == "pair" || op == "pair_start" || op == "unpair") {
        if (auto active = mesh.load()) {
            try {
                if (op == "pair")
                    tell(active->invitation(j));
                else if (op == "pair_start")
                    active->begin(j);
                else
                    active->remove(str(j, "sid"));
            } catch (const std::exception&) {
                active->remove(str(j, "sid"));
                error("crypto");
            }
        }
    } else if (op == "granted")
        notify(j);
    else if (op == "assigned")
        assigned(j);
    else if (op == "left") {
        if (network || joining) {
            joining = network = 0;
            address.clear();
            profile.network = 0;
            persist();
            stop_adapter();
        }
        notify(j);
    } else if (op == "error") {
        auto action = str(j, "action");
        if (action == "ask" || action == "answer" || action == "resume")
            clear_call();
        if (action == "publish") {
            publication.reset();
            publishing = false;
        }
        if (action == "create" || action == "join" || action == "ready")
            leave();
        error(str(j, "code"));
    }
}
} // namespace nl::win
