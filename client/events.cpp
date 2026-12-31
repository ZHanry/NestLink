#include "runtime.hpp"

namespace nl::win {
bool Runtime::set_ice(const string& policy, const string& server, std::optional<bool> extra) {
    if (policy.empty() || policy == "relay" || (!server.empty() && !stun_endpoint(server)))
        return false;
    auto previous = std::exchange(profile.ice_policy, policy);
    auto old_server = std::exchange(profile.stun_server, server);
    const bool paired = extra.value_or(profile.paired_udp);
    const auto old_paired = std::exchange(profile.paired_udp, paired);
    if (!profile.save()) {
        profile.ice_policy = std::move(previous);
        profile.stun_server = std::move(old_server);
        profile.paired_udp = old_paired;
        return false;
    }
    if (old_paired && (!paired || policy == "system")) {
        if (auto channel = remote.load())
            channel->paired_retry(nullptr);
        direct_session.reset();
    }
    // Stop optional measurements on opt-out without resetting a working link.
    if (previous == policy && old_server == server) {
        ice.smart = paired && policy != "system";
        if (old_paired != paired)
            if (auto active = mesh.load())
                active->configure(ice, IceChange::discovery);
        return true;
    }
    ice.refresh_local();
    update_ice(IceChange::restart);
    return true;
}

void Runtime::update_ice(IceChange change) {
    ice.policy = profile.ice_policy;
    ice.smart = profile.paired_udp && ice.policy != "system";
    ice.recent = profile.recent;
    ice.server = profile.stun_server.empty() ? server_stun : profile.stun_server;
    ice.hint = profile.stun_server.empty() ? stun_hint : "";
    if (change != IceChange::network) // The periodic refresh already resolved this route.
        ice.system_route = ice.route_index();
    ice.dns = ice.server.empty() ? "off" : "pending";
    if (ice.dns == "pending" && source_address(ice.server.substr(0, ice.server.find(':'))))
        ice.dns = stun_resolution(ice.server);
    auto apply = [this](IceChange update) {
        if (auto call = remote.load())
            call->configure(ice, update);
        if (auto active = mesh.load())
            active->configure(ice, update);
    };
    apply(change);
    auto id = ++dns_ticket;
    if (ice.dns != "pending")
        return;
    // Allow ICE to start while DNS diagnostics run off the UI thread.
    tasks.start([this, id, apply, endpoint = ice.server] {
        auto dns = stun_resolution(endpoint);
        post([this, id, dns, apply] {
            if (id != dns_ticket)
                return;
            ice.dns = dns;
            record(dns == "fake"     ? L"STUN 域名疑似 Fake-IP"
                   : dns == "failed" ? L"STUN 域名解析失败"
                                     : L"STUN 域名已解析");
            apply(IceChange::discovery);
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
        record(L"服务端已连接");
        if (call == CallState::recovering && str(j, "resume") != sid) {
            clear_call();
            error("expired_call");
        }
        problem.clear();
        retries = 0;
        restoring = true;
        server_stun = str(j, "stunServer");
        stun_hint = str(j, "stunAddress");
        ice.refresh_local();
        update_ice(IceChange::discovery);
        desktop_changed();
        notify(j);
    } else if (op == "stun") {
        auto hint = str(j, "stunAddress");
        if ((hint.empty() || public_stun_ip(hint)) && hint != stun_hint) {
            stun_hint = std::move(hint);
            if (profile.stun_server.empty())
                update_ice(IceChange::discovery);
        }
    } else if (op == "state") {
        if (!j["tunnels"].is_array() || !j["networks"].is_array() || !j["devices"].is_array() ||
            str(j, "me") != profile.id || str(j, "user") != profile.user) {
            disconnected("server");
            return;
        }
        state = std::move(j);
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
               op == "assist" || op == "relay_ticket") {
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
