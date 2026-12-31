#include "runtime.hpp"

namespace nl::win {
bool Runtime::set_ice(const string& policy, const string& server, std::optional<bool> extra,
                      const string& route) {
    if (!route.empty() && !route_choice(route))
        return false;
    if (policy.empty() || policy == "relay" || (!server.empty() && !stun_endpoint(server)))
        return false;
    auto previous = std::exchange(profile.ice_policy, policy);
    auto old_server = std::exchange(profile.stun_server, server);
    const bool paired = extra.value_or(profile.paired_udp);
    const auto old_paired = std::exchange(profile.paired_udp, paired);
    const auto old_route = profile.route;
    if (!route.empty())
        profile.route = route;
    if (!profile.save()) {
        profile.ice_policy = std::move(previous);
        profile.stun_server = std::move(old_server);
        profile.paired_udp = old_paired;
        profile.route = old_route;
        return false;
    }
    if (old_route != profile.route) {
        ice.route = profile.route;
        if (visit)
            visit->route = ice.route;
        if (!admission.mode.empty())
            admission.mode = ice.route;
        if (auto channel = remote.load(); channel && !files_only && !as_host)
            channel->set_route(ice.route, call_relay_allowed());
    }
    if (old_paired && (!paired || policy == "system")) {
        if (auto channel = remote.load())
            channel->paired_retry(nullptr);
        direct_session.reset();
    }
    // Stop optional measurements on opt-out without resetting a working link.
    if (previous == policy && old_server == server) {
        ice.smart = paired && policy != "system";
        if (old_paired != paired || old_route != profile.route)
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
    ice.route = profile.route;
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
            call->configure(call_options(), update);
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
    if (profile.anonymous && op != "welcome" && op != "stun" && op != "invite" && op != "start" && op != "ended" &&
        op != "prove" && op != "relay" && op != "relay_policy" && op != "error")
        return;
    if (op == "welcome") {
        if (profile.anonymous && flag(j, "station") && hex_id(str(j, "id")) && assistance_code(str(j, "code")))
            profile.id = str(j, "id");
        if (str(j, "id") != profile.id || !hex_id(profile.id) ||
            profile.anonymous != flag(j, "station")) {
            sign_out();
            error("unauthorized");
            return;
        }
        status = Status::online;
        record(L"服务端已连接");
        if (!visit && call == CallState::recovering && str(j, "resume") != sid) {
            clear_call();
            error("expired_call");
        }
        problem.clear();
        retries = 0;
        restoring = true;
        ice.relay_allowed = flag(j, "relayAllowed");
        server_stun = str(j, "stunServer");
        stun_hint = str(j, "stunAddress");
        ice.refresh_local();
        update_ice(IceChange::discovery);
        desktop_changed();
        if (profile.anonymous)
            assist_info(j);
        else if (profile.listening && profile.allow)
            register_station();
        notify(j);
    } else if (op == "relay_policy") {
        ice.relay_allowed = flag(j, "enabled");
        if (state.is_object())
            state["relayAllowed"] = ice.relay_allowed;
        if (auto channel = remote.load(); channel && !visit)
            channel->set_route(call_options().route, ice.relay_allowed);
        if (auto active = mesh.load())
            active->configure(ice, IceChange::discovery);
        notify(j);
    } else if (op == "relay") {
        if (!ice.relay_allowed)
            return;
        if (!visit && str(j, "sid") == sid) {
            if (auto channel = remote.load())
                channel->relay_ticket(j, profile.identity, profile.address, tasks);
        } else if (auto active = mesh.load())
            active->relay_ticket(j, profile.address);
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
               op == "assist" || op == "challenge" || op == "prove") {
        if (!visit || op == "assist")
            remote_event(j);
        else if (op == "invite" && link)
            link->tell({{"op", "end"}, {"sid", str(j, "sid")}});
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
        if (action == "assist") {
            assist.link = guest::Link::failed;
            assist.error = str(j, "code");
        }
        if (!visit && (action == "ask" || action == "answer" || action == "resume"))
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
