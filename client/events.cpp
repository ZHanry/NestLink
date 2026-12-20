#include "runtime.hpp"

namespace nl::win {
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
        auto udp = number(j, "stunPort");
        stun = port(udp) ? "stun:" + utf8(Endpoint::from(profile.address).host) + ":" + std::to_string(udp)
                         : "";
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
