#include "runtime.hpp"

namespace nl::win {
void Runtime::receive(Json j) {
    auto op = str(j, "op"), id = str(j, "sid");
    if (op == "welcome") {
        if (str(j, "id") != profile.id) {
            sign_out();
            error("unauthorized");
            return;
        }
        status = Status::online;
        problem.clear();
        retries = 0;
        restoring = true;
        tell({{"op", "allow"}, {"enabled", profile.allow}});
        notify(j);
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
    } else if (op == "invite" && hex_id(id)) {
        if (!profile.allow || call != CallState::idle || !accessible_desktop()) {
            tell({{"op", "answer"}, {"sid", id}, {"accept", false}});
            return;
        }
        call = CallState::invited;
        call_timeout = Clock::now() + 32s;
        peer = str(j, "name");
        web_peer = flag(j, "web");
        sid = id;
        notify(j);
    } else if (op == "waiting") {
        if (call != CallState::requesting || !hex_id(id)) {
            tell({{"op", "end"}, {"sid", id}});
            return;
        }
        call = CallState::waiting;
        peer = str(j, "name");
        sid = id;
        notify(j);
    } else if (op == "start") {
        if (sid != id || !hex_id(id))
            return;
        if (str(j, "role") == "host" && call == CallState::accepting && profile.allow &&
            accessible_desktop()) {
            call = CallState::hosting;
            host = std::make_shared<Host>(id);
            notify(j);
            tasks.start([this, active = host, session = link] {
                active->stream(session, [this, active](Json event) {
                    post([this, active, event = std::move(event)] {
                        if (host == active) {
                            end();
                            error(str(event, "code"));
                        }
                    });
                });
            });
        } else if (str(j, "role") == "viewer" && call == CallState::waiting) {
            call = CallState::viewing;
            notify(j);
        } else
            end();
    } else if (op == "seen" && host && id == sid)
        host->ack();
    else if (op == "input" && host && id == sid && call == CallState::hosting) {
        if (!control.apply(j)) {
            end();
            error("input");
        }
    } else if (op == "ended" && id == sid) {
        clear_call();
        auto reason = str(j, "reason");
        if (reason != "closed")
            error(reason);
    } else if (op == "published") {
        auto route = str(j, "id");
        if (!publication || !hex_id(route) || str(j, "label") != publication->first ||
            number(j, "port") != publication->second.port)
            return;
        Json saved = {{"id", route}, {"label", publication->first}, {"port", publication->second.port}};
        Json local = saved;
        local["host"] = publication->second.host;
        profile.tunnels.push_back(std::move(local));
        persist();
        saved["op"] = "enable";
        tell(saved);
        publishing = false;
        publication.reset();
        notify(j);
    } else if (op == "stream")
        open_stream(j);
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
    } else if (op == "error") {
        auto action = str(j, "action");
        if (action == "ask" || action == "answer")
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
