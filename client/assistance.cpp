#include "runtime.hpp"
#include <ctime>

namespace nl::win {
void Runtime::update_assist() {
    assist.code = station.code;
    assist.password = !station.password_key.empty();
    assist.until = station.expires;
    assist.days = station.days;
}

void Runtime::load_station() {
    ++password_ticket;
    station = {};
    assist = {};
    if (station.load(profile.address, false))
        update_assist();
    if (profile.listening)
        assist.link = guest::Link::connecting;
}

bool Runtime::station_ready() {
    if (profile.address.empty())
        return false;
    if (station.address != profile.address && !station.load(profile.address, true))
        return false;
    update_assist();
    return hex_id(station.secret, 64);
}

// Availability belongs to the authenticated signaling connection, not
// to a particular call. Re-announce it on every reconnect, even when the
// call is still recovering or the viewer is connected to a second server.
bool Runtime::register_station() {
    if (!signed_in() || !profile.allow || !online() || !station_ready() ||
        !tell({{"op", "assist"}, {"enabled", true}, {"station", station.secret}}))
        return false;
    assist.link = guest::Link::connecting;
    return true;
}

bool Runtime::guest_listen(bool on, const string& server) {
    if (visit || call != CallState::idle || status == Status::signing_in || assist.saving)
        return false;
    if (!on) {
        if (profile.anonymous) {
            if (link)
                link->stop();
            release();
            const bool saved = profile.forget();
            load_station();
            if (!saved)
                return false;
        } else if (signed_in()) {
            profile.listening = false;
            if (online())
                tell({{"op", "assist"}, {"enabled", false}});
            assist.link = guest::Link::off;
            if (!profile.save())
                return false;
        }
        notify({{"op", "assist"}});
        return true;
    }
    if (signed_in()) {
        if (!register_station())
            return false;
        profile.listening = true;
        persist();
        return true;
    }
    if (profile.anonymous)
        return false;
    try {
        const auto target = Endpoint::from(server.empty() ? profile.address : server);
        Profile host_profile;
        host_profile.address = target.url;
        host_profile.identity = Identity::create();
        host_profile.listening = host_profile.anonymous = true;
        AssistanceStation owner;
        if (!owner.load(target.url, true) || !host_profile.save())
            return false;
        profile = std::move(host_profile);
        station = std::move(owner);
        assist = {};
        update_assist();
        assist.link = guest::Link::connecting;
        connect();
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void Runtime::assist_info(const Json& j) {
    auto code = str(j, "code");
    if (code.empty() || !profile.listening) {
        assist.link = guest::Link::off;
        if (str(j, "reason") == "replaced") {
            profile.listening = false;
            persist();
        }
        return;
    }
    if (!assistance_code(code) || !station_ready()) {
        assist.link = guest::Link::failed;
        assist.error = "identity";
        return;
    }
    if (code != station.code) {
        // A replacement server database may not recognize the old mapping.
        // Never carry unattended access over to an unexpected device code.
        const bool replaced = !station.code.empty();
        ++password_ticket;
        assist.saving = false;
        station.code = code;
        station.salt.clear();
        wipe_string(station.password_key);
        station.issued = station.expires = 0;
        if (!station.save())
            error("save");
        if (replaced)
            error("station_changed");
    }
    assist.link = guest::Link::online;
    assist.error.clear();
    update_assist();
}

bool Runtime::guest_forget() {
    if (!station_ready() || (host && !admission.password))
        return false;
    ++password_ticket;
    assist.saving = false;
    station.salt.clear();
    wipe_string(station.password_key);
    station.issued = station.expires = 0;
    const auto saved = station.save();
    update_assist();
    if (as_host && admission.password)
        end();
    if (!saved)
        error("password_storage");
    return saved;
}

bool Runtime::guest_password(const string& text, int days) {
    if (!station_ready() || !assistance_code(station.code) || call != CallState::idle || assist.saving ||
        std::find(guest::lifetimes.begin(), guest::lifetimes.end(), days) == guest::lifetimes.end())
        return false;
    if (text.empty() ? !station.active(std::time(nullptr)) : !guest::password_ok(wide(text)))
        return false;
    assist.saving = true;
    const auto ticket = ++password_ticket;
    tasks.start([this, ticket, days, password = text, code = station.code]() mutable {
        string salt, key;
        const bool extend = password.empty();
        if (!extend) {
            try {
                salt = utf8(random_name());
                key = password_key(password, code, salt);
            } catch (const std::exception&) {
            }
            wipe_string(password);
        }
        post([this, ticket, days, extend, key = std::move(key), salt, code]() mutable {
            if (ticket != password_ticket)
                return;
            assist.saving = false;
            bool saved = false;
            if (call == CallState::idle && code == station.code &&
                (extend ? station.active(std::time(nullptr)) : hex_id(key, 64))) {
                auto next = station;
                if (!extend) {
                    next.salt = salt;
                    next.password_key = std::move(key);
                }
                next.issued = std::time(nullptr);
                next.expires = guest::expiry(next.issued, days);
                next.days = days;
                if (next.save()) {
                    saved = true;
                    station = std::move(next);
                    password_failures.clear();
                    update_assist();
                }
            }
            wipe_string(key);
            notify({{"op", "password_saved"}, {"ok", saved}});
        });
    });
    return true;
}

void Runtime::reset_admission() {
    ++proof_ticket;
    wipe_string(admission.text);
    wipe_string(admission.key);
    admission = {};
}

bool Runtime::guest_connect(const guest::Target& target) {
    if (call != CallState::idle || visit || status == Status::signing_in ||
        !assistance_code(target.code) || !route_choice(target.route) ||
        (!target.password.empty() && !guest::password_ok(wide(target.password))))
        return false;
    string url;
    try {
        url = Endpoint::from(target.server).url;
    } catch (const std::exception&) {
        return false;
    }
    reset_admission();
    admission.code = target.code;
    admission.mode = target.route;
    admission.text = target.password;
    admission.password = !admission.text.empty();
    if (signed_in() && online() && profile.address == url)
        ask({}, target.code);
    else
        ask_cross(url, target.code, target.route);
    if (call != CallState::idle)
        return true;
    reset_admission();
    return false;
}

void Runtime::deny_password(const string& reason) {
    tell({{"op", "answer"}, {"sid", sid}, {"accept", false}, {"reason", reason}});
    clear_call();
}

void Runtime::host_challenge(const Json& invite) {
    call = CallState::proving;
    admission.password = true;
    call_timeout = Clock::now() + 20s;
    if (!profile.allow || !profile.listening || !desktop_status().empty() ||
        !station.active(std::time(nullptr)) || !hex_id(str(invite, "nonce"), 32))
        return deny_password();
    const auto now = Clock::now();
    while (!password_failures.empty() && now - password_failures.front() >= 15min)
        password_failures.pop_front();
    if (password_failures.size() >= 10)
        return deny_password("throttled");
    local_nonce = utf8(random_name());
    admission.proof = {sid, station.code, station.salt, peer_id, profile.id, str(invite, "nonce"),
                       local_nonce, peer_key, profile.identity.public_key};
    if (!tell({{"op", "challenge"}, {"sid", sid}, {"nonce", local_nonce}, {"salt", station.salt}}))
        clear_call();
}

void Runtime::verify_admission(const Json& j) {
    if (as_host) {
        if (call != CallState::proving || str(j, "op") != "prove")
            return;
        const auto& e = admission.proof;
        if (!online() || !profile.allow || !profile.listening || !desktop_status().empty() ||
            !station.active(std::time(nullptr)) || station.salt != e.salt || station.code != e.code)
            return deny_password();
        try {
            password_failures.push_back(Clock::now());
            if (!verify_proof(profile.identity, e, station.password_key, true, str(j, "proof")))
                return deny_password();
            auto proof = seal_proof(profile.identity, e, station.password_key, true);
            password_failures.pop_back();
            controlling = true;
            call = CallState::accepting;
            if (!tell({{"op", "answer"}, {"sid", sid}, {"accept", true}, {"control", true},
                       {"filesOnly", false}, {"nonce", local_nonce}, {"proof", proof}}))
                clear_call();
        } catch (const std::exception&) {
            deny_password();
        }
        return;
    }
    // One challenge per fresh viewer nonce. Late KDF work is invalidated on
    // cancellation, disconnect, or a subsequent attempt.
    if (call != CallState::waiting || str(j, "op") != "challenge" || admission.challenged)
        return;
    const auto salt = str(j, "salt"), nonce = str(j, "nonce");
    if (!hex_id(nonce, 32) || !hex_id(salt, 32) || admission.text.empty()) {
        end();
        error("identity");
        return;
    }
    admission.challenged = true;
    const auto& identity = visit ? visit->identity : profile.identity;
    admission.proof = {sid, admission.code, salt, visit ? visit->id : profile.id, peer_id, local_nonce,
                       nonce, identity.public_key, peer_key};
    tasks.start([this, ticket = ++proof_ticket, e = admission.proof, identity,
                 password = std::exchange(admission.text, {})]() mutable {
        string key, proof;
        try {
            key = password_key(password, e.code, e.salt);
            proof = seal_proof(identity, e, key, false);
        } catch (const std::exception&) {
        }
        wipe_string(password);
        post([this, ticket, key = std::move(key), proof = std::move(proof)]() mutable {
            if (proof_ticket != ticket || call != CallState::waiting || !admission.password) {
                wipe_string(key);
                return;
            }
            admission.key = std::move(key);
            const auto session = visit ? visit->session : link;
            if (proof.empty() || !session || !session->tell({{"op", "prove"}, {"sid", sid}, {"proof", proof}})) {
                end();
                error("control_password");
            }
        });
    });
}

IceOptions Runtime::call_options() const {
    auto options = ice;
    if (!admission.mode.empty() && !as_host)
        options.route = admission.mode;
    if (visit) {
        options.route = visit->route;
        options.relay_allowed = visit->relay_allowed;
        if (profile.stun_server.empty()) {
            options.server = visit->stun;
            options.hint = visit->hint;
            options.dns = options.server.empty() ? "off" : "pending";
        }
    }
    return options;
}

void Runtime::ask_cross(const string& target, const string& code, const string& mode) {
    if (visit || call != CallState::idle || !assistance_code(code) || status == Status::signing_in)
        return;
    auto guest = std::make_shared<Visit>();
    try {
        guest->endpoint = Endpoint::from(target);
        guest->identity = Identity::create();
        guest->route = route_choice(mode) ? mode : profile.route;
        local_nonce = utf8(random_name());
    } catch (const std::exception& e) {
        error(e.what());
        return;
    }
    if (!signed_in()) {
        ice.refresh_local();
        ice.policy = profile.ice_policy;
        ice.smart = profile.paired_udp && ice.policy != "system";
    }
    visit = guest;
    temporary = true;
    files_only = as_host = false;
    call = CallState::requesting;
    call_timeout = Clock::now() + 45s;
    record(L"发起访客协助");
    notify({{"op", "waiting"}});
    tasks.start([this, guest, code, nonce = local_nonce, password = admission.password] {
        Com com;
        string failure = "disconnect";
        try {
            guest->session->visit(guest->endpoint, code, guest->identity.public_key, nonce, password,
                                  [this, guest](Message message) {
                const auto weight = message.data.size();
                check(!quitting && weight <= max_text, "disconnect");
                if (message.binary)
                    check(signal_packet(message.data) && message.data.starts_with('R'), "server");
                check(post([this, guest, message = std::move(message)] {
                    if (visit != guest)
                        return;
                    try {
                        if (message.binary) {
                            if (message.data.compare(1, sid_size, sid) == 0) {
                                if (auto channel = remote.load())
                                    channel->receive(string_view(message.data).substr(1 + sid_size));
                                if (wake)
                                    wake();
                            }
                        } else
                            visit_event(parse(message.data));
                    } catch (const std::exception&) {
                        clear_call();
                        error("server");
                    }
                }, weight), "disconnect");
            });
        } catch (const std::exception& e) {
            failure = e.what();
        }
        post([this, guest, failure] {
            if (visit == guest) {
                clear_call();
                error(failure);
            }
        });
    });
}

void Runtime::visit_event(const Json& j) {
    // The destination may be unrelated to the signed-in account. Never
    // dispatch its commands as account, device or hosting operations.
    const auto op = str(j, "op");
    if (op == "welcome") {
        check(visit->id.empty() && hex_id(str(j, "id")) && flag(j, "guest"), "identity");
        visit->id = str(j, "id");
        visit->relay_allowed = flag(j, "relayAllowed");
        if (visit->route == "relay" && !visit->relay_allowed) {
            clear_call();
            error("relay_off");
            return;
        }
        const auto stun = str(j, "stunServer"), hint = str(j, "stunAddress");
        if (stun_endpoint(stun))
            visit->stun = stun;
        if (public_stun_ip(hint))
            visit->hint = hint;
    } else if (op == "relay_policy") {
        visit->relay_allowed = flag(j, "enabled");
        if (auto channel = remote.load())
            channel->set_route(visit->route, visit->relay_allowed);
    } else if (op == "relay" && str(j, "sid") == sid && visit->relay_allowed) {
        if (auto channel = remote.load())
            channel->relay_ticket(j, visit->identity, visit->endpoint.url, tasks);
    } else if (op == "waiting" || op == "start") {
        check(!visit->id.empty() && flag(j, "temporary") && !flag(j, "filesOnly") &&
                  str(j, "user") == "@remote" && (op != "start" || str(j, "role") == "viewer"),
              "identity");
        remote_event(j);
    } else if (op == "ended" || op == "challenge") {
        remote_event(j);
    } else if (op == "error") {
        clear_call();
        error(str(j, "code"));
    } else
        check(op == "pong", "server");
}
} // namespace nl::win
