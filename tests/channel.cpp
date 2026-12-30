
#include "channel.hpp"
#include <iostream>
#include <rtc/rtc.h>

using namespace nl;
using namespace nl::win;

// Optional, two endpoints in one process. Only mapped candidates cross the
// delayed signaling fixture. No desktop, accounts, user input or relayed data.
static void mapped_link(const string& server, string_view mode) {
    // A late route appears at the answerer, or at the offerer with "-host".
    const bool reroute = mode.starts_with("--late-system");
    const bool late = reroute || mode.starts_with("--late-adapter"),
               late_host = late && mode.ends_with("-host");
    const bool vanished = late && mode.ends_with("-gone"), drop = mode == "--late-adapter-drop";
    const bool wan = mode.starts_with("--wan"), sticky = late || mode.starts_with("--sticky");
    // The STUN listener answers the checks of both system routes in round one, or
    // only of the one that is then part of the single open pair, or of neither.
    const bool mesh = mode == "--sticky-mesh" || mode == "--late-adapter-mesh";
    const bool recover = mode == "--wan-recovery";
    const bool dual_answer = mode == "--sticky-dual", no_map = mode == "--sticky-unmapped";
    const bool both = mode == "--sticky", offer_system = mode == "--sticky-mirror",
               answer_system = mode == "--sticky-one";
    // Both ends are dual-stack and one has a second adapter, which is IPv4-only in
    // "-mixed". Its pair is the only open one, or the first pair in "-retained".
    const bool mixed = mode == "--second-mixed", retained = mode == "--first-retained";
    const bool second_both = mode == "--second-both", dual_system = mode == "--dual-system";
    const bool v6extra = mode.starts_with("--v6extra-"), v6viewer = mode == "--v6extra-viewer";
    const bool alternate =
        mixed || retained || second_both || mode == "--second-host" || mode == "--second-viewer";
    // An additional pair takes the second round's spare slot, or the slot in which
    // the third round would only repeat the first round's pinned IPv6 pair.
    const int extra_slot = v6extra ? 0 : !alternate ? 2 : mixed ? 0 : 1;
    const int extra_try = alternate || v6extra ? 3 : 2;
    const auto host = server.substr(0, server.find(':'));
    check(stun_endpoint(server) && (wan ? public_stun_ip(host) : host == "127.0.0.1"),
          "expected an explicit STUN endpoint");
    IceOptions left, right;
    left.dns = right.dns = "literal";
    left.server = right.server = server;
    if (wan) {
        auto cards = network_interfaces();
        auto nic = std::find_if(cards.begin(), cards.end(), [](const auto& c) {
            return c.physical() && c.index && !c.address.empty();
        });
        check(nic != cards.end(), "missing physical IPv4");
        if (mode == "--wan-auto" || recover) {
            left.policy = right.policy = "auto";
            if (recover) {
                // Keep the host's real stack. Restrict only the viewer to IPv4,
                // so the offerer must account for the viewer's family.
                left.interfaces = {*nic};
                cards = left.interfaces;
                cards.front().ipv6.clear();
            } else
                left.interfaces = cards;
        } else {
            left.policy = nic->id;
            left.interfaces.push_back(*nic);
            left.interfaces.front().ipv6.clear();
        }
        right.interfaces = std::move(cards);
    } else if (sticky || alternate || v6extra || dual_system) {
        // One loopback alias per peer stands in for its physical adapter. The
        // unbound system route of "auto" sends from 127.0.0.1.
        left.policy = right.policy = "auto";
        left.interfaces = {{"loop", "127.0.0.2", "ethernet", "", L"Fixture", 8}};
        left.interfaces[0].index = 1;
        left.system_route = right.system_route = 1;
        right.interfaces = left.interfaces;
        right.interfaces[0].address = "127.0.0.3";
        if (dual_system) {
            left.interfaces.front().ipv6 = right.interfaces.front().ipv6 = "::1";
            left.interfaces.front().index6 = right.interfaces.front().index6 = 1;
        } else if (both || offer_system) {
            // A dual-stack offerer learns the far end is IPv4-only before
            // gathering. Its unused IPv6 bind must not crowd out a v4 slot.
            left.interfaces[0].ipv6 = "::1";
            left.interfaces[0].index6 = 1;
        } else if (dual_answer) {
            right.interfaces[0].ipv6 = "::1";
            right.interfaces[0].index6 = 1;
        } else if (v6extra) {
            // One extra IPv6-only device can rotate both physical slots
            // away from IPv4 just when coordinated checks are needed.
            right.interfaces[0].ipv6 = "::1";
            right.interfaces[0].index6 = 1;
            if (!v6viewer) {
                left.interfaces[0].ipv6 = "::1";
                left.interfaces[0].index6 = 1;
            }
            auto& side = v6viewer ? right : left;
            auto extra = side.interfaces.front();
            extra.id = "six";
            extra.address.clear();
            extra.ipv6 = "2001:db8::6";
            side.interfaces.push_back(extra);
        } else if (alternate) {
            left.interfaces[0].ipv6 = right.interfaces[0].ipv6 = "::1";
            left.interfaces[0].index6 = right.interfaces[0].index6 = 1;
            auto second = [mixed](IceOptions& opt, const char* ipv4) {
                auto card = opt.interfaces.front();
                card.id = "second";
                card.address = ipv4;
                // A second dual-stack adapter needs a distinct IPv6 bind. This
                // documentation address only fills its place in the rotation.
                card.ipv6 = mixed ? "" : "2001:db8::4";
                opt.interfaces.push_back(std::move(card));
            };
            if (mode != "--second-viewer")
                second(left, "127.0.0.4");
            if (second_both || mode == "--second-viewer")
                second(right, second_both ? "127.0.0.5" : "127.0.0.4");
        }
    } else {
        left.policy = "loop";
        left.interfaces = {{"loop", "127.0.0.1", "ethernet", "", L"Fixture", 8}};
        left.interfaces[0].index = 1;
        right = left;
    }
    const auto a = Identity::create(), b = Identity::create();
    // Mesh peers exchange no "ready" or status messages.
    const string me(16, 'a'), peer(16, 'b'), context = mesh ? "mesh/fixture/mapped" : "call/fixture/mapped";
    Cipher from_a(b, a.public_key, context, peer, me), from_b(a, b.public_key, context, me, peer);
    using Packet = std::pair<Clock::time_point, string>;
    std::deque<Packet> to_a, to_b;
    const int total = recover ? 80 : drop ? 2 : 1;
    auto payload = [&](char side, int n) {
        return "J" + std::to_string(n) + string(recover ? 24 * 1024 : 1, side);
    };
    std::atomic<int> from_left{}, from_right{};
    int physical_offers = 0, physical_answers = 0, system_offers = 0;
    auto forward = [&](std::deque<Packet>& queue, Cipher& inspect, string data) {
        check(data.starts_with("S2"), "unexpected signaling");
        auto plain = inspect.open(string_view(data).substr(2));
        check(plain && plain->starts_with('S'), "business data on signaling");
        auto j = parse(string_view(*plain).substr(1));
        if (str(j, "op") == "offer" && flag(j, "systemPair")) {
            check(dual_system && number(j, "k") == 1 && number(j, "try") == 3 &&
                      number(j, "family", 0) == 0 && !flag(j, "physical"),
                  "unexpected coordinated system pair");
            ++system_offers;
        }
        if (str(j, "op") == "offer" && flag(j, "physical")) {
            check(number(j, "k") == extra_slot && number(j, "try") == extra_try && number(j, "family") == 4,
                  "unexpected additional pair");
            ++physical_offers;
        }
        // These answers state 4 only for a pinned IPv4 socket. A repeated IPv6
        // address states 6, and the system route of a dual-stack viewer 0.
        if (alternate && str(j, "op") == "answer" && number(j, "k") == extra_slot &&
            number(j, "try") == extra_try && number(j, "family") == 4)
            ++physical_answers;
        if (str(j, "op") == "candidate") {
            if (str(j, "candidate").find(" typ srflx") == string::npos)
                return true;
            if (v6extra && number(j, "g") < 3)
                return true; // Only the last round can deliver a mapped candidate.
            // Withhold only the first physical pair. System candidates and
            // all subsequent rounds use actual mapped addresses unmodified.
            if (recover && number(j, "g") == 1 && number(j, "k") == 0)
                return true;
        }
        check(str(j, "sdp").find("a=candidate:") == string::npos, "embedded candidate");
        queue.emplace_back(Clock::now() + 160ms, std::move(data));
        return true;
    };
    Channel first(
        a, b.public_key, context, me, peer,
        [&](string data) { return forward(to_b, from_a, std::move(data)); },
        [&](string data) {
            if (data == payload('r', from_right))
                ++from_right;
        });
    Channel second(
        b, a.public_key, context, peer, me,
        [&](string data) { return forward(to_a, from_b, std::move(data)); },
        [&](string data) {
            if (data == payload('l', from_left))
                ++from_left;
        });
    auto drain = [](Channel& channel, auto& queue, auto& next) {
        if (Clock::now() < next)
            return;
        while (!queue.empty() && queue.front().first <= Clock::now()) {
            channel.receive(queue.front().second);
            queue.pop_front();
        }
        channel.tick();
        next = Clock::now() + std::chrono::milliseconds(channel.poll_ms());
    };
    first.begin(true, left);
    second.begin(false, right);
    const auto started = Clock::now(), end = started + (recover ? 100s : 78s);
    auto due = started;
    int last = 0, sent = 0;
    auto show = [](const Json& info) {
        if (!info.contains("paths") || info.at("paths").empty())
            return;
        for (const auto& r : info.at("paths")) {
            std::cout << str(info, "stage") << " round=" << number(info, "round")
                      << " path=" << number(r, "slot") << " pinned=" << flag(r, "pinned");
            for (auto key : {"mapping", "sent", "toMapped", "datagrams", "otherPort", "requests",
                             "responses", "sameExit"})
                std::cout << " " << key << "=" << number(r, key);
            std::cout << " checkFromStun=" << flag(r, "checkFromStun")
                      << " afterPeer=" << number(r, "afterPeer") << " aligned=" << flag(r, "aligned")
                      << " selected=" << flag(r, "selected") << std::endl;
        }
    };
    // After round one: two paths, and only an answered system route is marked,
    // never one that got decoys. No server reply counts as peer traffic.
    auto marked = [](const Json& info, bool answered) {
        const auto& paths = info.at("paths");
        return paths.size() == 2 && std::all_of(paths.begin(), paths.end(), [&](const Json& r) {
                   return flag(r, "checkFromStun") == (answered && !flag(r, "pinned")) &&
                          number(r, "toMapped") > 0 && number(r, "datagrams") == 0 &&
                          number(r, "requests") == 0 && number(r, "responses") == 0 &&
                          number(r, "succeeded") == 0 && !flag(r, "nominated") && !flag(r, "open") &&
                          (!flag(r, "checkFromStun") || number(r, "afterPeer") < 0);
               });
    };
    // The third attempt is live, and both old routes of this end, one of them
    // physical, have sent checks to a mapping.
    auto checking = [mesh](const Channel& channel) {
        if (channel.phase() != "checking")
            return false;
        const auto info = channel.diagnostics();
        int pinned = 0;
        for (const auto& r : info.at("paths")) {
            if (number(r, mesh ? "added" : "toMapped") <= 0)
                return false;
            pinned += flag(r, mesh ? "bound" : "pinned");
        }
        return info.at("paths").size() == 2 && pinned == 1 && number(info, "attempt") == 3;
    };
    bool added = false;
    // Independent Win32-style timer phases. A shared fast test loop masks skew.
    auto tick_a = Clock::now(), tick_b = tick_a + 37ms;
    while (Clock::now() < end && (from_left < total || from_right < total)) {
        drain(first, to_a, tick_a);
        drain(second, to_b, tick_b);
        if (late && !added &&
            (drop ? from_left == 1 && from_right == 1 : checking(first) && checking(second))) {
            // The new card goes first. Listed last, an answerer's card would get
            // the extra slot of this same round, which hides a missing budget.
            auto& changed = late_host ? left : right;
            auto card = changed.interfaces.front();
            card.id = "late";
            card.address = "127.0.0.4";
            if (reroute) {
                changed.system_route = 2;
                card.kind = "tun";
                card.index = 2;
            }
            changed.interfaces.insert(changed.interfaces.begin(), card);
            auto& endpoint = late_host ? first : second;
            endpoint.configure(changed, IceChange::network);
            if (drop) {
                check(first.direct() && second.direct() && number(first.diagnostics(), "round") == 3,
                      "a new adapter must not interrupt the working old path");
                first.interrupt();
                check(!first.direct() && !first.send("Joffline"), "stop business on link loss");
            } else {
                check(checking(endpoint), "a new adapter must not abort a pending physical check");
                if (vanished) {
                    changed.system_route = 1;
                    changed.interfaces.erase(changed.interfaces.begin());
                    endpoint.configure(changed, IceChange::network);
                    check(checking(endpoint), "the original path is still present");
                }
            }
            added = true;
            std::cout << "New route during attempt 3" << std::endl;
        }
        if (first.phase() == "retry" && last != number(first.diagnostics(), "round")) {
            last = number(first.diagnostics(), "round");
            show(first.diagnostics());
            show(second.diagnostics());
            if (sticky && !mesh && !dual_answer && !no_map && last == 1)
                check(marked(first.diagnostics(), both || offer_system) &&
                          marked(second.diagnostics(), both || answer_system),
                      "round one marks exactly the answered system routes");
            if ((alternate || dual_system) && last == 1)
                for (const Channel* side : {&first, &second}) {
                    const auto info = side->diagnostics();
                    const auto& paths = info.at("paths");
                    check(paths.size() == 3 && number(paths.at(1), "family") == 6,
                          "round one lacks the pinned IPv6 pair");
                }
        }
        if (first.phase() == "failed" && second.phase() == "failed")
            break;
        auto wake = std::min(tick_a, tick_b);
        if (sent < total && (!drop || !sent || added) && first.direct() && second.direct()) {
            if (Clock::now() >= due) {
                if (!sent && recover)
                    std::cout << "Both direct ms="
                              << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                                                       started)
                                     .count()
                              << std::endl;
                if (offer_system) {
                    check(number(first.diagnostics(), "family") == 4, "system IPv4 control required");
                    left.interfaces.front().ipv6 = "2001:db8::5";
                    first.configure(left, IceChange::network);
                    check(first.direct() && number(first.diagnostics(), "round") == 2,
                          "temporary IPv6 rotation interrupted the selected system IPv4 path");
                }
                check(first.send(payload('l', sent)) && second.send(payload('r', sent)),
                      "direct test payload");
                ++sent;
                due = Clock::now() + 80ms;
            }
            if (sent < total)
                wake = std::min(wake, due);
        }
        std::this_thread::sleep_until(wake);
    }
    show(first.diagnostics());
    show(second.diagnostics());
    std::cout << "Ordered encrypted messages: " << from_left << "/" << from_right << std::endl;
    check(!late || added, "the third attempt never checked the old mappings from both ends");
    if (vanished) {
        for (const auto* side : {&first, &second})
            check(side->phase() == "failed" && number(side->diagnostics(), "round") == 3 && !side->direct(),
                  "a vanished adapter must not renew the budget");
        check(!sent && !from_left && !from_right, "no payload on blocked routes");
        std::cout << "PASS: transient adapter, no fourth round" << std::endl;
        return;
    }
    check(from_left == total && from_right == total && first.direct() && second.direct(),
          "no two-way mapped path");
    if (sticky)
        check(physical_offers == int(!dual_answer && !no_map), "unexpected physical pair count");
    if (alternate)
        check(physical_answers == 1 && physical_offers == 1,
              "expected one additional pinned IPv4 pair at both ends");
    check(system_offers == (dual_system ? 1 : 0), "system pair count");
    for (const Channel* channel : {&first, &second}) {
        const auto stats = channel->diagnostics();
        const auto& paths = stats.at("paths");
        auto selected = std::find_if(paths.begin(), paths.end(),
                                     [](const Json& path) { return flag(path, "selected"); });
        check(selected != paths.end(), "missing selected path");
        const auto& r = *selected;
        check(flag(r, "nominated") && flag(r, "selected") && flag(r, "open") &&
                  (mesh || (number(r, "succeeded") > 0 && number(r, "toMapped") > 0)) &&
                  str(stats, "pairRemote") != "host",
              "unconfirmed mapped pair");
        if (recover) {
            check(last == 1 && number(stats, "round") == 2 && number(r, "slot") == 2 && flag(r, "pinned"),
                  "recovery control did not exercise the second round's physical pair");
        } else if (late) {
            // Neither an extra slot in round three nor a fourth attempt on the
            // old budget counts.
            check(number(stats, "round") == 4 && number(stats, "attempt") == 1 &&
                      flag(r, "bound") != reroute && (mesh || flag(r, "pinned") != reroute),
                  "expected the new route in the first attempt of a fresh budget");
        } else if (sticky) {
            const bool system = channel == &first ? offer_system : (answer_system || no_map);
            check(number(stats, "round") == 2 && last == 1 &&
                      flag(r, mesh ? "bound" : "pinned") == !system && !flag(r, "checkFromStun"),
                  "expected the only open pair in round two");
        } else if (alternate || v6extra) {
            check(last == 2 && number(stats, "round") == 3 && number(stats, "attempt") == 3 &&
                      number(r, "slot") == (retained ? 0 : extra_slot) && number(r, "family") == 4 &&
                      flag(r, "bound") && flag(r, "pinned") && flag(r, "aligned"),
                  "expected the only open pair in its own slot of round three");
        } else if (dual_system)
            check(last == 2 && number(stats, "round") == 3 && number(r, "slot") == 1 && !flag(r, "bound") &&
                      !flag(r, "pinned") && flag(r, "aligned"),
                  "the coordinated round must include both system routes");
        else if (!wan)
            check(number(stats, "round") == 3 && flag(r, "aligned"),
                  "expected a coordinated third attempt");
    }
    std::cout << "PASS: mapped-only ICE, two nominated pairs and bidirectional authenticated traffic"
              << std::endl;
}

// Model one or two physical cards plus an optional virtual adapter. Replacing
// a slot can never remove a distinct pair or the coordinated IPv4 check.
static void check_alternates() {
    std::vector<IceOptions> configs;
    for (auto a : {1, 2, 3})
        for (auto b : {0, 1, 2, 3})
            for (auto v : {0, 1, 2, 3}) {
                IceOptions options;
                options.policy = "auto";
                options.server = "127.0.0.1:3478";
                for (int families : {a, b, v}) {
                    auto n = unsigned(options.interfaces.size()) + 1;
                    Interface card;
                    card.kind = n == 3 ? "tun" : "wifi";
                    card.index = card.index6 = n;
                    if (families & 1)
                        card.address = "10.0.0." + std::to_string(n);
                    if (families & 2)
                        card.ipv6 = "2001:db8::" + std::to_string(n);
                    options.interfaces.push_back(std::move(card));
                }
                configs.push_back(options);
            }
    unsigned changed = 0, added = 0, restored = 0;
    for (const auto& a : configs)
        for (const auto& b : configs) {
            const auto x = a.alternate_ipv4(), y = b.alternate_ipv4();
            if (a.single_family() == 4 && y.missing_ipv4()) {
                const auto final = b.paths(4);
                check(final[0].family() == 6 && final[1].family() == 6 && y.path.family() == 4,
                      "a restored answer must have been missing physical IPv4");
                // The displaced pairing with the system path must remain
                // covered by another slot or by an earlier round.
                auto displaced = a.paths(4).front().bind;
                bool covered = false;
                for (unsigned round = 0; round < 3; ++round) {
                    auto offers = a.paths(2 * round);
                    auto answers = b.paths(2 * round);
                    for (unsigned k = 0; k < 3; ++k) {
                        const auto& offer = offers[k % offers.size()];
                        auto path = answer_path(answers, k, round, offer.available());
                        if ((round != 2 || k) && offer.bind == displaced && path && path->bind.empty())
                            covered = true;
                    }
                }
                check(covered, "restoring IPv4 must not lose the crossed system pair");
                ++restored;
            }
            if (!x.use_with(y.advertised()))
                continue;
            const auto first = a.paths(0, b.single_family()), last = a.paths(4, b.single_family());
            auto old = answer_path(b.paths(0), 1, 0, first.at(1).available());
            auto repeated = answer_path(b.paths(4), x.slot, 2, last.at(x.slot).available());
            check(first.at(1).family() == 6 && first.at(1).bind == last.at(x.slot).bind && old &&
                      old->family() == 6 && repeated && old->bind == repeated->bind,
                  "only a repeated physical IPv6 pair may be replaced");
            for (auto* choice : {&x, &y})
                check(choice->path.kind == "wifi" && choice->path.index && choice->path.family() == 4 &&
                          !choice->path.stun.empty(),
                      "an alternate always uses an eligible physical IPv4 source");
            ++changed;
            bool tried = false;
            for (int round = 0; round < 3; ++round) {
                const auto offers = a.paths(2 * round, b.single_family());
                const auto answers = b.paths(2 * round);
                for (unsigned k = 0; k < offers.size(); ++k) {
                    auto path = answer_path(answers, k, round, offers[k].available());
                    tried |= offers[k].bind == x.path.bind && path && path->bind == y.path.bind;
                }
            }
            added += !tried;
        }
    check(changed == 176 && added == 128 && restored == 16, "unexpected change in alternate path coverage");
}

// A path count describes the peer's available adapters. At startup it can
// arrive after the first offer, even though the answerer sent it in round 0.
// Exercise the real signaling inbox without giving ICE any remote destination.
static void check_path_scope(const IceOptions& loop) {
    const auto a = Identity::create(), b = Identity::create();
    const string me(16, 'a'), peer(16, 'b');
    for (const string base : {"call/", "mesh/"}) {
        const auto context = base + "test/current";
        Cipher live(b, a.public_key, context, peer, me);
        Cipher other(b, a.public_key, base + "test/other", peer, me);
        Channel channel(
            a, b.public_key, context, me, peer, [](string line) { return line.starts_with("S2"); },
            [](string) { throw Failure("unexpected payload"); });
        auto send = [&](const string& line) {
            channel.receive(line);
            channel.tick();
        };
        auto paths = [](Cipher& sender, int round, int count) {
            return "S2" + sender.seal("S" + Json{{"op", "paths"}, {"g", round}, {"count", count}}.dump());
        };
        auto active = [&](int round, size_t count) {
            auto state = channel.diagnostics();
            return number(state, "round") == round && state.contains("paths") &&
                   state.at("paths").size() == count && !channel.direct();
        };
        channel.begin(true, loop);
        if (base == "call/") {
            const string ready = R"(S{"op":"ready","g":0})";
            send("S2" + live.seal(ready));
            other.seal(ready); // Align the two path announcements' sequence numbers.
        } else
            channel.tick();
        check(active(1, 1), "initial path");
        const auto grow = paths(live, 0, 3);
        send(paths(other, 0, 3));
        check(active(1, 1), "another session expanded ICE");
        send(grow);
        check(active(1, 3), "late initial path count");
        const auto disable = paths(live, 1, 0);
        send(disable);
        check(channel.phase() == "disabled", "peer disabled its paths");
        send(grow);
        check(channel.phase() == "disabled", "duplicate announcement reopened ICE");
        send(paths(live, 1, 1));
        check(active(2, 1), "current peer resumed ICE");
        send(disable);
        check(active(2, 1), "duplicate announcement disabled ICE");
        for (const auto& line : {paths(live, 2, -1), paths(live, 2, 4), paths(live, 4, 3)}) {
            send(line);
            check(active(2, 1), "invalid path count or generation");
        }
    }
}

int main(int argc, char** argv) {
    check(display_ip("192.168.0.12") == "192.168.0.12" && display_ip("2001:db8::2") == "2001:db8::2",
          "numeric IP display");
    for(const auto& bad : {"10.1.1.1:999", "x.local", "0.0.0.0", "224.0.0.1", "198.18.1.1",
                            "::", "::ffff:192.168.1.1", "ff02::1", "fe80::1%1", "127.0.0.1\\n"})
        check(display_ip(bad).empty(), "invalid display address");
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    try {
        const string_view mode = argc >= 2 ? argv[1] : "";
        if (argc == 3 &&
            (mode == "--dual-system" || mode == "--crossing" || mode == "--wan" || mode == "--wan-auto" ||
             mode == "--sticky" || mode == "--sticky-one" || mode == "--sticky-mirror" ||
             mode == "--sticky-mesh" || mode == "--sticky-dual" || mode == "--sticky-unmapped" ||
             mode == "--wan-recovery" || mode == "--late-adapter" || mode == "--late-adapter-host" ||
             mode == "--late-adapter-gone" || mode == "--late-adapter-drop" ||
             mode == "--late-adapter-mesh" || mode == "--second-host" || mode == "--second-viewer" ||
             mode == "--second-mixed" || mode == "--first-retained" || mode == "--late-system" ||
             mode == "--late-system-host" || mode == "--late-system-gone" || mode == "--v6extra-host" ||
             mode == "--v6extra-viewer" || mode == "--second-both")) {
            mapped_link(argv[2], mode);
            rtcCleanup();
            WSACleanup();
            return 0;
        }
        {
            // The OS must reject a vanished interface. A bound socket may not
            // silently use the default route when IP_UNICAST_IF fails.
            rtcConfiguration config{};
            config.disableAutoNegotiation = true;
            config.bindAddress = "127.0.0.1";
            config.bindInterface = 0xffffffffu;
            int pc = rtcCreatePeerConnection(&config);
            int dc = pc < 0 ? -1 : rtcCreateDataChannel(pc, "unavailable");
            check(dc >= 0, "create path for invalid interface");
            auto error = rtcSetLocalDescription(pc, "offer");
            rtcDeleteDataChannel(dc);
            rtcDeletePeerConnection(pc);
            check(error < 0, "unavailable egress index must fail closed");
        }
        check_alternates();
        IceOptions automatic;
        automatic.policy = "auto";
        automatic.interfaces = {{"w", "192.168.10.2", "wifi", "", L"WLAN", 24},
                                {"tun", "198.18.0.1", "tun", "", L"TUN", 30},
                                {"e", "10.10.0.2", "ethernet", "", L"LAN", 24},
                                {"third", "10.11.0.2", "ethernet", "", L"LAN 2", 24}};
        automatic.server = "stun.example.com:28748";
        automatic.hint = "8.8.8.8";
        automatic.dns = "fake";
        check(stun_resolution("198.19.1.7:3478") == "fake" &&
                  stun_resolution("127.0.0.1:3478") == "literal",
              "numeric STUN diagnosis");
        automatic.interfaces.insert(automatic.interfaces.begin() + 1,
                                    {"same", "192.168.10.2", "wifi", "", L"duplicate", 24});
        auto paths = automatic.paths();
        check(paths.size() == 3 && paths[0].stun == "stun:8.8.8.8:28748" && paths[1].bind == "10.10.0.2" &&
                  paths[2].bind.empty() && paths[2].stun == "stun:8.8.8.8:28748" &&
                  automatic.paths(2)[0].bind == "10.11.0.2",
              "physical route opt-in, limit and rotation");
        check(automatic.on_lan("192.168.10.2", "192.168.10.222") &&
                  !automatic.on_lan("192.168.10.2", "192.168.11.5") &&
                  !automatic.on_lan("198.18.0.1", "198.18.0.2"),
              "LAN classification");
        automatic.policy = "system";
        check(automatic.paths().size() == 1 && automatic.paths()[0].bind.empty() &&
                  automatic.paths()[0].stun == "stun:8.8.8.8:28748",
              "system policy");
        automatic.policy = "tun";
        check(automatic.paths().size() == 1 && automatic.paths()[0].bind == "198.18.0.1" &&
                  automatic.paths()[0].stun == "stun:8.8.8.8:28748",
              "pinned virtual route");
        automatic.policy = "w";
        automatic.hint = "127.0.0.1";
        check(automatic.paths().size() == 1 && automatic.paths()[0].stun.empty(), "no synthetic STUN");
        IceOptions disabled, missing;
        disabled.policy = "missing";
        missing.policy = "unavailable";
        check(disabled.paths().empty() && missing.paths().empty(), "no implicit alternatives");
        IceOptions dual;
        dual.policy = "auto";
        dual.server = automatic.server;
        dual.hint = "8.8.8.8";
        dual.interfaces = {{"eth", "10.0.0.4", "ethernet", "", L"Test", 24, 0, "2001:db8:1::5", 64}};
        auto both = dual.paths();
        auto local_only = dual;
        local_only.server.clear();
        check(!local_only.alternate_ipv4().choices && !local_only.spare_system(),
              "an alternate IPv4 probe requires STUN");
        auto synthetic = dual;
        synthetic.server = "stun.example.com:3478";
        synthetic.dns = "fake";
        synthetic.hint.clear();
        check(!synthetic.alternate_ipv4().advertised() && synthetic.spare_system(),
              "Fake-IP DNS without a public hint keeps the system pair");
        synthetic.hint = "8.8.8.8";
        check(synthetic.spare_system(), "a late public hint keeps the same rotation");
        for (auto policy : {"system", "eth"}) {
            synthetic.policy = policy;
            check(!synthetic.spare_system(), "respect system-only and pinned policies");
        }
        check(both.size() == 3 && both[0].family() == 4 && both[1].family() == 6 && both[1].stun.empty() &&
                  both[2].family() == 0 && !both[2].stun.empty(),
              "bounded IPv4, IPv6 and system routes");
        check(dual.on_lan("2001:db8:1::5", "2001:db8:1::7") &&
                  !dual.on_lan("2001:db8:1::5", "2001:db8:2::7") &&
                  dual.interface_kind("2001:db8:1:0:0:0:0:5") == "ethernet" &&
                  global_ipv6("2001:db8:1::5") && !global_ipv6("fe80::2") && !global_ipv6("fd00::2") &&
                  !global_ipv6("::ffff:192.168.1.1") && !global_ipv6("::1"),
              "IPv6 canonical binding and prefix");
        auto refreshed = dual;
        auto saved = refreshed.interfaces;
        saved.front().index = 12;
        refreshed.interfaces = saved;
        refreshed.system_route = 12;
        auto churn = saved;
        churn[0].metric++;
        churn[0].name = L"renamed";
        churn.push_back({"tun", "198.18.0.1", "tun", "", L"TUN", 30});
        churn.push_back({"vm", "172.22.0.1", "virtual", "", L"Virtual", 16});
        std::reverse(churn.begin(), churn.end());
        check(!refreshed.refresh(churn, 12) && !refreshed.refresh(saved, 12),
              "irrelevant changes do not reset checks");
        auto rerouted = refreshed;
        check(rerouted.refresh(saved, 14) && !rerouted.gained_route(saved, 12, 4),
              "an unknown system route is not evidence of a new IPv4 path");
        rerouted.interfaces.push_back({"vpn", "10.8.0.9", "vpn"});
        auto& vpn = rerouted.interfaces.back();
        vpn.index = 14;
        check(rerouted.gained_route(saved, 12, 0) && rerouted.gained_route(saved, 12, 4) &&
                  !rerouted.gained_route(saved, 12, 6) && !refreshed.same_networks(rerouted),
              "the new system route must be usable by the peer");
        auto original = rerouted.interfaces;
        vpn.index = rerouted.system_route = 15;
        check(!rerouted.gained_route(original, 14, 4), "a recreated tunnel can still be the same route");
        vpn.address.clear();
        check(!rerouted.gained_route(saved, 12, 4), "missing route address");
        vpn.address = "10.8.0.10";
        check(rerouted.gained_route(original, 14, 4), "an existing tunnel gained another address");
        rerouted.policy = "eth";
        check(!rerouted.gained_route(saved, 12, 4), "a pinned card ignores new system routes");
        auto extra = refreshed;
        extra.interfaces = churn;
        check(!extra.gained_source(refreshed.interfaces, 0),
              "rename, metric and virtual changes do not renew ICE");
        extra.interfaces = saved;
        extra.interfaces[0].ipv6 = "2001:db8:1::6";
        check(!extra.gained_source(refreshed.interfaces, 0) && refreshed.same_networks(extra),
              "temporary IPv6 change is not a new path");
        auto changed = extra;
        changed.interfaces[0].address = "10.0.0.5";
        check(!refreshed.same_networks(changed), "IPv4 address rotation remains significant");
        changed = extra;
        changed.interfaces[0].ipv6.clear();
        check(!refreshed.same_networks(changed), "IPv6 loss remains significant");
        changed = extra;
        changed.hint.clear();
        check(!refreshed.same_networks(changed), "a changed STUN hint remains significant");
        extra.interfaces[0].gateway = "10.0.0.1";
        auto moved = refreshed;
        check(!refreshed.same_networks(extra) && moved.refresh(extra.interfaces, 12) &&
                  moved.gained_source(refreshed.interfaces, 4) && !moved.refresh(extra.interfaces, 12),
              "a new gateway with the same local address is noticed once");
        auto additional = refreshed;
        additional.interfaces.push_back({"new", "10.0.1.2", "wifi", "", L"Test", 24});
        check(additional.gained_source(refreshed.interfaces, 4) &&
                  !additional.gained_source(refreshed.interfaces, 6) &&
                  !refreshed.gained_source(additional.interfaces, 4),
              "only a new, compatible adapter can renew a pending check");
        additional.policy = "eth";
        check(!additional.gained_source(refreshed.interfaces, 4),
              "an unselected adapter cannot renew pinned ICE");
        refreshed.policy = "eth";
        check(!refreshed.refresh(churn, 12), "a pinned path ignores other routes");
        saved[0].address = "10.0.0.8";
        check(refreshed.refresh(saved, 12) && refreshed.refresh({}, 12) && refreshed.refresh(saved, 12),
              "pinned address changed, removed and restored");
        check(dual.single_family() == 0, "dual-stack default");
        auto v4only = dual;
        v4only.interfaces.front().ipv6.clear();
        check(v4only.single_family() == 4, "IPv4-only system route");
        check(dual.gained_source(v4only.interfaces, 0) && !dual.gained_source(v4only.interfaces, 4),
              "a newly available family must be usable by the peer");
        auto v6only = dual;
        v6only.interfaces.front().address.clear();
        check(v6only.single_family() == 6, "IPv6-only system route");
        for (unsigned round = 0; round < 3; ++round) {
            auto route = answer_path(both, 1, round, v4only.single_family());
            check(route && route->family() != 6, "unbound IPv4-only offer skips IPv6-only answer");
        }
        check(!answer_path(v4only.paths(), 1, 0, 6) && !answer_path(v6only.paths(), 0, 0, 4) &&
                  dual.paths(0, 4).size() == 2 && dual.paths(0, 6).size() == 2,
              "skip incompatible single-stack offers and answers");
        dual.policy = "eth";
        check(dual.paths().size() == 2 && !answer_path({both[0]}, 0, 0, 6) &&
                  !answer_path({both[1]}, 0, 0, 4) && !answer_path(both, 0, 0, 5),
              "no cross-family pinned path");
        for (auto offers : {std::vector<IcePath>{both[0]}, std::vector<IcePath>{both[1], both[0]}, both,
                            std::vector<IcePath>{both[2], both[0], both[1]}}) {
            for (auto answers : {std::vector<IcePath>{both[0]}, std::vector<IcePath>{both[1]},
                                 std::vector<IcePath>{both[0], both[1]}, both}) {
                for (unsigned i = 0; i < offers.size(); ++i) {
                    std::set<string> possible, covered;
                    for (auto& answer : answers)
                        if (answer.accepts(offers[i].family()))
                            possible.insert(answer.bind);
                    for (int attempt = 0; attempt < 3; ++attempt)
                        if (auto found = answer_path(answers, i, attempt, offers[i].family()))
                            covered.insert(found->bind);
                    check(covered == possible, "each compatible bind pair within three rounds");
                }
            }
        }
        // Test-only P-256 fixture generated using Python cryptography. AES-GCM IV is
        // uint96be(1), context "test", ids b... -> a... as documented in secure.cpp.
        auto fixture =
            Identity::restore("45434b3220000000bd4f269cd2a45df25bf657c24c7dbff69ddcf4f615966f155560ee4c8273"
                              "76e3e9641f5c85cf98cdb6dd864a6f128f28a2bd9f1c7e28d3fdd7a0cba1fac399f0d0198e92"
                              "0a4953c7c1dac721885aa7aae39f1d9301104a503eba624c9eb56485");
        Cipher interop(fixture,
                       "04eaa24cd00c75b564d9b5687159948e32daa2acd96a2502fd56019e133f7d647ae4f26e83045f79c89"
                       "05b87863bd503fb3d07c48a9fdce3298343ad0ae368c266",
                       "test", string(16, 'a'), string(16, 'b'));
        const char message[] =
            "\x00\x00\x00\x00\x00\x00\x00\x01\x72\x6d\x5b\x55\x6f\x1e\x56\xed\x6a\xdc\x3b\x25\xb2\x5a\xe9"
            "\x6b\x58\x07\xc4\x9e\x10\xe1\xcb\xf2\xb1\x12\x14\x2f\xbe\xce\x6f\x2f\x3c";
        check(interop.open(string_view(message, sizeof(message) - 1)) == R"(J{"kind":"hello"})",
              "WebCrypto interop");
        auto a = Identity::create(), b = Identity::create();
        string alice(16, 'a'), bob(16, 'b'), context = "call/1234/test/salt";
        std::deque<string> left, right;
        std::atomic<int> received{};
        string payload = "F" + string(460000, 'x');
        string reply = "J{\"kind\":\"test\"}";
        int discarded = 0;
        auto busy = [&](string data) {
            check(data.starts_with("S2"), "status stays encrypted");
            ++discarded;
            return false;
        };
        Channel one(
            a, b.public_key, context, alice, bob,
            [&](string data) {
                right.push_back(std::move(data));
                return true;
            },
            [&](string data) {
                if (data == reply)
                    received++;
            },
            busy);
        Channel two(
            b, a.public_key, context, bob, alice,
            [&](string data) {
                left.push_back(std::move(data));
                return true;
            },
            [&](string data) {
                if (data == payload)
                    received++;
            },
            busy);
        check(!one.send(payload) && !one.tell({{"kind", "hello"}}) && right.empty(),
              "no application data during setup");
        {
            auto test = context + "/isolation";
            Cipher sender(a, b.public_key, test, alice, bob);
            Channel receiver(
                b, a.public_key, test, bob, alice, [](string) { return false; },
                [&](string) { ++received; });
            receiver.receive("S2" + sender.seal(reply));
            receiver.receive("S2" + sender.seal("I" + string(512, 'x')));
            check(received == 0, "authenticated data disguised as signaling");
        }
        one.begin(true, disabled);
        two.begin(false, missing);
        auto pump = [&] {
            one.tick();
            two.tick();
            while (!left.empty()) {
                one.receive(left.front());
                left.pop_front();
            }
            while (!right.empty()) {
                two.receive(right.front());
                right.pop_front();
            }
            std::this_thread::sleep_for(20ms);
        };
        auto wait_paths = [&](bool active) {
            auto until = Clock::now() + 12s;
            do {
                pump();
                if (active ? (one.direct() && two.direct())
                           : (one.phase() == "disabled" && two.phase() == "disabled" && !one.direct() &&
                              !two.direct()))
                    return;
            } while (Clock::now() < until);
            throw Failure("dynamic route policy");
        };
        wait_paths(false);
        check(number(one.diagnostics(), "round") == 0 && number(two.diagnostics(), "round") == 0,
              "no attempts before a permitted adapter is available");
        IceOptions test4, test6;
        test4.policy = test6.policy = "loopback";
        test4.interfaces = {{"loopback", "127.0.0.1", "ethernet", "", L"Fixture", 8}};
        test6.interfaces = {{"loopback", "", "ethernet", "", L"Fixture", 0, 0, "::1", 128}};
        test4.interfaces[0].index = test4.interfaces[0].index6 = test6.interfaces[0].index6 =
            1; // Windows loopback
        check_path_scope(test4);
        for (int family : {4, 6}) {
            auto host = test4;
            if (family == 6)
                host.interfaces[0].ipv6 = "::1";
            one.configure(host, IceChange::restart);
            two.configure(family == 4 ? test4 : test6, IceChange::restart);
            wait_paths(true);
            for (auto stats : {one.diagnostics(), two.diagnostics()}) {
                check(number(stats, "family") == family && stats.dump().find("127.0.0.1") == string::npos &&
                          stats.dump().find("::1") == string::npos,
                      "selected family, redacted diagnostics");
                bool selected = false;
                for (const auto& route : stats.at("paths")) {
                    if (!flag(route, "selected"))
                        continue;
                    selected = true;
                    check(number(route, "ice") == RTC_ICE_COMPLETED && flag(route, "bound") &&
                              flag(route, "pinned") && number(route, "socketMatch") == 1 &&
                              number(route, "sent") == number(route, "checks") &&
                              number(route, "datagrams") > 0 && number(route, "firstMs") >= 0 &&
                              number(route, "lastMs") >= number(route, "firstMs") &&
                              number(route, "family") == family &&
                              number(route, family == 4 ? "local4" : "local6") > 0 &&
                              number(route, family == 4 ? "remote4" : "remote6") > 0 &&
                              number(route, "checks") > 0 && number(route, "requests") > 0 &&
                              number(route, "responses") > 0 && number(route, "succeeded") > 0,
                          "verified bidirectional native checks");
                }
                check(selected, "selected bound route");
            }
            auto round_before_change = number(one.diagnostics(), "round");
            auto updated = host;
            updated.interfaces[0].name = L"Other";
            if (family == 4)
                updated.interfaces[0].ipv6 = "2001:db8::3";
            else
                updated.interfaces[0].address.clear();
            one.configure(updated, IceChange::network);
            pump();
            check(one.direct() && two.direct() && number(one.diagnostics(), "round") == round_before_change,
                  "changing the other family does not interrupt a selected socket");
            if (family == 4) {
                auto dual_stack = test4;
                dual_stack.interfaces[0].ipv6 = "::1";
                Cipher inspect(a, b.public_key, context, alice, bob);
                auto update = [&](const IceOptions& settings, int count, int family) {
                    two.configure(settings, IceChange::network);
                    check(left.size() == 1 && left.front().starts_with("S2"), "notify path availability");
                    auto clear = inspect.open(string_view(left.front()).substr(2));
                    check(clear && clear->starts_with('S'), "authenticated path update");
                    auto event = parse(string_view(*clear).substr(1));
                    check(str(event, "op") == "paths" && number(event, "count") == count &&
                              number(event, "family") == family,
                          "capability change for next round");
                    pump();
                    check(one.direct() && two.direct() &&
                              number(one.diagnostics(), "round") == round_before_change,
                          "capability update preserves selected path");
                };
                update(dual_stack, 2, 0);
                dual_stack.interfaces[0].name = L"Renamed";
                two.configure(dual_stack, IceChange::network);
                check(left.empty(), "no repeated capability update");
                update(test4, 1, 4);
            }
            check(one.send(payload) && two.send(reply), "bound traffic");
            auto before = Clock::now() + 4s;
            while (received < 2 && Clock::now() < before)
                pump();
            check(received == 2, "both bound endpoints received data");
            check(discarded > 0, "connected despite a full reporting queue");
            received = 0;
            std::cout << "PASS: bound IPv" << family
                      << " selected on both peers, authenticated checks and data\n";
            one.configure(missing, IceChange::restart);
            two.configure(disabled, IceChange::restart);
            wait_paths(false);
        }
        if (argc == 2 && string_view(argv[1]) == "--self") {
            // Both endpoints use this machine's own local IPv4 address. No
            // remote STUN, default route, DNS or firewall changes required.
            auto cards = network_interfaces();
            auto it = std::find_if(cards.begin(), cards.end(), [](const auto& card) {
                return card.physical() && card.index && !card.address.empty();
            });
            check(it != cards.end(), "local hardware IPv4 required");
            IceOptions hardware;
            hardware.policy = it->id;
            hardware.interfaces.push_back(*it);
            hardware.interfaces[0].ipv6.clear();
            one.configure(hardware, IceChange::restart);
            two.configure(hardware, IceChange::restart);
            wait_paths(true);
            for (auto info : {one.diagnostics(), two.diagnostics()}) {
                const auto& path = info.at("paths").at(0);
                check(flag(path, "pinned") && flag(path, "bound") && flag(path, "nearby") &&
                          flag(path, "nominated") && flag(path, "selected") && flag(path, "open") &&
                          number(path, "socketMatch") == 1 && number(path, "sent") > 0 &&
                          number(path, "datagrams") > 0 && number(path, "succeeded") > 0 &&
                          info.dump().find(it->address) == string::npos,
                      "adapter / port / authenticated checks on a local hardware address");
            }
            check(one.send(payload) && two.send(reply), "local adapter data");
            auto until = Clock::now() + 5s;
            while (received < 2 && Clock::now() < until)
                pump();
            check(received == 2, "local adapter data received");
            received = 0;
            std::cout << "PASS: both peers on the same local " << it->kind
                      << " IPv4 address, verified egress index, nominated, data both ways\n";
            one.configure(missing, IceChange::restart);
            two.configure(disabled, IceChange::restart);
            wait_paths(false);
        }
        auto paused_round = number(one.diagnostics(), "round");
        one.configure({}, IceChange::restart);
        for (int i = 0; i < 5; ++i)
            pump();
        check(!one.direct() && !two.direct() && number(one.diagnostics(), "round") == paused_round,
              "unavailable pinned interface fails closed");
        two.configure({}, IceChange::restart);
        wait_paths(true);
        int round = number(one.diagnostics(), "round");
        two.configure(disabled, IceChange::restart);
        wait_paths(false);
        two.configure({}, IceChange::restart);
        wait_paths(true);
        check(number(one.diagnostics(), "round") > round, "new credentials on restart");
        one.configure(missing, IceChange::restart);
        wait_paths(false);
        check(str(one.diagnostics(), "reason") == "interface", "pinned adapter lost");
        one.configure({}, IceChange::restart);
        auto until = Clock::now() + 12s;
        while (Clock::now() < until && (!one.direct() || !two.direct()))
            pump();
        check(one.direct() && two.direct(), "WebRTC candidate negotiation");
        for (auto stats : {one.diagnostics(), two.diagnostics()}) {
            check(!str(stats, "pairLocal").empty() && !str(stats, "pairRemote").empty() &&
                      flag(stats.at("paths")[0], "open") && flag(stats.at("paths")[0], "nominated"),
                  "confirmed candidate pair");
        }
        pump();
        check(!one.peer_info().empty() && !two.peer_info().empty() && !one.peer_info().contains("info") &&
                  !two.peer_info().contains("info"),
              "bounded status in both directions");
        check(one.send(payload) && two.send(reply) && left.empty() && right.empty(),
              "direct bypasses relay");
        until = Clock::now() + 6s;
        while (Clock::now() < until && received != 2)
            pump();
        check(received == 2, "direct reassembly");
        // Stop the host UI longer than the listener's silence timeout.
        // Both data-channel callbacks can still prove a round trip.
        const int live_round = number(two.diagnostics(), "round");
        until = Clock::now() + 10s;
        while (Clock::now() < until) {
            two.tick();
            check(two.direct(), "host UI delay retired a responsive data channel");
            std::this_thread::sleep_for(20ms);
        }
        check(number(two.diagnostics(), "rtt") >= 0, "listener never verified the silent path");
        check(one.send(payload) && two.send(reply), "traffic after a delayed heartbeat");
        until = Clock::now() + 2s;
        while (Clock::now() < until && received != 4)
            pump();
        check(received == 4 && one.direct() && two.direct() &&
                  number(two.diagnostics(), "round") == live_round,
              "transient delay must not replace the active path");
        std::cout << "PASS: delayed UI heartbeat preserved the same path and bidirectional traffic\n";
        // A pause on a previously live path must show the current failure
        // and only historical selection, even before another status arrives.
        one.interrupt();
        until = Clock::now() + 2s;
        // The data channel close callback can arrive before the ordered
        // pause signal. Drain that signal before checking its cause.
        while (str(two.diagnostics(), "reason") != "stalled" && Clock::now() < until)
            pump();
        auto paused = two.diagnostics();
        std::cout << "pause stage=" << str(paused, "stage") << " from=" << str(paused, "lastStage")
                  << " reason=" << str(paused, "reason") << std::endl;
        check(!two.direct() && str(paused, "stage") == "retry" && str(paused, "reason") == "stalled" &&
                  str(paused, "lastStage") == "direct" && str(paused, "interruption") == "stalled" &&
                  !paused.contains("pairRemote"),
              "viewer must report the active pause");
        for (const auto& path : paused.at("paths"))
            check(!flag(path, "selected"), "a retired path is not selected");
        wait_paths(true);
        check(str(one.diagnostics(), "reason").empty() && str(two.diagnostics(), "lastStage").empty(),
              "a recovered channel must not report a stale failure");
        check(str(one.diagnostics(), "interruption") == "stalled" &&
                  str(two.diagnostics(), "interruption") == "stalled",
              "retain the direct interruption separately from later negotiation failures");
        check(one.active_round() > live_round &&
                  one.send_video("Vold", live_round) == Channel::Delivery::lost &&
                  !one.tell({{"kind", "display"}}, live_round),
              "discard a late video and display from the retired round");
        one.interrupt(live_round);
        check(one.direct() && one.send(payload) && two.send(reply), "ignore a stale ACK timeout");
        until = Clock::now() + 2s;
        while (Clock::now() < until && received != 6)
            pump();
        check(received == 6 && one.active_round() == two.active_round(), "new path after stale worker");
        two.stop();
        until = Clock::now() + 9s;
        while (Clock::now() < until && one.direct())
            pump();
        auto signals = right.size();
        check(!one.direct() && !one.send(payload) && !one.send(reply) && right.size() == signals,
              "no application data on loss");
        one.stop();
        check(!one.send(payload), "stop");
        std::cout << "PASS: signaling isolation, selected pairs, direct frames and fail-closed loss\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    rtcCleanup();
    WSACleanup();
}
