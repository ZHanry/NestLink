"""Two local ICE peers behind simulated, port-restricted UDP mappings.

Only the loopback interface is used. The fixture learns endpoints exclusively
from Binding requests and never forwards to an address from a packet body.
"""
import contextlib
from collections import deque
import time
import select
import socket
import struct
import threading
from types import SimpleNamespace


@contextlib.contextmanager
def translated_ports(changed=0, delay=0, noise=False, crossing=False, pair=None, echo=(),
                     first_sockets=4, no_map=False, remap_role=None, strict=False, limit=16, initial_pair=None):
    # `remap_role` names the one peer whose every socket has another port towards
    # its peer than towards STUN: True is ICE-CONTROLLING (the host), False is
    # ICE-CONTROLLED (the viewer). Unlike `changed`, STUN order does not matter.
    # With `strict` a mapping accepts only the exact ports its owner has sent to.
    # Otherwise anything from a peer that its owner has sent to is accepted.
    # `pair` is the only route open from round two on, as the source addresses of
    # the offerer and the answerer. 127.0.0.1 is the system route of either peer.
    # Nothing passes in round one. There the STUN listener answers the checks of
    # the system routes in `echo` (True is the offerer's, False the answerer's).
    # `limit` caps the translator's sockets. Those of earlier rounds still count.
    allowed = {"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"} if pair else {"127.0.0.1"}

    def binding(packet):
        return len(packet) >= 20 and packet[:2] == b"\x00\x01" and packet[4:8] == b"\x21\x12\xa4\x42"

    def controlling(packet):
        # The role a check states itself: True for ICE-CONTROLLING (the offerer),
        # False for ICE-CONTROLLED, None if this is not a check between peers.
        if binding(packet):
            at, end = 20, min(len(packet), 20 + int.from_bytes(packet[2:4], "big"))
            while at + 4 <= end:
                kind, size = struct.unpack_from("!HH", packet, at)
                if kind in (0x8029, 0x802a) and size == 8:
                    return kind == 0x802a
                at += 4 + (size + 3) // 4 * 4
        return None

    with contextlib.ExitStack() as stack:
        def listen():
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", 0))
            return sock

        stun = listen()
        if noise:
            other = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            other.bind(("127.0.0.2", 0))
        result = SimpleNamespace(port=stun.getsockname()[1], count=0, forwarded=0, blocked=0,
                                 expire=threading.Event(), block_peers=threading.Event())
        inside, outside, attempted, expired = {}, {}, set(), set()
        # The first N mappings use a different source port when sending to
        # another peer. Their STUN-facing sockets cannot accept peer traffic.
        server_only, outgoing = set(), {}
        # Optional timing stressor. If the first packet would arrive before
        # the far end sent anything, treat that pair as unusable until both
        # replace their sockets. This models a collision, not ordinary NAT.
        first_check = {}
        result.skew_ms = []
        # Sockets from round one, and the role each socket stated in its first check.
        early, roles = set(), {}
        result.echoed, result.decoys = set(), set()
        # Pairs checked after round one (offerer first), and directions that passed.
        result.tried, result.links = set(), set()
        # Evidence by socket, as (sender, peer): attempted, forwarded, and those
        # where the peer had contacted the sender but never the port it sent from.
        result.attempted, result.passed, result.address_only = attempted, set(), set()
        result.roles, result.role_changes, result.unlearned = roles, 0, 0
        contacted = set()  # (sender, exact mapped socket it sent to)
        stop = threading.Event()

        def translate():
            due = deque()

            def deliver(sock, packet, peer):
                if delay:
                    # A STUN request and reply both traverse the simulated path.
                    # A peer datagram crosses it once each way.
                    due.append((time.monotonic() + (2 * delay if sock is stun else delay), sock, packet, peer))
                else:
                    sock.sendto(packet, peer)

            def reply(transaction, sender):
                port = inside[sender].getsockname()[1]
                address = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                deliver(stun, struct.pack("!HH", 0x101, 12) + transaction + address, sender)

            while not stop.is_set():
                if result.expire.is_set():
                    due.clear()
                    # Keep old sockets open and silently drop packets to them.
                    expired.update(outside)
                    inside.clear()
                    outgoing.clear()
                    server_only.clear()
                    attempted.clear()
                    contacted.clear()
                    result.passed.clear()
                    result.expire.clear()
                while due and due[0][0] <= time.monotonic():
                    _, sock, data, peer = due.popleft()
                    sock.sendto(data, peer)
                timeout = max(0, due[0][0] - time.monotonic()) if due else .1
                for incoming in select.select([stun, *outside], [], [], timeout)[0]:
                    try:
                        packet, sender = incoming.recvfrom(4096)
                    except ConnectionResetError:
                        continue
                    if sender[0] not in allowed or incoming in expired:
                        continue
                    if incoming is stun:
                        if not binding(packet):
                            continue
                        if sender not in inside:
                            if len(outside) >= limit:
                                continue
                            mapped = listen()
                            inside[sender] = mapped
                            outside[mapped] = sender
                            if len(server_only) < changed:
                                server_only.add(mapped)
                            result.count += 1
                            if pair and result.count <= first_sockets:
                                # Keep the first generation's registrations in any order.
                                early.add(sender)
                            if noise:
                                # This must appear as an unknown source only. It is
                                # neither an ICE response nor a signal of reachability.
                                other.sendto(b"unrelated datagram", sender)
                        if no_map and sender in early and sender[0] == "127.0.0.2":
                            continue
                        reply(packet[4:20], sender)
                    elif sender in inside and outside[incoming] != sender:
                        peer = outside[incoming]
                        if pair or remap_role is not None:
                            role = controlling(packet)
                            if role is not None and roles.setdefault(sender, role) is not role:
                                result.role_changes += 1
                            if sender not in roles:
                                # Whatever comes before a socket's first check is not ICE.
                                result.blocked += 1
                                continue
                        if remap_role is not None and roles[sender] is remap_role:
                            # Done before this packet counts as an attempt, so the
                            # STUN-facing mapping is never open to the peer.
                            server_only.add(inside[sender])
                        if pair:
                            link = (sender[0], peer[0]) if roles[sender] else (peer[0], sender[0])
                            if sender not in early:
                                result.tried.add(link)
                            if sender in early or link not in (pair, initial_pair):
                                # Not an attempt: nothing left towards the other peer.
                                result.blocked += 1
                                if sender in early and role is not None:
                                    if sender[0] == "127.0.0.1" and role in echo:
                                        reply(packet[4:20], sender)
                                        result.echoed.add(sender)
                                    else:
                                        # Negative control: same source, but an unknown
                                        # transaction, then a datagram that is not STUN.
                                        reply(packet[4:8] + bytes(b ^ 0xff for b in packet[8:20]), sender)
                                        deliver(stun, b"unrelated datagram", sender)
                                        result.decoys.add(sender)
                                continue
                        if sender not in outgoing and inside[sender] in server_only:
                            outgoing[sender] = listen()
                            outside[outgoing[sender]] = sender
                        source = outgoing.get(sender, inside[sender])
                        if incoming is not inside[peer] and (peer, sender) not in result.passed:
                            # Neither signaled as a candidate nor learned from a datagram.
                            result.unlearned += 1
                        attempted.add((sender, peer))
                        contacted.add((sender, incoming))
                        if crossing:
                            first = (sender, peer) not in first_check
                            sent = first_check.setdefault((sender, peer), time.monotonic())
                            remote = first_check.get((peer, sender))
                            if remote is not None and first:
                                result.skew_ms.append(round(1000 * abs(remote - sent)))
                            if remote is None or abs(remote - sent) >= .080:
                                result.blocked += 1
                                continue
                        if (result.block_peers.is_set() or incoming in server_only or
                                (peer, sender) not in attempted):
                            result.blocked += 1
                            continue
                        if (peer, source) not in contacted:
                            result.address_only.add((sender, peer))
                            if strict:
                                result.blocked += 1
                                continue
                        deliver(source, packet, peer)
                        result.forwarded += 1
                        result.passed.add((sender, peer))
                        result.links.add((sender[0], peer[0]))

        worker = threading.Thread(target=translate, daemon=True)
        worker.start()
        try:
            yield result
        finally:
            stop.set()
            worker.join()

if __name__ == "__main__":
    import os
    import subprocess
    import argparse
    from urllib.parse import urlsplit

    # The system routes answered in round one, then the only pair open in round
    # two. The one-sided modes answer for the very system route that pair needs,
    # so giving a route up because of such an answer fails. The mesh mode answers
    # for none, so the physical pair may not depend on an answer either.
    sticky = {"sticky": ({True, False}, ("127.0.0.2", "127.0.0.3")),
              "sticky-one": ({False}, ("127.0.0.2", "127.0.0.1")),
              "sticky-mirror": ({True}, ("127.0.0.1", "127.0.0.3")),
              "sticky-mesh": (set(), ("127.0.0.2", "127.0.0.3")),
              "sticky-dual": (set(), ("127.0.0.2", "127.0.0.3")),
              "sticky-unmapped": (set(), ("127.0.0.2", "127.0.0.1"))}
    # In the third attempt one end gets a new first adapter, 127.0.0.4: the viewer,
    # or the host in "-host". The only open pair needs it, so the old attempts fail.
    late = {"late-adapter": ("127.0.0.2", "127.0.0.4"),
            "late-adapter-host": ("127.0.0.4", "127.0.0.3"),
            "late-adapter-gone": ("127.0.0.2", "127.0.0.4"),
            "late-adapter-drop": ("127.0.0.2", "127.0.0.4"),
            "late-adapter-mesh": ("127.0.0.2", "127.0.0.4"),
            **{name: ("127.0.0.1", "127.0.0.1") for name in
               ("late-system", "late-system-host", "late-system-gone")}}
    # Both ends are dual-stack, and 127.0.0.4 is a second adapter from the start: the
    # viewer's in "second-viewer", else the host's. No other pair opens after round one.
    alternate = {"second-host": ("127.0.0.4", "127.0.0.3"),
                 "second-viewer": ("127.0.0.2", "127.0.0.4"),
                 "second-both": ("127.0.0.4", "127.0.0.5"),
                 "second-mixed": ("127.0.0.4", "127.0.0.3"),
                 "first-retained": ("127.0.0.2", "127.0.0.3")}
    # The remapped peer (True is the host) and whether the filter is strict. Each
    # strict mode differs from its remap mode in nothing but that filter.
    one_sided = {"remap-host": (True, False), "remap-viewer": (False, False),
                 "strict-host": (True, True), "strict-viewer": (False, True)}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe")
    parser.add_argument("--mode", choices=("normal", "remap", "symmetric", "blocked", "delayed", "noise", "crossing",
                                           "v6extra-host", "v6extra-viewer", *sticky, *late, *alternate, *one_sided), default="normal")
    args = parser.parse_args()
    if args.mode == "crossing":
        with translated_ports(crossing=True) as lab:
            test = subprocess.run([args.exe, "--crossing", f"127.0.0.1:{lab.port}"], timeout=86)
            print("First mapped check skew by round (ms)", lab.skew_ms, flush=True)
            test.check_returncode()
            assert len(lab.skew_ms) == 3 and lab.skew_ms[2] < 80 <= min(lab.skew_ms[:2])
            assert lab.count == 6 and lab.forwarded > 0 and lab.blocked > 0
        raise SystemExit(0)
    if args.mode in sticky:
        echo, pair = sticky[args.mode]
        first_sockets = 6 if args.mode == "sticky-dual" else 4
        no_map = args.mode == "sticky-unmapped"
        with translated_ports(pair=pair, echo=echo, first_sockets=first_sockets, no_map=no_map) as lab:
            test = subprocess.run([args.exe, "--" + args.mode, f"127.0.0.1:{lab.port}"], timeout=86)
            print("Sockets", lab.count, "pairs tried after round one", sorted(lab.tried),
                  "forwarded", sorted(lab.links), flush=True)
            test.check_returncode()
            assert len(lab.echoed) == len(echo)
            if not no_map:
                assert len(lab.decoys) == first_sockets - len(echo)
            # A dual-stack answerer already has three slots. A physical socket
            # without a mapping must not cost an additional pair in round two.
            expected = {("127.0.0.2", "127.0.0.1"), ("127.0.0.1", "127.0.0.3")}
            if not no_map:
                expected.add(("127.0.0.2", "127.0.0.3"))
            assert lab.tried == expected
            assert lab.count == first_sockets + 2 * len(expected)
            assert lab.links == {pair, pair[::-1]}
        raise SystemExit(0)
    if args.mode in late:
        pair = late[args.mode]
        # The old attempts use 4 + 6 + 4 sockets. A viewer's change may add one
        # slot (2) to the third. Each new attempt uses 6, so three fit in the limit.
        # For the drop control, let the old physical pair connect in attempt 3.
        initial = ("127.0.0.2", "127.0.0.3") if args.mode == "late-adapter-drop" else None
        # An unbound socket still uses loopback after our simulated route change.
        # Block all old mappings (4 + 6 + 4) and require actual fresh sockets.
        reroute = args.mode.startswith("late-system")
        with translated_ports(pair=pair, limit=34, first_sockets=14 if reroute else 10 if initial else 4,
                              initial_pair=initial) as lab:
            test = subprocess.run([args.exe, "--" + args.mode, f"127.0.0.1:{lab.port}"], timeout=86)
            print("Sockets", lab.count, "pairs tried after round one", sorted(lab.tried),
                  "forwarded", sorted(lab.links), flush=True)
            test.check_returncode()
            old = {(a, b) for a in ("127.0.0.1", "127.0.0.2") for b in ("127.0.0.1", "127.0.0.3")}
            if reroute:
                assert len(lab.decoys) == 14
                if args.mode.endswith("-gone"):
                    assert not lab.tried and not lab.forwarded and lab.count == 14
                else:
                    assert lab.count == 18 and lab.links == {pair} and lab.forwarded > 0
                raise SystemExit(0)
            if args.mode == "late-adapter-gone":
                assert lab.tried == old and not lab.forwarded and 14 <= lab.count <= 16
                raise SystemExit(0)
            if initial:
                assert lab.links == {initial, initial[::-1], pair, pair[::-1]}
            else:
                assert lab.tried == old | {pair}
                assert lab.links == {pair, pair[::-1]}
            # Exactly one new attempt, and no other extra sockets.
            assert 20 <= lab.count <= (20 if args.mode == "late-adapter-host" else 22)
        raise SystemExit(0)
    if args.mode.startswith("v6extra-"):
        pair = ("127.0.0.2", "127.0.0.3")
        with translated_ports(pair=pair, first_sockets=0, limit=24) as lab:
            test = subprocess.run([args.exe, "--" + args.mode, f"127.0.0.1:{lab.port}"], timeout=86)
            test.check_returncode()
            assert lab.count < 24 and lab.links == {pair, pair[::-1]}
        raise SystemExit(0)
    if args.mode in alternate:
        pair = alternate[args.mode]
        extra = ("127.0.0.4", "127.0.0.3") if args.mode == "first-retained" else pair
        # The first pair and both crossed pairs must survive the additional one.
        old = {("127.0.0.2", "127.0.0.3"), (extra[0], "127.0.0.1"), ("127.0.0.1", extra[1])}
        with translated_ports(pair=pair) as lab:
            test = subprocess.run([args.exe, "--" + args.mode, f"127.0.0.1:{lab.port}"], timeout=86)
            print("Sockets", lab.count, "pairs tried after round one", len(lab.tried), "missing",
                  len((old | {extra}) - lab.tried), flush=True)
            test.check_returncode()
            assert len(lab.decoys) == 4
            assert lab.tried == old | {extra}
            assert lab.links == {pair, pair[::-1]}
            # Below the default limit, so the translator has not silently ignored a
            # socket. Those bound to IPv6 never query STUN and do not count.
            assert lab.count < 16
        raise SystemExit(0)
    target = urlsplit(os.environ["NESTLINK_TEST_URL"])
    assert target.scheme == "http" and target.hostname == "127.0.0.1"
    remap_role, strict = one_sided.get(args.mode, (None, False))
    with translated_ports({"remap": 1, "symmetric": 16}.get(args.mode, 0),
                          delay=.105 if args.mode == "delayed" else 0,
                          noise=args.mode == "noise", remap_role=remap_role, strict=strict) as mapped:
        if args.mode == "blocked":
            mapped.block_peers.set()
        fixture = {**os.environ, "NESTLINK_TEST_MAPPING_PORT": str(mapped.port), "NESTLINK_TEST_NAT": args.mode}
        subprocess.run([args.exe], check=True, timeout=90, env=fixture)
    # The translator has stopped, so its evidence is final.
    assert mapped.count >= 2 and mapped.blocked > 0
    if remap_role is not None:
        # One pair of sockets per round, the remapped peer first. The two sets are
        # equal only if both ends of each pair sent checks, in opposite roles.
        pairs = {(s, p) for s, p in mapped.attempted if mapped.roles[s] is remap_role}
        replies = {(p, s) for s, p in mapped.attempted if mapped.roles[s] is not remap_role}
        passed = pairs & mapped.passed
        print("Socket pairs", len(pairs), "tried both ways", len(pairs & replies), "address-only match",
              len(mapped.address_only), "passed", len(passed), "role changes", mapped.role_changes,
              "unlearned ports", mapped.unlearned, flush=True)
        assert pairs and pairs == replies and not mapped.role_changes and not mapped.unlearned
        if strict:
            # In every round the address-only filter would have let a check in.
            assert len(pairs) == 3 and mapped.address_only == pairs
        else:
            assert passed and passed <= mapped.address_only
            assert {(p, s) for s, p in passed} <= mapped.passed
    if strict or args.mode in ("blocked", "symmetric"):
        assert mapped.count >= 6 and not mapped.forwarded
        print("PASS: two native peers, no UDP path, bounded rounds and no application traffic", args.mode)
    else:
        assert mapped.forwarded > 0
        print("PASS: two native WebRTC endpoints with mapped-only candidates and bidirectional UDP", args.mode)
