"""Two local ICE peers behind simulated, port-restricted UDP mappings.

Only the loopback interface is used. A responding target must be registered
by a Binding request. The opener may first send to such a registration,
from a new loopback binding. No destination is taken from any packet body.
"""
import contextlib
import heapq
import itertools
import time
import select
import socket
import struct
import threading
from types import SimpleNamespace


@contextlib.contextmanager
def translated_ports(changed=0, delay=0, noise=False, crossing=False, pair=None, echo=(),
                     first_sockets=4, no_map=False, remap_role=None, strict=False, limit=16, initial_pair=None,
                     allow_first=False, secondary=False, probes_only=False, last_held=False, qualification=None,
                     field_arm=None, service_ports=(0, 0), bytes_per_second=0):
    # `remap_role` names the one peer whose every socket has another port towards
    # its peer than towards STUN: True is ICE-CONTROLLING (the host), False is
    # ICE-CONTROLLED (the viewer). Unlike `changed`, STUN order does not matter.
    # With `strict` a mapping accepts only the exact ports its owner has sent to.
    # Otherwise anything from a peer that its owner has sent to is accepted.
    # `pair` is the only route open from round two on, as the source addresses of
    # the offerer and the answerer. 127.0.0.1 is the system route of either peer.
    # Nothing passes in round one. There the STUN listener answers the checks of
    # the system routes in `echo` (True is the offerer's, False the answerer's).
    # allow_first permits inbound traffic immediately, still only between two
    # separately registered loopback sockets. It is used to test early checks.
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
        def listen(port=0):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", port))
            return sock

        # Bind any paired TCP/UDP controls first. All service sockets
        # are loopback-only and stay held for the duration of the trial.
        extra = listen(service_ports[0]) if secondary else None
        alternate = listen(service_ports[1]) if qualification and secondary else None
        stun = listen()
        responders = [s for s in (stun, extra, alternate) if s]
        measurements = {}
        split = set()
        primaries = {}
        if noise:
            other = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            other.bind(("127.0.0.2", 0))
        result = SimpleNamespace(port=stun.getsockname()[1], count=0, forwarded=0, blocked=0,
                                 expire=threading.Event(), block_peers=threading.Event())
        result.extra = extra.getsockname()[1] if extra else 0
        result.auxiliary = 0
        result.returns = {}
        result.extra_port = alternate.getsockname()[1] if alternate else 0
        result.alternate_count = 0
        result.raw_questions, result.ice_checks = {}, set()
        result.first_pair = set()
        result.openers, result.opener_order, result.opener_control = {}, [], set()
        result.opener_traffic, result.opener_delivered = {}, set()
        result.corrupted = 0
        result.controls = set()
        result.held = {}
        result.forbidden = 0
        result.transactions = {}
        result.sample_counts = primaries
        result.aux_before_peer = False
        inside, outside, attempted, expired = {}, {}, set(), set()
        # The first N mappings use a different source port when sending to
        # another peer. Their STUN-facing sockets cannot accept peer traffic.
        server_only, outgoing = set(), {}
        # Optional v3 control. The first 1:1 cannot pass. Of each subsequent
        # 1:8 (or 8:1) group, only the last mapping can reach the other side,
        # and that sender has a different peer-facing source port.
        held_last = set()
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
            due, paced, order = [], {}, itertools.count()

            def deliver(sock, packet, peer):
                if not (bytes_per_second or delay):
                    sock.sendto(packet, peer)
                    return
                # Pace each direction independently, preserving datagram order
                # within a flow, including small fragments and control traffic.
                when = time.monotonic()
                if bytes_per_second:
                    flow = (sock, peer)
                    when = max(paced.get(flow, 0), when) + len(packet) / bytes_per_second
                    paced[flow] = when
                when += 2 * delay if sock is stun else delay
                heapq.heappush(due, (when, next(order), sock, packet, peer))

            def reply(transaction, sender, service=stun):
                mapping = inside[sender] if service is stun else outgoing[sender]
                port = mapping.getsockname()[1]
                if qualification and service is stun:
                    primaries[sender] = primaries.get(sender, 0) + 1
                    if field_arm:
                        seq = primaries[sender]
                        first = sender == next(iter(inside))
                        in_raw = sender in result.first_pair
                        if seq <= (4 if in_raw else 3):
                            ids = result.transactions.setdefault(sender, set())
                            if transaction in ids:
                                result.forbidden += 1
                            ids.add(transaction)
                        if sender in result.openers:
                            if field_arm == "open-silent" and seq == 2:
                                return
                            if field_arm == "open-moved" and seq == 2 and sender == result.opener_order[0]:
                                port ^= 1
                            if field_arm == "open-stale" and seq == 3:
                                port ^= 1
                        if field_arm == "dual-dark":
                            return  # TCP control traffic is independent, no dialing allowed.
                        if field_arm == "dual-no-raw" and in_raw and first and seq == 1:
                            return
                        if in_raw and first and field_arm in ("retry", "partial", "late", "late-tail", "silence", "old-only"):
                            if seq == 4:
                                result.held[sender] = transaction
                                return
                            if seq == 5:
                                assert transaction != result.held[sender]
                                if field_arm == "silence":
                                    return
                                stale = port ^ int(field_arm in ("late", "late-tail"))
                                old = struct.pack("!HHHHI", 0x20, 8, 1, stale ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                                if field_arm == "late-tail":
                                    fresh = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                                    deliver(service, struct.pack("!HH", 0x101, 12) + transaction + fresh, sender)
                                deliver(service, struct.pack("!HH", 0x101, 12) + result.held[sender] + old, sender)
                                if field_arm in ("old-only", "late-tail"):
                                    return
                        if in_raw and seq == 4 and first:
                            if field_arm == "invalid":
                                deliver(service, struct.pack("!HH", 0x101, 0) + transaction, sender)
                                return
                            if field_arm == "junk":
                                deliver(service, struct.pack("!HH", 0x101, 0) + transaction[:4] + bytes(12), sender)
                                return
                        if in_raw and seq == 5 and first:
                            if field_arm == "close-retry":
                                result.held[sender] = transaction
                                return
                            if field_arm == "close-change":
                                port ^= 1
                        if in_raw and seq == 6 and first and field_arm == "close-retry":
                            assert transaction != result.held[sender]
                        if field_arm == "dual-udp-lost" and sender in result.controls and seq == 2:
                            return
                        if (field_arm == "dual-exit" and sender in result.controls and seq == 3):
                            port ^= 1  # Stale UDP address evidence must prevent TCP peer dialing.
                        if (field_arm == "dual-after-hold" and first and seq == 4):
                            port ^= 1
                    if ((qualification == "nic-hold" and sender in result.first_pair and primaries[sender] == 4)
                            or (qualification == "nic-control" and primaries[sender] == 2
                                and sender in result.first_pair)
                            or (qualification == "hold" and primaries[sender] == 3)
                            or (qualification == "late" and primaries[sender] == 4)):
                        port = extra.getsockname()[1]
                address = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                deliver(service, struct.pack("!HH", 0x101, 12) + transaction + address, sender)

            while not stop.is_set():
                if result.expire.is_set():
                    due.clear()
                    paced.clear()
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
                    _, _, sock, data, peer = heapq.heappop(due)
                    sock.sendto(data, peer)
                timeout = max(0, due[0][0] - time.monotonic()) if due else .1
                for incoming in select.select([*responders, *outside], [], [], timeout)[0]:
                    try:
                        packet, sender = incoming.recvfrom(4096)
                    except ConnectionResetError:
                        continue
                    if sender[0] not in allowed or incoming in expired:
                        continue
                    if qualification and (incoming is extra or incoming is alternate):
                        if field_arm and sender in result.first_pair:
                            # The same-socket control must precede final primary
                            # verification. A change-port request goes to the
                            # primary port. Never allow change-address or add
                            # either service port to the peer candidate set.
                            seen = result.returns.setdefault(sender, "")
                            change = len(packet) == 28
                            kind = "a" if incoming is alternate else "c" if change else "p"
                            result.returns[sender] = seen + kind
                            if (sender not in inside or not binding(packet) or primaries.get(sender) != 3
                                    or not "pcpcaccap".startswith(seen + kind)
                                    or packet[4:20] in result.transactions[sender]
                                    or (not change and (len(packet) != 20 or packet[2:4] != bytes(2)))
                                    or (change and (incoming is not extra or packet[2:4] != b"\x00\x08"
                                        or packet[20:] != struct.pack("!HHI", 3, 4, 2)))):
                                result.forbidden += 1
                                continue
                            result.transactions[sender].add(packet[4:20])
                            if field_arm == "dual-aux-dark":
                                continue
                            # "blocked" contrasts absent vs. undelivered headers
                            # in the two local fixtures. In dual-split the
                            # alternate receives its own, distinct mapping.
                            split_control = field_arm == "dual-split"
                            if change and (split_control or (field_arm == "blocked" and "a" not in seen)):
                                continue
                            origin = alternate if change else incoming
                            opposite = result.extra if origin is alternate else result.extra_port
                            port = inside[sender].getsockname()[1]
                            if split_control and incoming is alternate:
                                port = result.extra
                            attrs = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                            attrs += struct.pack("!HHHHI", 0x802b, 8, 1, origin.getsockname()[1], 0x7f000001)
                            if field_arm != "dual-unverified" or seen != "pc":
                                attrs += struct.pack("!HHHHI", 0x802c, 8, 1, opposite, 0x7f000002)
                            deliver(origin, struct.pack("!HH", 0x101, len(attrs)) + packet[4:20] + attrs, sender)
                            continue
                        # Synthetic STUNTMAN replies. Only the localhost sender of
                        # an earlier primary query can be observed by the second site.
                        if sender not in inside or not binding(packet) or len(packet) != 20:
                            if field_arm:
                                result.forbidden += 1
                            continue
                        if sender in result.openers:
                            if (incoming is not extra or primaries[sender] != 2 + int(field_arm == "open-silent")
                                    or sender in result.opener_control
                                    or len(result.opener_traffic.get(sender, ())) < 1):
                                result.forbidden += 1
                            result.opener_control.add(sender)
                            # This optional, independent control uses the fresh
                            # opener, never the later TCP/UDP comparison socket.
                            if field_arm != "dual-aux-dark":
                                port = inside[sender].getsockname()[1]
                                if field_arm in ("open-strict", "blocked") and sender == result.opener_order[0]:
                                    port ^= 1  # diagnostic only, must never become a target
                                attrs = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                                deliver(extra, struct.pack("!HH", 0x101, len(attrs)) + packet[4:20] + attrs, sender)
                            continue
                        result.controls.add(sender)
                        key = (sender, incoming)
                        measurements[key] = measurements.get(key, 0) + 1
                        opposite_port = (alternate if incoming is extra else extra).getsockname()[1]
                        if incoming is alternate:
                            result.alternate_count += 1
                        else:
                            result.auxiliary += 1
                        if field_arm and not result.attempted:
                            result.aux_before_peer = True
                        if qualification in ("missing", "nic-fresh", "nic-dual-aux-dark") and incoming is extra:
                            continue
                        if qualification == "blocked" and incoming is extra and measurements[key] == 1:
                            # Oversize and stale datagrams before the valid sample
                            # must not abort the slot or count as peer traffic.
                            deliver(incoming, bytes(1300), sender)
                            deliver(incoming, bytes(20), sender)
                        if qualification == "pick" and result.auxiliary == 1:
                            split.add(sender)
                        if ((qualification in ("split", "hold") and sender != next(iter(inside))) or
                                (qualification == "nic-split" and sender != next(iter(measurements))[0])):
                            split.add(sender)
                        if incoming is alternate and (qualification in ("port", "nic-dual-split")
                                or (qualification == "nic-dual-one-split" and sender == next(iter(measurements))[0])):
                            split.add(sender)
                        if qualification == "stale" and measurements[key] >= 3:
                            split.add(sender)
                        port = inside[sender].getsockname()[1]
                        if sender in split:
                            port = extra.getsockname()[1] if port != extra.getsockname()[1] else result.port
                        origin = incoming.getsockname()[1]
                        if qualification == "bad" and measurements[key] == 2:
                            origin = opposite_port
                        attrs = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                        attrs += struct.pack("!HHHHI", 0x802b, 8, 1, origin, 0x7f000001)
                        if qualification != "nic-dual-unverified" or measurements[key] != 2:
                            attrs += struct.pack("!HHHHI", 0x802c, 8, 1, opposite_port, 0x7f000002)
                        deliver(incoming, struct.pack("!HH", 0x101, len(attrs)) + packet[4:20] + attrs, sender)
                        continue
                    if incoming is extra:
                        if sender not in inside or not binding(packet) or len(packet) != 20:
                            continue
                        if sender not in outgoing:
                            if len(outside) >= limit:
                                continue
                            outgoing[sender] = listen()
                            outside[outgoing[sender]] = sender
                            server_only.add(inside[sender])
                        result.auxiliary += 1
                        reply(packet[4:20], sender, extra)
                        continue
                    if field_arm and incoming in outside and sender not in inside:
                        # A new local opener can use exactly one 64-byte record
                        # towards a registered, currently held loopback anchor.
                        target = outside[incoming]
                        if (sender[0] != "127.0.0.1" or target in result.first_pair or
                                target in result.openers or target in result.controls or
                                incoming is not inside.get(target) or primaries.get(target, 0) < 3 or
                                len(packet) != 64 or not packet.startswith(b"NLP3") or
                                len(outside) >= limit or len(result.openers) >= 4):
                            result.forbidden += 1
                            continue
                        result.openers[sender] = target
                        result.opener_order.append(sender)
                        inside[sender] = listen()
                        outside[inside[sender]] = sender
                        result.count += 1
                        if field_arm in ("open-reflexive", "open-strict", "open-corrupt", "open-late"):
                            server_only.add(inside[sender])
                    if incoming is stun:
                        if field_arm and (not binding(packet) or controlling(packet) is not None):
                            result.forbidden += 1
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
                            if field_arm and result.count <= 2:
                                result.first_pair.add(sender)
                            if last_held and result.count > 2 and (result.count - 2) % 9 == 0:
                                held_last.add(sender)
                                server_only.add(mapped)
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
                        if last_held and sender not in held_last and peer not in held_last:
                            result.blocked += 1
                            continue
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
                        if (incoming is not inside[peer] and not (secondary and incoming is outgoing.get(peer))
                                and (peer, sender) not in result.passed):
                            # Neither signaled as a candidate nor learned from a datagram.
                            result.unlearned += 1
                        attempted.add((sender, peer))
                        contacted.add((sender, incoming))
                        if field_arm:
                            opener = sender if sender in result.openers else peer if peer in result.openers else None
                            if opener is not None:
                                anchor = peer if opener == sender else sender
                                if result.openers[opener] != anchor:
                                    result.forbidden += 1
                                    continue
                                if sender == opener:
                                    records = result.opener_traffic.setdefault(opener, [])
                                    if not records and primaries.get(opener, 0):
                                        result.forbidden += 1
                                    if records and primaries.get(opener, 0) < 2:
                                        result.forbidden += 1
                                    records.append(len(packet))
                                elif primaries.get(opener, 0) < 2:
                                    result.forbidden += 1
                            if packet.startswith(b"NLP9") and 72 <= len(packet) <= 83:
                                result.raw_questions.setdefault(sender, []).append(len(packet))
                                if field_arm == "notification" and len(result.raw_questions[sender]) == 1:
                                    # Local receiver reports WSAEMSGSIZE without a complete record.
                                    deliver(stun, bytes(800), sender)
                            if controlling(packet) is not None:
                                result.ice_checks.add((sender, peer))
                            # Only block this lab's own records between confirmed
                            # loopback bindings. Keep ordinary ICE and DTLS intact.
                            if ((field_arm == "ice" and packet.startswith(b"NLP9"))
                                    or ((field_arm == "fresh" or field_arm.startswith("open-")) and
                                        (sender in result.first_pair or peer in result.first_pair))
                                    or (field_arm.startswith("open-") and opener is None)
                                    or (field_arm == "open-loss" and opener == sender and
                                        len(result.opener_traffic[opener]) < 3)
                                    or (field_arm == "open-late" and opener is not None and
                                        len(result.opener_traffic[opener]) < 5)
                                    or (field_arm == "open-oneway" and sender != opener)
                                    or field_arm == "open-silent"):
                                result.blocked += 1
                                continue
                        if crossing:
                            first = (sender, peer) not in first_check
                            sent = first_check.setdefault((sender, peer), time.monotonic())
                            remote = first_check.get((peer, sender))
                            if remote is not None and first:
                                result.skew_ms.append(round(1000 * abs(remote - sent)))
                            if remote is None or abs(remote - sent) >= .080:
                                result.blocked += 1
                                continue
                        if (result.block_peers.is_set() or (probes_only and not packet.startswith(b"NLP2")) or
                                incoming in server_only or
                                (not allow_first and (peer, sender) not in attempted)):
                            result.blocked += 1
                            continue
                        if (peer, source) not in contacted:
                            result.address_only.add((sender, peer))
                            if strict:
                                result.blocked += 1
                                continue
                        if field_arm and opener is not None:
                            result.opener_delivered.add((sender, peer))
                            if field_arm == "open-corrupt" and packet.startswith(b"NLP3"):
                                packet = packet[:-1] + bytes([packet[-1] ^ 1])
                                result.corrupted += 1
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
                                           "dual-system", "v6extra-host", "v6extra-viewer", *sticky, *late, *alternate, *one_sided), default="normal")
    args = parser.parse_args()
    if args.mode == "dual-system":
        # Two dual-stack PCs, both with a separate system route. Before
        # the fix, only the first round combines their two system sockets.
        pair = ("127.0.0.1", "127.0.0.1")
        with translated_ports(pair=pair, crossing=True, echo=(True,), limit=22) as lab:
            test = subprocess.run([args.exe, "--dual-system", f"127.0.0.1:{lab.port}"], timeout=86)
            print("Dual stack: attempted pairs after round one", sorted(lab.tried),
                  "skew", lab.skew_ms, "packets delivered", lab.forwarded, flush=True)
            test.check_returncode()
            assert len(lab.echoed) == 1 and lab.links == {pair}
            assert lab.skew_ms and min(lab.skew_ms) < 80 and lab.count < 22
            assert {pair, ("127.0.0.2", "127.0.0.3"), ("127.0.0.2", "127.0.0.1"),
                    ("127.0.0.1", "127.0.0.3")} <= lab.tried
        raise SystemExit(0)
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
