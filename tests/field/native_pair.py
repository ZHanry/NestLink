"""Two installed-client runtimes with a loopback-only endpoint-dependent NAT."""
import argparse
import heapq
import os
import select
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

from sequence_pair import SequenceLab, SEED, FIRST_LIVE, SENDER, LOCAL, COOKIE

RECOVERY = {"recovery", "rebuild-loss", "resume", "readonly", "sustain", "outage", "new-binding"}
DAMAGED = {"motion-repair", "motion-lost", "motion-first", "motion-ack", "motion-delay",
           "motion-frozen", "motion-broken", "motion-catalog"}
THROTTLED = {"motion-5ms-quality", "motion-5ms-quality-hd", "motion-5ms-quality-4k", "motion-5ms-quality-16x10"}
MOTION = THROTTLED | {"motion", "motion-4k", "motion-pause", "motion-5ms", "motion-5ms-1440p", "motion-5ms-4k",
          "motion-switch", "motion-5ms-rates", "motion-5ms-levels-4k", "motion-5ms-repair",
          "motion-5ms-repair-p", "motion-5ms-busy", "motion-5ms-slow", "motion-5ms-cut",
          "motion-5ms-files", "motion-long-4k", "motion-15ms-detail",
          "motion-15ms-still", "motion-15ms-caret", "motion-15ms-detail-4k",
          "motion-15ms-still-4k", "motion-15ms-caret-4k"}
WAN_LOSS = {"wan-loss", "wan-stall"}
SWAP = {"swap", "swap-busy"}
WLAN_DNS = {"dns-zero": 0, "dns-three": 3000, "dns-six": 6000, "dns-wlan": 8300, "dns-full": 10800}
BUSY_LIVE = {"busy-live", "swap-busy", "auto-wlan"} | set(WLAN_DNS)
BUSY_CONTROL = {"busy-control", "swap-busy", "auto-wlan"} | set(WLAN_DNS)
IRREGULAR = {"irregular", "repeat-first"}
AUTH_SEED = {"partial-control"} | IRREGULAR
SEED_PROOF = {"stable", "one-site", "both-vary"} | AUTH_SEED
WAN = ({"wan", "wan-basic", "anchor-loss", "late-survey", "stable", "auto-wlan", "one-site"}
       | SWAP | MOTION | WAN_LOSS | set(WLAN_DNS))
SUCCESS = {"unit", "reverse-host", "auth-source", "loss", "churn", "quiet", "auto", "manual",
           "busy-live", "busy-control",
           "assist", "mesh", "remember", "remember-change", "remember-live", "competition", "disturbed",
           "mesh-wait", "mesh-wait-recheck", "mesh-preempt"} | RECOVERY | WAN | AUTH_SEED
SINGLE = set()
RELAY = {"relay-only", "relay-auto", "relay-lan", "guest-access", "relay-quality"}
NO_EXTRA = RELAY | {"guest-lan", "standard", "ordinary", "host-only", "viewer-only", "decline", "assist-denied", "files-blocked"} | DAMAGED
ORDINARY_WINS = {"late-ordinary", "mid-decline"}
PAIRED = SUCCESS | NO_EXTRA | {"mismatch", "silent", "cancel", "both-vary", "both-vary-repeat"} | ORDINARY_WINS


class SilentViewer(socketserver.BaseRequestHandler):
    """Drop both directions of the existing viewer link until its watchdog fires."""

    def handle(self):
        lab = self.server.lab
        old = not lab.outage
        if not old:
            lab.end.wait(max(0, lab.outage + 20 - time.monotonic()))
        try:
            with socket.create_connection((LOCAL, self.server.target), 3) as gateway:
                for_read = (self.request, gateway)
                while not lab.end.is_set():
                    for source in select.select(for_read, [], [], .2)[0]:
                        data = source.recv(65536)
                        if not data:
                            return
                        if old and lab.outage:
                            lab.silenced += 1
                            continue
                        (gateway if source is self.request else self.request).sendall(data)
        except OSError:
            return


class NativeLab(SequenceLab):
    def __init__(self, stack, case, media=False):
        self.repeat_anchor = case == "both-vary-repeat"
        if self.repeat_anchor:
            case = "both-vary"
        self.case = case
        self.anchor_address = "127.0.0.2" if case in SWAP else LOCAL
        self.anchor_probes = {}
        self.anchor_auxiliary = 0
        self.secondary_ports = {}
        self.measured_asks = 0
        if case.startswith("motion-5ms"):
            self.peer_delay, self.drop_every, media = .0025, 0, True
        if case.startswith("motion-15ms"):
            self.peer_delay, self.drop_every, media = .0075, 0, True
        self.blocked = {}
        self.pending = []
        self.paced = {}
        self.responses = 0
        self.dropped_binding = None
        self.retried_binding = False
        self.mapping_changed = False
        self.cut = self.lost = False
        self.normal = set()
        self.ordinary_destinations = set()
        self.allocated = 220
        self.allocations = []
        self.binding_trace = []
        self.generation = 1
        self.prior_markers = 0
        self.late_marker = None
        self.outage = self.silenced = 0
        self.proxy = None
        if case == "outage":
            url = urlsplit(os.environ["NESTLINK_TEST_URL"])
            assert url.hostname == LOCAL and url.port
            self.proxy = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), SilentViewer))
            self.proxy.lab, self.proxy.target = self, url.port
        model = case if case in {"auth-source", "loss", "rebuild-loss", "mismatch", "silent"} else "unit"
        if case == "new-binding":
            model = "rebuild-loss"
        if case in BUSY_LIVE:
            model = "mismatch"
        if case in AUTH_SEED:
            model = "auth-source"
        super().__init__(stack, model, media)
        if self.proxy:
            threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
            stack.callback(self.proxy.shutdown)

    def mapping(self, src, dst):
        if self.tags[src] == "B" and self.case in SEED_PROOF:
            i = self.sockets["B"].index(src)
            if i == SEED:
                self.b_sender = src
                self.expected = self.mapped(src, 4)
                self.direct = self.mapped(src, 21) if self.case in AUTH_SEED else self.expected
                return self.expected if dst in self.services else self.direct
            if self.case == "repeat-first":
                # One extra allocation during both the initial block and
                # its independent repeat, even after ordinary ICE retires.
                group, slot = divmod(i, 4)
                assert group < 2 and dst in self.services
                label = 24 + 32 * group + (0, 1, 4, 6)[slot] + self.services.index(dst)
                return self.mapped(src, label)
            if self.case == "stable":
                assert i < 4 and dst in self.services
                return self.mapped(src, 48 + i)
        if self.case == "late-survey" and self.generation == 1 and self.tags[src] == "B":
            i = self.sockets["B"].index(src)
            if i == SEED - 2:
                return self.mapped(src, 198 + self.services.index(dst))
        if self.case in BUSY_CONTROL and self.generation == 1 and self.tags[src] == "B":
            # An unrelated allocation shifts the last two sockets forward.
            # Their order, direction and step are otherwise unchanged.
            i = self.sockets["B"].index(src)
            if i in (6, 7):
                return self.mapped(src, (60 if i == 6 else 62) + self.services.index(dst))
        if self.tags[src] == "B" and (self.case == "irregular" or
                                     (self.case == "disturbed" and self.generation == 1)):
            # An unrelated allocation interrupts the first control. The next
            # survey should wait for ordinary ICE to retire.
            i = self.sockets["B"].index(src)
            if i == 2:
                return self.mapped(src, 36 + self.services.index(dst))
        if self.case != "competition" or self.tags[src] == "A":
            return super().mapping(src, dst)
        # Both ICE and the specialized STUN measurements allocate at this
        # same NAT, exactly in arrival order, including the 255/256 crossing.
        if dst not in self.exits[src]:
            self.allocated += 1
            self.allocations.append((self.allocated, self.sockets["B"].index(src),
                                     self.services.index(dst) if dst in self.services else "peer"))
            self.exits[src][dst] = self.mapped(src, self.allocated)
        if dst not in self.services:
            self.b_sender = src
            self.expected = self.direct = self.exits[src][dst]
        return self.exits[src][dst]

    def renew_exits(self):
        # Retain the old sockets without routing them. New checks must use
        # fresh mappings, not packets addressed to any previous binding.
        self.block_base += 256
        self.generation += 1
        self.prior_markers = self.tx["B", "marker"]
        self.inside.clear()
        self.outside.clear()
        self.tags.clear()
        self.exits.clear()
        self.sockets = {"A": [], "B": []}
        self.announced.clear()
        self.public_map.clear()
        self.return_path.clear()
        self.a_targets.clear()
        self.winners.clear()
        self.ice.clear()
        self.path_appeared = self.got_code = False

    def retry_live(self):
        assert not self.a_targets
        sent = self.tx["B", "marker"] - self.prior_markers
        if sent == 2:
            # Both fresh marker groups were disturbed. One quiet survey
            # can start before the final binding, never a chain of retries.
            assert self.case in {"mismatch", "remember-live"}
            assert self.generation == (3 if self.case == "remember-live" else 2)
            self.renew_exits()
            if self.case == "remember-live":
                self.mode = "unit"
            return
        assert sent == 1
        self.generation += 1
        self.block_base += 256
        del self.sockets["B"][FIRST_LIVE:]
        # Only the measured side allocates new sockets.
        # The peer's seed must keep its original mapping.
        self.public_map = {2: self.public_map[2]}
        if self.case in BUSY_LIVE:
            self.mode = "unit"
            sender, old, target = self.late_marker
            sender.sendto(old, target)

    def ordinary(self, src, service, data):
        # Give each ordinary ICE agent a genuine local mapped address, with
        # endpoint-dependent filtering which rejects packets at that port.
        assert service is self.services[0] and len(data) > 20 and data[4:8] == COOKIE
        if ((self.case.startswith("remember") or self.case == "new-binding") and self.generation == 1
                and self.path_appeared and src not in self.blocked):
            assert self.auxiliary == 26 and len(self.a_targets) == 1 and len(self.winners) == 2
            self.renew_exits()
            if self.case == "remember-change":
                self.mode = "double"
            elif self.case == "remember-live":
                self.mode = "mismatch"
            else:
                self.mode = "unit"
        if src not in self.blocked:
            if self.case == "competition" and src[0] != LOCAL:
                self.allocated += 1
                self.blocked[src] = self.bind(self.block_base + self.allocated)
            else:
                self.blocked[src] = self.bind()
        self.reply_mapping(service, data, src, self.blocked[src])

    def reply_mapping(self, service, data, src, binding):
        port = binding.getsockname()[1]
        mapped = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
        self.stun_reply(service, struct.pack("!HH", 0x101, len(mapped)) + data[4:20] + mapped, src)

    def anchor_probe(self, service, data, src):
        # A four-socket comparison on the stable side races the other NAT.
        # Keep these bindings separate from the seed and the peer path.
        if src not in self.anchor_probes:
            if self.case == "both-vary":
                # OS-assigned ports can accidentally trigger an extra comparison.
                # Exercise both the regular sequence and a deliberate interruption.
                slots = (0, 1, 4, 6, 16, 17, 19, 21) if self.repeat_anchor else (0, 1, 3, 5)
                self.anchor_probes[src] = self.bind(self.block_base + 112 + slots[len(self.anchor_probes)])
            else:
                self.anchor_probes[src] = self.bind()
        if service == self.services[1]:
            self.anchor_auxiliary += 1
            if self.case == "anchor-loss":
                return
            if self.case == "both-vary":
                if src not in self.secondary_ports:
                    self.secondary_ports[src] = self.bind(self.anchor_probes[src].getsockname()[1] + 1)
                return self.reply_mapping(service, data, src, self.secondary_ports[src])
        self.reply_mapping(service, data, src, self.anchor_probes[src])

    def binding(self, sock, packet, src):
        if len(packet) == 20 and packet[8:] in self.transactions:
            if self.case in {"late-survey", "partial-control"}:
                return
            assert self.case in WAN_LOSS and not self.retried_binding
            assert self.dropped_binding == (sock, src, packet[8:])
            self.retried_binding = True
            self.transactions.remove(packet[8:])
        # Slot numbers only. A failed simulation must identify the grouping
        # and receive order without printing any endpoint or transaction ID.
        side = self.tags[src]
        self.binding_trace.append((self.generation, side, self.sockets[side].index(src),
                                   self.services.index(sock)))
        try:
            super().binding(sock, packet, src)
        except AssertionError:
            print("Fixture order (generation, side, slot, service)", self.binding_trace, flush=True)
            raise

    def stun_reply(self, sock, reply, src):
        if (self.case == "mesh-wait-recheck" and self.generation == 1 and sock == self.services[0]
                and self.tags.get(src) == "B" and self.sockets["B"].index(src) == 19
                and self.requests["B", 19, 0] == 2):
            # An independent confirmation of block five reports a different
            # external port. No peer address has been exchanged at this point.
            assert not self.mapping_changed and not self.tx
            self.mapping_changed = True
            reply = reply[:27] + bytes([reply[27] ^ 1]) + reply[28:]
        if (self.case == "partial-control" and sock == self.services[1] and self.tags.get(src) == "B"
                and self.sockets["B"].index(src) in (8, 20)):
            # Lose a confirmation at the same rotation of each sweep.
            # The remaining allocations agree but do not justify prediction.
            return
        if self.case not in WAN:
            return super().stun_reply(sock, reply, src)
        # Hold replies, never the receiving loop. The order in which the NAT
        # sees outbound datagrams must not depend on STUN response latency.
        delay = (.106, .098, .212)[self.responses % 3]
        if sock == self.services[1]:
            delay = .25
            if self.case == "late-survey" and self.generation == 1 and self.tags.get(src) == "B":
                # Delay each transaction beyond its first retransmission.
                delay = 1.10
            if self.case == "wan-basic":
                # A plain RFC 8489 mapping response without RFC 5780 extras.
                reply = reply[:2] + b"\x00\x0c" + reply[4:32]
            if self.case in WAN_LOSS and len(self.sockets["B"]) > SEED + 1 and not self.service_drops:
                self.dropped_binding = (sock, src, reply[8:20])
                self.service_drops += 1
                return
        self.responses += 1
        heapq.heappush(self.pending, (time.monotonic() + delay, self.responses, sock, reply, src))

    def peer(self, sock, packet, src):
        if self.case in AUTH_SEED and self.tags[src] == "A":
            if sock is self.expected:
                # Only an authenticated source can replace the measured port.
                assert packet.startswith(b"NLP3") and self.measured_asks < 3
                self.measured_asks += 1
                return
            assert self.tx["B", "marker"] and sock is self.direct
        if self.case == "both-vary":
            # No packets reach either advertised seed. No unmeasured
            # destination or business data may be used for this attempt.
            assert packet.startswith(b"NLP3") and len(packet) == 64
            assert sock in self.announced and self.tags[src] != self.tags[self.outside[sock]]
            assert sock == self.public_map[4 if self.tags[src] == "A" else 2]
            self.tx[self.tags[src], "marker"] += 1
            return
        # Deliver an authentic marker from the discarded binding during
        # the next attempt. It must not steer the anchor to the stale port.
        if self.case in BUSY_LIVE and not self.late_marker:
            assert packet.startswith(b"NLP3") and not self.late_marker
            self.late_marker = (self.mapping(src, sock), packet, self.outside[sock])
        super().peer(sock, packet, src)

    def delay_peer(self, mapping, packet, dest):
        if self.case not in THROTTLED | {"motion-5ms-slow", "motion-5ms-cut", "motion-5ms-files"}:
            return super().delay_peer(mapping, packet, dest)
        # Shape each direction independently. Keep the small SCTP packets
        # behind earlier packets on their path while letting reverse ACKs pass.
        assert mapping.getsockname()[0] == LOCAL and dest[0] in {LOCAL, "127.0.0.2"}
        rate = 135000
        if self.case in THROTTLED:
            rate = 220000 if getattr(self, "constrained", False) else 12500000
        when = max(time.monotonic(), self.paced.get(mapping, 0)) + len(packet) / rate
        self.paced[mapping] = when
        self.responses += 1
        heapq.heappush(self.pending, (when + self.peer_delay, self.responses, mapping, packet, dest))

    def loop(self):
        try:
            while not self.end.is_set():
                while self.pending and self.pending[0][0] <= time.monotonic():
                    _, _, service, reply, target = heapq.heappop(self.pending)
                    service.sendto(reply, target)
                wait = min(.02, max(0, self.pending[0][0] - time.monotonic())) if self.pending else .02
                for sock in select.select([*self.services, *self.outside, *self.blocked.values()], [], [], wait)[0]:
                    try:
                        data, src = sock.recvfrom(65535)
                    except ConnectionResetError:
                        continue
                    assert src[0] in (LOCAL, "127.0.0.2")
                    if sock in self.blocked.values():
                        self.normal.add(src[0])
                        if self.case == "late-ordinary" and self.auxiliary and src in self.blocked:
                            # Only after a secondary STUN probe reaches the
                            # NAT do ordinary checks start passing through.
                            target = next(addr for addr, port in self.blocked.items() if port == sock)
                            assert src[0] != target[0]
                            self.blocked[src].sendto(data, target)
                            continue
                        if self.case == "competition" and src[0] != LOCAL and (src, sock) not in self.ordinary_destinations:
                            self.ordinary_destinations.add((src, sock))
                            self.allocated += 1
                        continue
                    if sock in self.services and len(data) > 20:
                        self.ordinary(src, sock, data)
                        continue
                    if src not in self.inside:
                        assert sock in self.services
                        # A validated cached model and the measured-only path
                        # both go directly from block zero to the two seeds.
                        first_slots = 8 if self.case == "repeat-first" else 4
                        fast = (self.case in {"stable", "both-vary"} or
                                (self.case in IRREGULAR | {"remember", "remember-live", "new-binding"}
                                 and self.generation == 2))
                        if (fast and len(self.sockets["B"]) == first_slots and src not in self.anchor_probes and
                                len(self.anchor_probes) == (8 if self.repeat_anchor else 4 * self.generation)):
                            self.sockets["B"].extend([None] * (SEED - first_slots))
                        incomplete = self.case in {"late-survey", "partial-control"} and len(self.sockets["B"]) == SEED
                        if self.generation == 1 and (self.mapping_changed or incomplete):
                            expected = 20 if self.mapping_changed else 24
                            assert not self.tx and not self.sockets["A"] and self.auxiliary == expected
                            assert len(self.sockets["B"]) == expected
                            self.generation = 2
                            self.block_base += 256
                            self.sockets["B"].clear()
                            self.public_map.clear()
                        if self.mode == "mismatch" and len(self.sockets["B"]) == FIRST_LIVE + 4:
                            self.retry_live()
                        if src[0] == self.anchor_address and len(self.sockets["B"]) < SEED:
                            self.anchor_probe(sock, data, src)
                            continue
                        if (self.case in IRREGULAR | {"disturbed", "mesh-preempt"} and
                                self.generation == 1 and len(self.sockets["B"]) == first_slots):
                            assert not self.tx and not self.sockets["A"]
                            self.generation = 2
                            self.block_base += 256
                            self.sockets["B"].clear()
                            self.public_map.clear()
                        if self.case in BUSY_CONTROL and self.generation == 1 and len(self.sockets["B"]) == 8:
                            assert not self.tx and not self.sockets["A"]
                            # Repeating just the second block must keep the
                            # first rotation, unlike restarting the survey.
                            del self.sockets["B"][4:]
                            self.generation = 2
                            self.block_base += 256
                            self.public_map.clear()
                        if len(self.sockets["B"]) == SEED:
                            self.got_code = True
                        self.create(src, "A" if src[0] == self.anchor_address else "B")
                    if sock in self.services:
                        self.binding(sock, data, src)
                        continue
                    if self.cut:
                        if not data.startswith(b"NLP3") or (self.outage and time.monotonic() < self.outage + 20):
                            self.lost = True
                            continue
                        self.cut = False
                    self.peer(sock, data, src)
        except BaseException as e:
            self.events.put(("error", e))

    def exercise(self, exe):
        env = os.environ.copy()
        if self.case in MOTION | DAMAGED | {"relay-quality"}:
            exe = exe.with_name("native_motion_test.exe").resolve(strict=True)
        if self.case.startswith("mesh"):
            exe = exe.with_name("native_mesh_test.exe").resolve(strict=True)
        env["NESTLINK_FIXTURE_MODE"] = "auto" if self.case in WAN - MOTION - {"auto-wlan", "one-site"} else self.case
        if self.case in SWAP:
            env["NESTLINK_FIXTURE_MODE"] = "reverse-host"  # WLAN host, Ethernet viewer
        env["NESTLINK_FIXTURE_PRIMARY"] = str(self.services[0].getsockname()[1])
        env["NESTLINK_FIXTURE_SECONDARY"] = str(self.services[1].getsockname()[1])
        if self.case in WLAN_DNS:
            env["NESTLINK_FIXTURE_MODE"] = "dns-wlan"
            env["NESTLINK_FIXTURE_WLAN_DNS"] = str(WLAN_DNS[self.case])
        if self.case == "one-site":
            # A second name resolving to the same endpoint cannot supply
            # an independent comparison. Both peers must start at the seed.
            env["NESTLINK_FIXTURE_SECONDARY"] = env["NESTLINK_FIXTURE_PRIMARY"]
            self.sockets["B"].extend([None] * SEED)
        if self.case in {"ordinary", "standard", "motion-switch", "relay-lan", "guest-lan"} | DAMAGED:
            env["NESTLINK_FIXTURE_LAN"] = "1"
        if self.case == "wan-stall":
            env["NESTLINK_FIXTURE_STALL"] = "1"
        if self.case == "quiet":
            env["NESTLINK_FIXTURE_QUIET"] = "1"
        if self.case in {"files-blocked", "relay-auto"} or self.case in SUCCESS - {"rebuild-loss"}:
            env["NESTLINK_FIXTURE_WAN"] = "1"
        if self.proxy:
            env["NESTLINK_FIXTURE_PROXY"] = str(self.proxy.server_address[1])
        before = {}
        detail_size = None
        with subprocess.Popen([str(exe)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace", env=env) as child:
            timeout = threading.Timer(245, child.kill)
            timeout.start()
            try:
                for line in child.stdout:
                    if line.startswith("detail ") and " keys=" in line:
                        detail_size = line.split()[1]
                    if line.strip() in {"THROTTLE", "DRAIN"}:
                        self.constrained = line.strip() == "THROTTLE"
                    if line.strip() in {"CUT", "RESUME", "OUTAGE"}:
                        before = self.tx.copy()
                        self.cut = line.strip() != "RESUME"
                        if line.strip() == "OUTAGE":
                            self.outage = time.monotonic()
                    print(line.rstrip(), flush=True)
                    if not self.events.empty():
                        raise self.events.get()[1]
                status = child.wait(timeout=5)
            finally:
                timeout.cancel()
                if child.poll() is None:
                    child.kill()
                    child.wait()
        print("ordinary emitters", len(self.normal), "paired bindings", len(self.sockets["A"]),
              len(self.sockets["B"]), "secondary", self.auxiliary, self.anchor_auxiliary,
              "traffic", dict(self.tx), flush=True)
        if not self.events.empty():
            raise self.events.get()[1]
        if status and self.allocations:
            print("NAT allocation history (order, binding, site)", self.allocations, flush=True)
        assert status == 0
        if self.case.startswith("motion-15ms"):
            expected = "3840x2160" if self.case.endswith("-4k") else "2560x1440"
            assert detail_size == expected, "missing detail measurement: rebuild native_motion_test"
        if self.case in {"relay-only", "guest-access", "relay-quality"}:
            assert not self.normal, "forced relay gathered UDP candidates"
        no_mapping = {"ordinary", "standard", "assist-denied", "relay-only", "relay-lan",
                      "guest-access", "guest-lan", "relay-quality"}
        if self.case not in no_mapping | DAMAGED:
            assert self.normal == {LOCAL, "127.0.0.2"}
        if self.case in NO_EXTRA:
            assert not self.tx and not self.auxiliary and not self.anchor_probes and not self.transactions
        elif self.case in ORDINARY_WINS:
            assert 0 < self.auxiliary < 24 and not self.tx and not self.a_targets
        elif self.case == "both-vary":
            assert not self.ice and not self.winners and self.auxiliary == 4
            assert self.anchor_auxiliary == (8 if self.repeat_anchor else 4)
            assert self.tx["A", "marker"] == self.tx["B", "marker"] == 3
        elif self.case in {"mismatch", "silent", "cancel"}:
            assert not self.ice and not self.winners
            if self.case == "silent":
                assert self.tx["A", "marker"] == 3 and len(self.a_targets) == 1
            else:
                assert not self.a_targets
            if self.case == "mismatch":
                assert self.generation == 4 and self.tx["B", "marker"] == 4
        else:
            sender = SEED if self.case in SEED_PROOF else SENDER
            assert self.ice == {("A", 0), ("B", sender)}
            if self.case == "one-site":
                assert not self.auxiliary and not self.anchor_probes
                assert self.requests == {("A", 0, 0): 2, ("B", SEED, 0): 2}
            else:
                assert self.auxiliary
            if self.case == "stable":
                assert self.auxiliary == self.anchor_auxiliary == 4
            if self.case == "late-survey":
                assert self.generation == 2 and self.auxiliary == 50
            if self.case in AUTH_SEED:
                assert self.generation == 2 and self.anchor_auxiliary == 8
                assert self.auxiliary == {"irregular": 8, "repeat-first": 16, "partial-control": 48}[self.case]
                assert self.direct != self.expected and self.a_targets == {self.direct}
            assert len(self.winners) == 2 and len(self.a_targets) == 1
            if self.case in RECOVERY:
                assert before and not self.cut and (self.case == "resume" or self.lost)
                assert all(self.tx[side, "marker"] > before[side, "marker"] for side in "AB")
                if self.case == "rebuild-loss":
                    assert self.generation == 1 and self.auxiliary == 26
                else:
                    if self.case == "outage":
                        assert self.silenced and time.monotonic() >= self.outage + 20
                    elif self.case == "new-binding":
                        assert self.generation == 2 and self.auxiliary == 32
                    else:
                        assert len(self.blocked) == 2, "unnecessary fresh ICE discovery"
                    assert all(self.tx[side, "ice"] > before[side, "ice"] for side in "AB")
            if self.case == "motion-5ms-cut":
                assert self.lost
            if self.case == "loss":
                assert self.dropped
            if self.case in WAN_LOSS:
                assert self.service_drops == 1 and self.retried_binding
            if self.case == "remember":
                assert self.generation == 2 and self.auxiliary == 32
            if self.case == "remember-change":
                assert self.generation == 2 and self.auxiliary == 52
            if self.case == "remember-live":
                assert self.generation == 4 and self.auxiliary == 60
            if self.case in {"disturbed", "busy-control"}:
                assert self.generation == 2 and self.auxiliary == 30
            if self.case in BUSY_LIVE:
                assert self.generation == (3 if self.case in BUSY_CONTROL else 2)
                assert self.auxiliary == (32 if self.case in BUSY_CONTROL else 28) and self.late_marker
            if self.case in SWAP | {"anchor-loss", "auto-wlan"}:
                assert len(self.anchor_probes) == 4
                assert self.anchor_auxiliary == (8 if self.case == "anchor-loss" else 4)
            if self.case in WLAN_DNS:
                assert not self.anchor_probes
            if self.case == "mesh-wait-recheck":
                assert self.mapping_changed and self.generation == 2
                assert self.anchor_auxiliary == 8 and self.auxiliary == 20 + 26
            if self.case == "mesh-preempt":
                assert self.generation == 2 and 26 < self.auxiliary < 30
            if self.case == "competition":
                assert self.ordinary_destinations and self.allocated > 256
            if self.case == "sustain" and self.media_link:
                print("deliberate channel drops", dict(self.loss), flush=True)
                assert all(self.loss[side] > 0 for side in "AB")
        print("PASS transport", "both-vary-repeat" if self.repeat_anchor else self.case, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--mode", choices=sorted(PAIRED), required=True)
    parser.add_argument("--media-link", action="store_true")
    args = parser.parse_args()
    assert sys.platform == "win32" and __debug__ and args.exe.name == "native_pair_test.exe"
    print("start", args.mode, flush=True)
    with ExitStack() as resources:
        lab = NativeLab(resources, args.mode, args.media_link)
        try:
            lab.exercise(args.exe.resolve())
        finally:
            lab.finish()
