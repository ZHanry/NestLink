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

from sequence_pair import SequenceLab, SEED, SENDER, LOCAL, COOKIE

RECOVERY = {"recovery", "rebuild-loss", "resume", "readonly", "sustain", "outage"}
DAMAGED = {"motion-repair", "motion-lost", "motion-first", "motion-ack", "motion-delay",
           "motion-frozen"}
MOTION = {"motion", "motion-4k", "motion-pause", "motion-5ms", "motion-5ms-4k", "motion-switch"}
WAN_LOSS = {"wan-loss", "wan-stall"}
WAN = {"wan", "wan-basic"} | MOTION | WAN_LOSS
SUCCESS = {"unit", "reverse-host", "auth-source", "loss", "churn", "quiet", "auto", "manual",
           "assist", "mesh", "remember", "remember-change", "competition", "disturbed", "mesh-wait", "mesh-preempt"} | RECOVERY | WAN
SINGLE = set()
NO_EXTRA = {"standard", "ordinary", "host-only", "viewer-only", "decline", "assist-denied"} | DAMAGED
ORDINARY_WINS = {"late-ordinary", "mid-decline"}
PAIRED = SUCCESS | NO_EXTRA | {"mismatch", "silent", "cancel"} | ORDINARY_WINS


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
        self.case = case
        if case.startswith("motion-5ms"):
            self.peer_delay, self.drop_every, media = .0025, 0, True
        self.blocked = {}
        self.pending = []
        self.responses = 0
        self.dropped_binding = None
        self.retried_binding = False
        self.cut = self.lost = False
        self.normal = set()
        self.ordinary_destinations = set()
        self.allocated = 220
        self.allocations = []
        self.binding_trace = []
        self.generation = 1
        self.outage = self.silenced = 0
        self.proxy = None
        if case == "outage":
            url = urlsplit(os.environ["NESTLINK_TEST_URL"])
            assert url.hostname == LOCAL and url.port
            self.proxy = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), SilentViewer))
            self.proxy.lab, self.proxy.target = self, url.port
        model = case if case in {"auth-source", "loss", "rebuild-loss", "mismatch", "silent"} else "unit"
        super().__init__(stack, model, media)
        if self.proxy:
            threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
            stack.callback(self.proxy.shutdown)

    def mapping(self, src, dst):
        if self.case == "disturbed" and self.generation == 1 and self.tags[src] == "B":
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

    def ordinary(self, src, service, data):
        # Give each ordinary ICE agent a genuine local mapped address, with
        # endpoint-dependent filtering which rejects packets at that port.
        assert service is self.services[0] and len(data) > 20 and data[4:8] == COOKIE
        if self.case.startswith("remember") and self.generation == 1 and self.path_appeared and src not in self.blocked:
            assert self.auxiliary == 26 and len(self.a_targets) == 1 and len(self.winners) == 2
            self.generation += 1
            if self.case == "remember-change":
                self.mode = "double"
            # A second call to the same device gets entirely different UDP
            # ports. The first call's sockets are retained but no longer routed.
            self.block_base += 256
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
        if src not in self.blocked:
            if self.case == "competition" and src[0] != LOCAL:
                self.allocated += 1
                self.blocked[src] = self.bind(self.block_base + self.allocated)
            else:
                self.blocked[src] = self.bind()
        port = self.blocked[src].getsockname()[1]
        mapped = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
        self.stun_reply(service, struct.pack("!HH", 0x101, len(mapped)) + data[4:20] + mapped, src)

    def binding(self, sock, packet, src):
        if len(packet) == 20 and packet[8:] in self.transactions:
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
        if self.case not in WAN:
            return super().stun_reply(sock, reply, src)
        # Hold replies, never the receiving loop. The order in which the NAT
        # sees outbound datagrams must not depend on STUN response latency.
        delay = (.106, .098, .212)[self.responses % 3]
        if sock == self.services[1]:
            delay = .25
            if self.case == "wan-basic":
                # A plain RFC 8489 mapping response without RFC 5780 extras.
                reply = reply[:2] + b"\x00\x0c" + reply[4:32]
            if self.case in WAN_LOSS and len(self.sockets["B"]) > SEED + 1 and not self.service_drops:
                self.dropped_binding = (sock, src, reply[8:20])
                self.service_drops += 1
                return
        self.responses += 1
        heapq.heappush(self.pending, (time.monotonic() + delay, self.responses, sock, reply, src))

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
                        if (self.case in {"disturbed", "mesh-preempt"} and self.generation == 1 and
                                len(self.sockets["B"]) == 4):
                            assert not self.tx and not self.sockets["A"]
                            self.generation = 2
                            self.block_base += 256
                            self.sockets["B"].clear()
                            self.public_map.clear()
                        if self.generation == 2 and self.case == "remember" and len(self.sockets["B"]) == 4:
                            # The unchanged model has one new complete block
                            # instead of six. Keep the subsequent slot IDs.
                            self.sockets["B"].extend([None] * (SEED - 4))
                        if len(self.sockets["B"]) == SEED:
                            self.got_code = True
                        self.create(src, "A" if src[0] == LOCAL else "B")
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
        if self.case in MOTION | DAMAGED:
            exe = exe.with_name("native_motion_test.exe").resolve(strict=True)
        if self.case.startswith("mesh"):
            exe = exe.with_name("native_mesh_test.exe").resolve(strict=True)
        env["NESTLINK_FIXTURE_MODE"] = "auto" if self.case in WAN - MOTION else self.case
        env["NESTLINK_FIXTURE_PRIMARY"] = str(self.services[0].getsockname()[1])
        env["NESTLINK_FIXTURE_SECONDARY"] = str(self.services[1].getsockname()[1])
        if self.case in {"ordinary", "standard", "motion-switch"} | DAMAGED:
            env["NESTLINK_FIXTURE_LAN"] = "1"
        if self.case == "wan-stall":
            env["NESTLINK_FIXTURE_STALL"] = "1"
        if self.case == "quiet":
            env["NESTLINK_FIXTURE_QUIET"] = "1"
        if self.case in SUCCESS - {"rebuild-loss"}:
            env["NESTLINK_FIXTURE_WAN"] = "1"
        if self.proxy:
            env["NESTLINK_FIXTURE_PROXY"] = str(self.proxy.server_address[1])
        before = {}
        with subprocess.Popen([str(exe)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace", env=env) as child:
            timeout = threading.Timer(245, child.kill)
            timeout.start()
            try:
                for line in child.stdout:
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
              len(self.sockets["B"]), "secondary", self.auxiliary, "traffic", dict(self.tx), flush=True)
        if not self.events.empty():
            raise self.events.get()[1]
        if status and self.allocations:
            print("NAT allocation history (order, binding, site)", self.allocations, flush=True)
        assert status == 0
        if self.case not in {"ordinary", "standard", "assist-denied"} | DAMAGED:
            assert self.normal == {LOCAL, "127.0.0.2"}
        if self.case in NO_EXTRA:
            assert not self.tx and not self.auxiliary and not self.transactions
        elif self.case in ORDINARY_WINS:
            assert 0 < self.auxiliary < 24 and not self.tx and not self.a_targets
        elif self.case in {"mismatch", "silent", "cancel"}:
            assert not self.ice and not self.winners
            if self.case == "silent":
                assert self.tx["A", "marker"] == 3 and len(self.a_targets) == 1
            else:
                assert not self.a_targets
        else:
            assert self.auxiliary and self.ice == {("A", 0), ("B", SENDER)}
            assert len(self.winners) == 2 and len(self.a_targets) == 1
            if self.case in RECOVERY:
                assert before and not self.cut and (self.case == "resume" or self.lost)
                assert all(self.tx[side, "marker"] > before[side, "marker"] for side in "AB")
                if self.case != "rebuild-loss":
                    if self.case == "outage":
                        assert self.silenced and time.monotonic() >= self.outage + 20
                    else:
                        assert len(self.blocked) == 2, "unnecessary fresh ICE discovery"
                    assert all(self.tx[side, "ice"] > before[side, "ice"] for side in "AB")
            if self.case == "loss":
                assert self.dropped
            if self.case in WAN_LOSS:
                assert self.service_drops == 1 and self.retried_binding
            if self.case == "remember":
                assert self.generation == 2 and self.auxiliary == 32
            if self.case == "remember-change":
                assert self.generation == 2 and self.auxiliary == 52
            if self.case == "disturbed":
                assert self.generation == 2 and self.auxiliary == 30
            if self.case == "mesh-preempt":
                assert self.generation == 2 and 26 < self.auxiliary < 30
            if self.case == "competition":
                assert self.ordinary_destinations and self.allocated > 256
            if self.case == "sustain" and self.media_link:
                print("deliberate channel drops", dict(self.loss), flush=True)
                assert all(self.loss[side] > 0 for side in "AB")
        print("PASS transport", self.case, flush=True)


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
