"""Simulated mappings, per-endpoint filtering and media delay on loopback only."""
from collections import Counter
import queue
import socket
import struct
import threading
import time

LOCAL = "127.0.0.1"
COOKIE = b"\x21\x12\xa4\x42"
CONTROLS = 6
SEED = 4 * CONTROLS
FIRST_LIVE = SEED + 1
MARKER = (CONTROLS + 1) % 3
SENDER = FIRST_LIVE + MARKER


class SequenceLab:
    """Record the endpoints used by both runtimes, including retries."""
    peer_delay = .037
    drop_every = 197
    anchor_address = LOCAL

    def __init__(self, stack, mode, media_link=False):
        self.mode = mode
        self.stack = stack
        self.services = [self.bind() for _ in range(3)]
        self.end = threading.Event()
        self.events = queue.Queue()
        self.inside = {}
        self.outside = {}
        self.tags = {}
        self.exits = {}
        self.announced = set()
        self.service_drops = self.auxiliary = self.blocks = 0
        self.path_appeared = False
        self.forwards = []
        self.media_link = media_link
        self.loss = Counter()
        self.delayed = queue.Queue(maxsize=1024)
        self.sockets = {"A": [], "B": []}
        self.public_map = {}
        self.return_path = {}
        self.tx = Counter()
        self.requests = Counter()
        self.ice = set()
        self.winners = set()
        self.got_code = False
        self.block_base = 0
        self.a_targets = set()
        self.expected = None
        self.direct = None
        self.hidden = None
        self.b_sender = None
        self.dropped = False
        self.transactions = set()
        # Allow a fixture to advance through three mappings without sharing
        # the next block with a second concurrent loopback test.
        for index in range(96, 160, 4):
            try:
                self.bind(index * 256)
            except OSError:
                continue
            self.block_base = index * 256
            break
        assert self.block_base
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()
        if self.media_link:
            self.wire = threading.Thread(target=self.deliver, daemon=True)
            self.wire.start()

    def bind(self, port=0):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((LOCAL, port))
        except OSError:
            s.close()
            raise
        return self.stack.enter_context(s)

    def deliver(self):
        """Pace only verified fixture peers on the two local loopback aliases."""
        try:
            while not self.end.is_set():
                try:
                    due, src, data, dst = self.delayed.get(timeout=.05)
                except queue.Empty:
                    continue
                assert src.getsockname()[0] == LOCAL and dst[0] in {LOCAL, "127.0.0.2"}
                delay = max(0, due - time.monotonic())
                if 0 < delay < .010:
                    # Event.wait uses a coarse tick on Windows. Python 3.11+
                    # uses a high-resolution waitable timer for time.sleep.
                    time.sleep(delay)
                elif delay:
                    self.end.wait(delay)
                if not self.end.is_set():
                    src.sendto(data, dst)
        except BaseException as err:
            self.events.put(("error", err))

    def finish(self):
        self.end.set()
        self.thread.join(3)
        if self.media_link:
            self.wire.join(3)
            assert not self.wire.is_alive()

    def create(self, src, tag):
        assert src[0] in (LOCAL, "127.0.0.2") and (src[0] == self.anchor_address) == (tag == "A")
        self.tags[src] = tag
        self.inside[src] = []
        self.exits[src] = {}
        self.sockets[tag].append(src)
        if tag == "A":
            assert self.got_code and len(self.sockets[tag]) == 1
        else:
            assert len(self.sockets[tag]) <= (FIRST_LIVE + 4 if self.got_code else SEED)

    def mapped(self, src, label):
        if label not in self.public_map:
            sock = self.bind(self.block_base + label)
            self.public_map[label] = sock
            self.outside[sock] = src
        sock = self.public_map[label]
        assert self.outside[sock] == src
        return sock

    def mapping(self, src, dst):
        entries = self.exits[src]
        if dst in entries:
            return entries[dst]
        role = self.tags[src]
        index = self.sockets[role].index(src)
        site = self.services.index(dst) if dst in self.services else None
        if role == "A":
            assert site in (0, None)
            exposed = self.mapped(src, 2)
        elif index == SEED:
            assert self.got_code and site == 0
            exposed = self.mapped(src, 4)
        else:
            live = index >= FIRST_LIVE
            group, pos = (CONTROLS, index - FIRST_LIVE) if live else divmod(index, 4)
            assert live == self.got_code
            if site is None:
                assert live and pos == MARKER, "marker and direct traffic must share their original binding"
            start = 24 + 32 * group
            # Assign fixture labels by slot, independent of reply arrival order.
            # The blank rotates. The only live marker follows the blank.
            blank = group % 3
            offset = 2 * pos - int(pos > blank)
            if self.mode == "mismatch" and live and pos == 3:
                offset += 1
            if site != 0:
                offset += 1
            stride = 2 if self.mode == "double" else 1
            label = start + stride * offset
            if site is None:
                self.b_sender = src
                self.expected = self.mapped(src, label)
                if self.mode == "auth-source":
                    self.hidden = self.expected
                    label += 15
                self.direct = self.mapped(src, label)
            exposed = self.mapped(src, label)
        entries[dst] = exposed
        return exposed

    def binding(self, sock, packet, src):
        role = self.tags[src]
        i = self.sockets[role].index(src)
        site = self.services.index(sock)
        assert site == 0 or (role == "B" and site == 1)
        assert packet[4:8] == COOKIE and len(packet) >= 20
        if len(packet) == 20:
            assert packet[8:] not in self.transactions
            self.transactions.add(packet[8:])
        self.requests[role, i, site] += 1
        assert packet[:2] == b"\x00\x01" and packet[4:8] == COOKIE
        exposed = self.mapping(src, sock)
        port = exposed.getsockname()[1]
        ip = 0x7f000001
        attr = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, ip ^ 0x2112a442)
        if sock == self.services[0]:
            self.announced.add(exposed)
        else:
            assert len(packet) == 20
            self.auxiliary += 1
            other = self.services[1 if sock == self.services[2] else 2]
            attr += struct.pack("!HHHHI", 0x802b, 8, 1, sock.getsockname()[1], 0x7f000001)
            attr += struct.pack("!HHHHI", 0x802c, 8, 1, other.getsockname()[1], 0x7f000002)
        reply = struct.pack("!HH", 0x101, len(attr)) + packet[4:20] + attr
        self.stun_reply(sock, reply, src)

    def stun_reply(self, sock, reply, src):
        sock.sendto(reply, src)

    def peer(self, sock, packet, src):
        role = self.tags[src]
        assert self.got_code and role != self.tags[self.outside[sock]]
        marker = packet[:4] == b"NLP3" and len(packet) == 64
        kind = "marker" if marker else "ice" if packet[4:8] == COOKIE else "channel"
        mapping = self.mapping(src, sock)
        self.tx[role, kind] += 1
        if role == "A":
            self.a_targets.add(sock)
            assert len(self.a_targets) == 1, "more than one peer destination"
            assert sock == self.direct
        else:
            assert sock in self.announced and self.outside[sock] == self.sockets["A"][0]
            assert src == self.b_sender and mapping == self.direct
        assert self.return_path.setdefault((mapping, sock), src) == src
        dest = self.return_path.get((sock, mapping))
        if self.mode == "auth-source" and role == "B" and not dest:
            dest = self.outside[sock]
        if not dest or self.mode == "silent" or (self.mode == "rebuild-loss" and self.path_appeared and marker):
            self.blocks += 1
            return
        assert dest != src and self.tags[dest] != role
        if self.mode == "loss" and marker and not self.dropped:
            self.dropped = True
            return
        if not marker:
            assert self.tx["A", "marker"] and self.tx["B", "marker"]
            assert self.mode in {"auth-source", "unit", "double", "loss", "rebuild-loss"}
            self.ice.add((role, self.sockets[role].index(src)))
            self.winners.add((role, src, sock, mapping))
        if self.media_link and self.drop_every and kind == "channel" and self.tx[role, kind] % self.drop_every == 0:
            self.loss[role] += 1
            return
        self.forwards.append((src, dest, kind))
        self.path_appeared |= kind == "channel"
        if self.media_link:
            self.delay_peer(mapping, packet, dest)
        else:
            mapping.sendto(packet, dest)

    def delay_peer(self, mapping, packet, dest):
        self.delayed.put_nowait((time.monotonic() + self.peer_delay, mapping, packet, dest))
