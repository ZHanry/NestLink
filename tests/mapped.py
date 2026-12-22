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
def translated_ports(changed=0, delay=0, noise=False, crossing=False):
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

            while not stop.is_set():
                if result.expire.is_set():
                    due.clear()
                    # Keep old sockets open and silently drop packets to them.
                    expired.update(outside)
                    inside.clear()
                    outgoing.clear()
                    server_only.clear()
                    attempted.clear()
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
                    if sender[0] != "127.0.0.1" or incoming in expired:
                        continue
                    if incoming is stun:
                        if len(packet) < 20 or packet[:2] != b"\x00\x01" or packet[4:8] != b"\x21\x12\xa4\x42":
                            continue
                        if sender not in inside:
                            if len(outside) >= 16:
                                continue
                            mapped = listen()
                            inside[sender] = mapped
                            outside[mapped] = sender
                            if len(server_only) < changed:
                                server_only.add(mapped)
                            result.count += 1
                            if noise:
                                # This must appear as an unknown source only. It is
                                # neither an ICE response nor a signal of reachability.
                                other.sendto(b"unrelated datagram", sender)
                        port = inside[sender].getsockname()[1]
                        address = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                        deliver(stun, struct.pack("!HH", 0x101, 12) + packet[4:20] + address, sender)
                    elif sender in inside and outside[incoming] != sender:
                        peer = outside[incoming]
                        if sender not in outgoing and inside[sender] in server_only:
                            outgoing[sender] = listen()
                            outside[outgoing[sender]] = sender
                        attempted.add((sender, peer))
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
                        deliver(outgoing.get(sender, inside[sender]), packet, peer)
                        result.forwarded += 1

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

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe")
    parser.add_argument("--mode", choices=("normal", "remap", "symmetric", "blocked", "delayed", "noise", "crossing"), default="normal")
    args = parser.parse_args()
    if args.mode == "crossing":
        with translated_ports(crossing=True) as lab:
            test = subprocess.run([args.exe, "--crossing", f"127.0.0.1:{lab.port}"], timeout=86)
            print("First mapped check skew by round (ms)", lab.skew_ms, flush=True)
            test.check_returncode()
            assert len(lab.skew_ms) == 3 and lab.skew_ms[2] < 80 <= min(lab.skew_ms[:2])
            assert lab.count == 6 and lab.forwarded > 0 and lab.blocked > 0
        raise SystemExit(0)
    target = urlsplit(os.environ["NESTLINK_TEST_URL"])
    assert target.scheme == "http" and target.hostname == "127.0.0.1"
    with translated_ports({"remap": 1, "symmetric": 16}.get(args.mode, 0),
                          delay=.105 if args.mode == "delayed" else 0,
                          noise=args.mode == "noise") as mapped:
        if args.mode == "blocked":
            mapped.block_peers.set()
        fixture = {**os.environ, "NESTLINK_TEST_MAPPING_PORT": str(mapped.port), "NESTLINK_TEST_NAT": args.mode}
        subprocess.run([args.exe], check=True, timeout=90, env=fixture)
        assert mapped.count >= 2 and mapped.blocked > 0
        if args.mode in ("blocked", "symmetric"):
            assert mapped.count >= 6 and not mapped.forwarded
            print("PASS: two native peers, no UDP path, bounded rounds and no application traffic", args.mode)
        else:
            assert mapped.forwarded > 0
            print("PASS: two native WebRTC endpoints with mapped-only candidates and bidirectional UDP", args.mode)
