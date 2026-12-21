"""Two local ICE peers behind simulated, port-restricted UDP mappings.

Only the loopback interface is used. The fixture learns endpoints exclusively
from Binding requests and never forwards to an address from a packet body.
"""
import contextlib
import select
import socket
import struct
import threading
from types import SimpleNamespace


@contextlib.contextmanager
def translated_ports():
    with contextlib.ExitStack() as stack:
        def listen():
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", 0))
            return sock

        stun = listen()
        result = SimpleNamespace(port=stun.getsockname()[1], count=0, forwarded=0, blocked=0,
                                 expire=threading.Event(), block_peers=threading.Event())
        inside, outside, attempted, expired = {}, {}, set(), set()
        stop = threading.Event()

        def translate():
            while not stop.is_set():
                if result.expire.is_set():
                    # Keep old sockets open and silently drop packets to them.
                    expired.update(outside)
                    inside.clear()
                    attempted.clear()
                    result.expire.clear()
                for incoming in select.select([stun, *outside], [], [], .1)[0]:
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
                            result.count += 1
                        port = inside[sender].getsockname()[1]
                        address = struct.pack("!HHHHI", 0x20, 8, 1, port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
                        stun.sendto(struct.pack("!HH", 0x101, 12) + packet[4:20] + address, sender)
                    elif sender in inside and outside[incoming] != sender:
                        peer = outside[incoming]
                        attempted.add((sender, peer))
                        if result.block_peers.is_set() or (peer, sender) not in attempted:
                            result.blocked += 1
                            continue
                        inside[sender].sendto(packet, peer)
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
    import sys
    from urllib.parse import urlsplit

    target = urlsplit(os.environ["NESTLINK_TEST_URL"])
    assert target.scheme == "http" and target.hostname == "127.0.0.1"
    with translated_ports() as mapped:
        fixture = {**os.environ, "NESTLINK_TEST_MAPPING_PORT": str(mapped.port)}
        subprocess.run([sys.argv[1]], check=True, timeout=55, env=fixture)
        assert mapped.count >= 2 and mapped.forwarded > 0 and mapped.blocked > 0
    print("PASS: two native WebRTC endpoints with mapped-only candidates and bidirectional UDP")
