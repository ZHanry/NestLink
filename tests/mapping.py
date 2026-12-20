"""Exercise TCP half-closes and UDP endpoint isolation over the real Windows tunnel client."""
import os
import socket
import subprocess
import sys
import threading
from contextlib import contextmanager
from urllib.parse import urlsplit

LOOP = "127.0.0.1"
assert urlsplit(os.environ["NESTLINK_TEST_URL"]).hostname == LOOP


@contextmanager
def mapping(protocol, port, count):
    env = {**os.environ, "NESTLINK_TEST_PORT": str(port), "NESTLINK_TEST_VISITORS": str(count),
           "NESTLINK_TEST_MAPPING": protocol}
    proc = subprocess.Popen([sys.argv[1]], env=env, text=True, stdout=subprocess.PIPE, stdin=subprocess.PIPE)
    try:
        assert proc.stdout.readline().strip() == "PUBLISHED"
        yield
        if protocol == "udp":
            proc.stdin.write("done\n")
            proc.stdin.flush()
        assert proc.wait(timeout=20) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def all_bytes(stream):
    chunks = []
    while True:
        part = stream.recv(16384)
        if not part:
            return b"".join(chunks)
        chunks.append(part)


def tcp():
    def reply():
        with local.accept()[0] as session:
            session.settimeout(15)
            session.sendall(b"ready")
            body = all_bytes(session)
            session.sendall(body[::-1])

    with socket.socket() as local:
        local.bind((LOOP, 0))
        local.listen()
        threading.Thread(target=reply, daemon=True).start()
        with mapping("tcp", local.getsockname()[1], 1), \
                socket.create_connection((LOOP, int(os.getenv("NESTLINK_TEST_TCP", 19243))), 20) as visitor:
            assert visitor.recv(5) == b"ready"
            payload = os.urandom(2 * 1024 * 1024 + 17)
            visitor.sendall(payload)
            visitor.shutdown(socket.SHUT_WR)
            assert all_bytes(visitor) == payload[::-1]
    print("PASS: TCP server first, multi-frame transfer and half-close", flush=True)


def udp():
    def echo():
        while True:
            try:
                datagram, peer = local.recvfrom(65535)
                local.sendto(datagram[::-1], peer)
            except OSError:
                return

    def datagrams():
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    with datagrams() as local:
        local.bind((LOOP, 0))
        threading.Thread(target=echo, daemon=True).start()
        with mapping("udp", local.getsockname()[1], 2), datagrams() as first, datagrams() as second:
            for client in (first, second):
                client.settimeout(12)
                client.connect((LOOP, int(os.getenv("NESTLINK_TEST_UDP", 19244))))
            for size in (20, 1280, 7, 29):
                x, y = os.urandom(size), os.urandom(size)
                first.send(x)
                second.send(y)
                assert second.recv(65535) == y[::-1]
                assert first.recv(65535) == x[::-1]
    print("PASS: UDP preserved datagrams and independent return routes, pause disconnected clients")


if __name__ == "__main__":
    tcp()
    udp()
