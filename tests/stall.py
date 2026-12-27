"""Drop data on the test connection, leaving both TCP sockets open."""
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse

target = urlparse(os.environ["NESTLINK_TEST_URL"])
assert target.scheme == "http" and target.hostname == "127.0.0.1"
stall = threading.Event()
first_upgrade = threading.Event()


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("127.0.0.1", target.port), timeout=10) as upstream:
            upstream.settimeout(None)
            current = not stall.is_set()
            upgrading = threading.Event()

            def copy(source, dest):
                frozen = False
                header = b""
                try:
                    while data := source.recv(65536):
                        if frozen:
                            continue
                        if source is self.request and data.startswith(b"GET /api/v1/link "):
                            upgrading.set()
                        if source is upstream and upgrading.is_set() and not first_upgrade.is_set() and len(header)<4096:
                            header += data
                            if b" 101 " in header and b"\r\n\r\n" in header:
                                first_upgrade.set()
                                frozen = True
                                print("Holding first control handshake", flush=True)
                        if not current or not stall.is_set():
                            dest.sendall(data)
                except OSError:
                    pass
                finally:
                    if not frozen and (source is not upstream or not current or not stall.is_set()):
                        try:
                            dest.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

            incoming = threading.Thread(target=copy, args=(upstream, self.request), daemon=True)
            incoming.start()
            copy(self.request, upstream)
            incoming.join(timeout=4)


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as server:
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {**os.environ, "NESTLINK_TEST_STALL": "1", "NESTLINK_TEST_HANDSHAKE": "1",
           "NESTLINK_TEST_URL": f"http://127.0.0.1:{server.server_address[1]}"}
    proc = subprocess.Popen([sys.argv[1]], env=env, text=True, stdout=subprocess.PIPE)
    timer = threading.Timer(110, proc.kill)
    timer.start()
    try:
        auth = proc.stdout.readline().strip()
        print(auth, flush=True)
        assert auth.startswith("PASS: silent handshake")
        assert proc.stdout.readline().startswith("PASS: save before startup")
        assert proc.stdout.readline().strip() == "HOLD"
        started = time.monotonic()
        stall.set()
        print("Silent interruption started", flush=True)
        output = proc.stdout.read()
        print(output, "Elapsed", round(time.monotonic() - started, 1), "s")
        assert proc.wait() == 0 and "PASS: heartbeat" in output
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        server.shutdown()
