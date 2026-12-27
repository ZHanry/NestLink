"""Compare a Windows HTTPS publisher over a delayed loopback link. No OS network changes."""
import argparse
import collections
from contextlib import contextmanager
import http.client
import http.server
import os
import select
import socket
import socketserver
import ssl
import statistics
import threading
import time

import windows_loopback as test


@contextmanager
def delayed_gateway(one_way):
    # Simulate propagation on the publisher leg only. Schedule each TCP read
    # independently so adjacent writes do not incur artificial extra RTTs.
    idle = set()
    lock = threading.Lock()

    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(("127.0.0.1", test.URL.port), timeout=20) as target:
                incoming = {target: self.request, self.request: target}
                queue = collections.deque()
                first = True
                try:
                    while incoming or queue:
                        while queue and queue[0][0] <= time.monotonic():
                            _, dst, block = queue.popleft()
                            if block:
                                dst.sendall(block)
                            else:
                                dst.shutdown(socket.SHUT_WR)
                        wait = max(0, queue[0][0] - time.monotonic()) if queue else .25
                        if not incoming:
                            time.sleep(wait)
                            continue
                        for src in select.select(list(incoming), [], [], wait)[0]:
                            data = src.recv(65536)
                            if src is self.request:
                                with lock:
                                    if first and data.startswith(b"GET /api/v1/stream "):
                                        idle.add(src)
                                    else:
                                        idle.discard(src)
                                    first = False
                            queue.append((time.monotonic() + one_way, incoming[src], data))
                            if not data:
                                del incoming[src]
                except OSError:
                    pass
                finally:
                    with lock:
                        idle.discard(self.request)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    def check_idle(count, drop=False):
        with lock:
            assert len(idle) == count, ("idle streams", len(idle), count)
            if drop:
                for stream in idle:
                    stream.shutdown(socket.SHUT_RDWR)

    with Server(("127.0.0.1", 0), Proxy) as proxy:
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        original = os.environ["NESTLINK_TEST_URL"]
        try:
            os.environ["NESTLINK_TEST_URL"] = "http://127.0.0.1:" + str(proxy.server_address[1])
            yield check_idle
        finally:
            os.environ["NESTLINK_TEST_URL"] = original
            proxy.shutdown()


def measure(exe, delay, faults=False):
    seen = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            started = time.monotonic()
            assert not self.headers.get("X-NestLink-Gateway")
            assert self.headers.get("X-Forwarded-Proto") == "https"
            assert self.headers.get("Cookie") == "sample=" + self.path
            data = self.rfile.read(int(self.headers["Content-Length"]))
            assert data == self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            seen.append((started, time.monotonic(), self.path))
            self.wfile.write(data)

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cafile=os.environ["NESTLINK_TEST_CA"])
    count = 7
    results = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site) as local, delayed_gateway(delay) as idle:
        threading.Thread(target=local.serve_forever, daemon=True).start()
        try:
            with test.publish(exe, local.server_port, count):
                for i in range(count):
                    if faults and i in (2, 4):
                        idle(1, drop=i == 2)
                        time.sleep(.3 if i == 2 else 5)
                        idle(0)
                    client = http.client.HTTPConnection(test.SITE, timeout=18)
                    try:
                        sock = socket.create_connection(("127.0.0.1", test.PORT), timeout=18)
                        client.sock = tls.wrap_socket(sock, server_hostname=test.SITE)
                        before = time.monotonic()
                        path = "/sample-" + str(i)
                        client.request("POST", path, path.encode(), headers={
                            "Host": test.SITE, "Cookie": "sample=" + path})
                        response = client.getresponse()
                        assert response.status == 200 and response.read() == path.encode(), (i, response.status)
                        end = time.monotonic()
                        start, reply, name = seen[i]
                        assert name == path and len(seen) == i + 1
                        results.append(tuple(round(x * 1000, 1) for x in
                                             (start - before, reply - start, end - reply, end - before)))
                    finally:
                        client.close()
                    time.sleep(.2)
            if faults:
                idle(0)
        finally:
            local.shutdown()
    assert len(seen) == count
    med = tuple(round(statistics.median(samples), 1) for samples in zip(*results[1:]))
    print("PASS: HTTPS POST, delay per direction %d ms, to app/app/return/total (ms)" % (delay * 1000),
          "first", results[0], "median of next 6", med, flush=True)
    if faults:
        print("PASS: one idle stream, abrupt loss, expiry, distinct cookies, no duplicate requests")
    return med


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe")
    parser.add_argument("delay", type=float, nargs="?", default=.05)
    parser.add_argument("--faults", action="store_true")
    args = parser.parse_args()
    measure(args.exe, args.delay, args.faults)
