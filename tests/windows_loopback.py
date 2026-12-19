"""Test the native client, Caddy and Ubuntu with local HTTP and WebSocket apps."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import http.server
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

from websockets.sync.client import connect
from websockets.sync.server import serve

URL = urllib.parse.urlparse(os.environ["NESTLINK_TEST_URL"])
SITE = "e2e.tunnel.console.example.test"
assert URL.scheme == "http" and URL.hostname == "127.0.0.1"
PORT = int(os.getenv("NESTLINK_TEST_HTTPS", "19242"))


class Local(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.headers.get("X-NestLink-Gateway") or self.headers.get("X-NestLink-IP"):
            self.send_error(400)
            return
        self.connection.settimeout(12)
        expected = int(self.headers["Content-Length"])
        data = self.rfile.read(expected)
        if len(data) != expected or self.headers.get("X-Forwarded-Proto") != "https":
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data[::-1])


@contextmanager
def publish(exe, port, count):
    env = {**os.environ, "NESTLINK_TEST_PORT": str(port), "NESTLINK_TEST_VISITORS": str(count)}
    child = subprocess.Popen([exe], env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "PUBLISHED"
        yield
        assert child.wait(timeout=20) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def echo(ws):
    assert not ws.request.headers.get("X-NestLink-Gateway")
    for message in ws:
        ws.send(message)


def check(exe):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cafile=os.environ["NESTLINK_TEST_CA"])

    def upload(size):
        conn = http.client.HTTPConnection(SITE, timeout=30)
        try:
            conn.sock = socket.create_connection(("127.0.0.1", PORT), timeout=30)
            conn.sock = tls.wrap_socket(conn.sock, server_hostname=SITE)
            sent = os.urandom(size)
            conn.request("POST", "/echo", sent, {"Host": SITE})
            result = conn.getresponse()
            body = result.read()
            assert result.status == 200 and body == sent[::-1], (result.status, len(body))
        finally:
            conn.close()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Local) as local:
        threading.Thread(target=local.serve_forever, daemon=True).start()
        try:
            sizes = (1, 32767, 32769, 1024 * 1024, 3 * 1024 * 1024)
            with publish(exe, local.server_port, len(sizes)), ThreadPoolExecutor(5) as pool:
                # Issue the certificate once before the concurrency check.
                upload(sizes[0])
                list(pool.map(upload, sizes[1:]))
        finally:
            local.shutdown()
    print("PASS: HTTP concurrent uploads, complete responses and gateway header removal", flush=True)
    with serve(echo, "127.0.0.1", 0, compression=None, ping_interval=None) as local:
        threading.Thread(target=local.serve_forever, daemon=True).start()
        with publish(exe, local.socket.getsockname()[1], 1):
            sock = socket.create_connection(("127.0.0.1", PORT), timeout=15)
            addr = "wss://" + SITE + "/live"
            with connect(addr, sock=sock, ssl=tls, proxy=None, compression=None,
                         ping_interval=None, close_timeout=5) as ws:
                ws.send("双向消息")
                assert ws.recv(timeout=8) == "双向消息"
                time.sleep(int(os.getenv("NESTLINK_TEST_IDLE", "0")))
                payload = os.urandom(98305)
                ws.send(payload)
                assert ws.recv(timeout=8) == payload
    print("PASS: TLS-verified WebSocket upgrade, text, binary and close")


if __name__ == "__main__":
    check(sys.argv[1])
