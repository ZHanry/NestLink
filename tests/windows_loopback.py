"""Test the native client, Caddy and Ubuntu with local HTTP and WebSocket apps."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import http.server
import json
import re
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
SITE = "e2e.tunnel.console.localhost"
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

    def upload(size, name=SITE, expected=200):
        conn = http.client.HTTPConnection(name, timeout=30)
        try:
            conn.sock = socket.create_connection(("127.0.0.1", PORT), timeout=30)
            conn.sock = tls.wrap_socket(conn.sock, server_hostname=name)
            sent = os.urandom(size)
            conn.request("POST", "/echo", sent, {"Host": name})
            result = conn.getresponse()
            body = result.read()
            assert result.status == expected, (result.status, len(body))
            if expected == 200:
                assert body == sent[::-1]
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
    if len(sys.argv) > 2:
        delayed_site(sys.argv[2], upload)


def delayed_site(exe, upload):
    from network_link import request, version
    from secure import Identity

    key = Identity().public
    account = request("/api/v1/login", dict(version=version, name="Site check", web=True, user="admin",
                      password=os.environ["NESTLINK_TEST_PASSWORD"], publicKey=key))
    with connect(f"ws://127.0.0.1:{URL.port}/api/v1/link", proxy=None, close_timeout=2) as ws, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Local, bind_and_activate=False) as local:
        def send(op, **data):
            ws.send(json.dumps(dict(op=op, **data)))

        def state(active, paused=False, deleted=False):
            for _ in range(24):
                message = json.loads(ws.recv(timeout=15))
                assert message["op"] != "error", message.get("code")
                if message["op"] == "state":
                    row = next((r for r in message["tunnels"] if r["label"] == label), None)
                    if deleted and not row:
                        return
                    if row and not deleted and row["active"] == active and row["paused"] == paused:
                        assert row["protocol"] == "https" and row["port"] == local.server_port
                        return dict(id=row["id"], revision=row["revision"])
            raise AssertionError("site state")

        send("auth", version=version, publicKey=key, token=account["token"])
        local.server_bind()
        env = {**os.environ, "NESTLINK_TEST_WEBSITE_PORT": str(local.server_port)}
        child = subprocess.Popen([exe], env=env, stdout=subprocess.PIPE, text=True)
        try:
            label = child.stdout.readline().strip()
            assert re.fullmatch("site-[0-9a-f]{8}", label), label
            name = label + ".tunnel.console.localhost"
            route = state(False)
            try:
                upload(1, name)
            except ssl.SSLError:
                pass
            else:
                raise AssertionError("certificate issued before the local HTTP listener started")
            local.server_activate()
            threading.Thread(target=local.serve_forever, daemon=True).start()
            try:
                assert state(True) == route
                upload(65537, name)
                send("pause_route", paused=True, **route)
                assert state(False, True) == route
                upload(1, name, 404)
                send("pause_route", paused=False, **route)
                assert state(True) == route
                upload(320, name)
                send("unpublish", id=route["id"])
                state(False, deleted=True)
                upload(1, name, 404)
                assert child.wait(timeout=12) == 0
            finally:
                local.shutdown()
            send("logout")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    print("PASS: native port-only HTTP, late listener, on-demand TLS, pause, resume and deletion")


if __name__ == "__main__":
    check(sys.argv[1])
