"""Exercise the release binary against real loopback sockets on Ubuntu."""
import asyncio
import contextlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from websockets.legacy.client import connect

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
HOST = "console.example.test"
SITE = "music.tunnel." + HOST
KEY = secrets.token_hex(32)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def service(binary, home, port):
    db = home / "app.db"
    password = subprocess.check_output([binary, "--init", db], text=True).strip()
    web = home / "web"
    shutil.copytree(ROOT / "web", web)
    shutil.copy(ROOT / "brand/icon.svg", web / "icon.svg")
    config = home / "server.json"
    config.write_text(json.dumps(dict(database=str(db), web=str(web), gateway=KEY, port=port, domain=HOST)))
    server = subprocess.Popen([binary, "--config", config])
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("server exited early")
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    break
            except OSError:
                time.sleep(0.05)
        yield password
        assert server.poll() is None
    finally:
        server.terminate()
        server.wait(timeout=10)


def request(path, obj=None, host=HOST, key=True, more=None):
    httpc = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
    headers = {"Host": host, "Content-Type": "application/json"}
    if key:
        headers["X-NestLink-Gateway"] = KEY if key is True else key
    if more:
        headers.update(more)
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode() if obj is not None else None
    httpc.request("GET" if body is None else "POST", path, body, headers)
    res = httpc.getresponse()
    data = res.read()
    httpc.close()
    return res.status, data


def login(password, name, web=False, user="admin"):
    code, body = request("/api/login", dict(user=user, name=name, password=password, version=VERSION, web=web))
    assert code == 200, (code, body)
    return json.loads(body)


async def get(ws, op):
    for _ in range(30):
        msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
        if msg["op"] == op:
            return msg
        assert msg["op"] != "error", msg
    raise AssertionError("missing " + op)


async def send(ws, op, **kwargs):
    await ws.send(json.dumps(dict(op=op, **kwargs)))


def link(name="link"):
    return connect("ws://" + HOST + "/v1/" + name, host="127.0.0.1", port=PORT,
                   extra_headers={"X-NestLink-Gateway": KEY}, close_timeout=1)


async def attach(ws, session):
    await send(ws, "auth", version=VERSION, token=session["token"])
    assert (await get(ws, "welcome"))["id"] == session["id"]
    return await get(ws, "state")


async def public_site(host):
    await send(host, "publish", label="music", port=3000)
    entry = await get(host, "published")
    entry.pop("op")
    assert request("/", host=SITE)[0] == 404
    await send(host, "enable", **entry)
    await send(host, "ping")
    await get(host, "pong")
    assert request("/allow?domain=" + SITE, host="127.0.0.1:" + str(PORT), key=None)[0] == 200
    body = os.urandom(512 * 1024)
    visitor = asyncio.create_task(asyncio.to_thread(request, "/stream?x=1", body, SITE))
    ticket = await get(host, "stream")
    async with link("stream") as relay:
        await send(relay, "stream", ticket=ticket["ticket"])
        data = b""
        while b"\r\n\r\n" not in data:
            data += await asyncio.wait_for(relay.recv(), 6)
        head, payload = data.split(b"\r\n\r\n", 1)
        assert KEY.encode() not in head and head.startswith(b"POST /stream?x=1 HTTP/1.1")
        while len(payload) < len(body):
            payload += await asyncio.wait_for(relay.recv(), 6)
        assert payload == body
        await relay.send(b"HTTP/1.1 200 OK\r\nContent-Length: 524288\r\nConnection: close\r\n\r\n")
        for offset in range(0, len(body), 16384):
            await relay.send(body[offset:offset+16384])
        code, result = await visitor
        assert code == 200 and result == body
        await asyncio.wait_for(relay.wait_closed(), 4)
    await send(host, "unpublish", id=entry["id"])
    await send(host, "ping")
    await get(host, "pong")
    assert request("/", host=SITE)[0] == 404
    assert request("/allow?domain=" + SITE, host="127.0.0.1:" + str(PORT), key=None)[0] == 403


async def test(password):
    assert request("/health", key="bad")[0] == 403
    assert request("/health", more={"Origin": "https://" + SITE})[0] == 403
    assert request("/health")[0] == 200
    assert request("/", host=SITE)[0] == 404
    assert request("/api/login", dict(user="admin", password="bad", version=VERSION, name="pc"))[0] == 401
    one, two = login(password, "工作站"), login(password, "viewer")
    web = login(password, "browser", True)
    async with link() as a, link() as b, link() as w:
        await attach(a, one)
        await attach(b, two)
        state = await attach(w, web)
        assert state["admin"] and len(state["devices"]) == 2
        await send(a, "allow", enabled=True)
        await send(a, "ping")
        await get(a, "pong")
        await send(w, "ask", id=one["id"])
        invite = await get(a, "invite")
        sid = invite["sid"]
        assert invite["web"]
        assert (await get(w, "waiting"))["sid"] == sid
        await send(a, "answer", sid=sid, accept=True)
        assert (await get(a, "start"))["role"] == "host"
        assert (await get(w, "start"))["role"] == "viewer"
        frame = b"F" + sid.encode() + os.urandom(128000)
        await a.send(frame)
        while True:
            data = await asyncio.wait_for(w.recv(), 4)
            if isinstance(data, bytes):
                assert data == frame
                break
        await send(w, "seen", sid=sid)
        await get(a, "seen")
        await send(w, "input", sid=sid, kind="key", key=65, down=True)
        assert (await get(a, "input"))["key"] == 65
        await send(w, "end", sid=sid)
        await get(a, "ended")
        await send(a, "create", name="家")
        aa = await get(a, "assigned")
        await send(b, "join", network=aa["network"])
        bb = await get(b, "assigned")
        for ws, info in ((a, aa), (b, bb)):
            await send(ws, "ready", network=info["network"], ip=info["ip"])
            await send(ws, "ping")
            await get(ws, "pong")
        packet = b"P\x45\x00\x00\x1c" + bytes(4) + b"\x40\x11\x00\x00" + socket.inet_aton(aa["ip"]) + socket.inet_aton(bb["ip"]) + bytes(8)
        await a.send(packet)
        assert await asyncio.wait_for(b.recv(), 4) == packet
        await public_site(a)
        headers = {"Authorization": "Bearer " + web["token"]}
        change = dict(password=password, newPassword=secrets.token_hex(12))
        assert request("/api/users", {**change, "user": "guest"}, more=headers)[0] == 200
        assert request("/api/password", change, more=headers)[0] == 200
        await asyncio.wait_for(a.wait_closed(), 5)
        await asyncio.wait_for(b.wait_closed(), 5)
        async with link() as stale:
            await send(stale, "auth", token=one["token"], version=VERSION)
            assert (await get(stale, "error"))["code"] == "unauthorized"
        assert request("/api/login", dict(user="admin", password=password, version=VERSION, name="pc"))[0] == 401
        login(change["newPassword"], "desktop")
    print("PASS: authentication, web consent, frame pacing, input, IPv4, public HTTP streaming, revocation")


if __name__ == "__main__":
    PORT = port()
    with tempfile.TemporaryDirectory() as tmp, service(sys.argv[1], Path(tmp), PORT) as pwd:
        asyncio.run(asyncio.wait_for(test(pwd), timeout=60))
