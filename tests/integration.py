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

from websockets.exceptions import ConnectionClosed
from websockets.legacy.client import connect

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
HOST = "console.localhost"
SITE = "music.tunnel." + HOST
KEY = secrets.token_hex(32)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def service(binary, home, port, prepare=None):
    db = home / "app.db"
    password = subprocess.check_output([binary, "--init", db], text=True).strip()
    if prepare:
        prepare(db)
    web = home / "web"
    shutil.copytree(ROOT / "web", web)
    shutil.copy(ROOT / "brand/icon.svg", web / "icon.svg")
    config = home / "server.json"
    config.write_text(json.dumps(dict(database=str(db), web=str(web), gateway=KEY, port=port, domain=HOST, stunPort=28748)))
    with running(binary, config, port):
        yield password


@contextlib.contextmanager
def running(binary, config, port):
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
        else:
            raise TimeoutError("server did not start")
        yield
        assert server.poll() is None
    finally:
        server.terminate()
        server.wait(timeout=10)


def request(path, obj=None, host=None, key=True, more=None):
    httpc = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
    headers = {"Host": host or HOST, "Content-Type": "application/json"}
    if key:
        headers["X-NestLink-Gateway"] = KEY if key is True else key
        if host and host.endswith(".tunnel." + HOST):
            headers["X-Forwarded-Proto"] = "https"
    if more:
        headers.update(more)
        headers = {k: v for k, v in headers.items() if v is not None}
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode() if obj is not None else None
    httpc.request("GET" if body is None else "POST", path, body, headers)
    res = httpc.getresponse()
    data = res.read()
    httpc.close()
    return res.status, data


def login(password, name, web=False, user="admin"):
    public = "04" + secrets.token_hex(64)
    device = dict(publicKey=public) if web else dict(deviceKey=secrets.token_hex(32), publicKey=public)
    code, body = request("/api/v1/login", dict(user=user, name=name, password=password, version=VERSION, web=web, **device))
    assert code == 200, (code, body)
    return {**json.loads(body), "publicKey": public}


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
    return connect("ws://" + HOST + "/api/v1/" + name, host="127.0.0.1", port=PORT,
                   extra_headers={"X-NestLink-Gateway": KEY}, close_timeout=1)


async def attach(ws, session, stun_server=HOST + ":28748"):
    await send(ws, "auth", version=VERSION, token=session["token"], publicKey=session["publicKey"])
    hello = await get(ws, "welcome")
    assert hello["id"] == session["id"]
    assert hello["stunServer"] == stun_server and not hello["stunAddress"] and not hello["stunAddress6"]
    return await get(ws, "state")


async def public_site(host):
    await send(host, "publish", protocol="https", public=True, label="music", port=3000)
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


async def website_lifecycle(host):
    settings = dict(label="music", port=3000, protocol="https", public=True)
    for invalid in ({"public": False}, {"guard": secrets.token_hex(32)}, {"access": "legacy"},
                    {"source": "127.0.0.1"}, {"protocol": "http"}):
        await send(host, "publish", **{**settings, **invalid})
        assert (await get(host, "error"))["code"] == ("invalid" if "protocol" in invalid else "protection")

    def allowed(name=SITE):
        return request("/allow?domain=" + name, host="127.0.0.1:" + str(PORT), key=None)[0]

    await send(host, "publish", **settings)
    entry = await get(host, "published")
    assert "guard" not in entry and "access" not in entry
    entry.pop("op")
    assert allowed() == 403
    await send(host, "enable", **entry)
    await send(host, "ping")
    await get(host, "pong")
    assert allowed() == 200 and allowed("invalid." + SITE) == 403 and allowed(SITE + ".invalid") == 403
    assert request("/", host=SITE, key=False)[0] == 403
    for scheme in ("http", None):
        assert request("/", host=SITE, more={"X-Forwarded-Proto": scheme})[0] == 404
    headers = {"Cookie": "site=abc", "Authorization": "Bearer upstream", "X-NestLink-Access": "legacy",
               "X-NestLink-IP": "192.0.2.1"}
    visit = asyncio.create_task(asyncio.to_thread(request, "/page", host=SITE, more=headers))
    ticket = await get(host, "stream")
    async with link("stream") as stream:
        await send(stream, "stream", ticket=ticket["ticket"])
        head = await asyncio.wait_for(stream.recv(), 4)
        assert b"site=abc" in head and b"Bearer upstream" in head and b"x-nestlink" not in head.lower()
        await stream.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        assert await visit == (200, b"ok")
    await send(host, "check_route", id=entry["id"])
    query = await get(host, "check_route")
    await send(host, "route_health", id=query["id"], revision=query["revision"], health="http", status=200)
    while True:
        state = await get(host, "state")
        [site] = state["tunnels"]
        assert not site["restricted"] and "protected" not in site
        if site.get("health") == "http":
            assert site["status"] == 200
            break
    for pause in (True, False):
        await send(host, "pause_route", id=entry["id"], revision=entry["revision"], paused=pause)
        await send(host, "ping")
        await get(host, "pong")
        assert request("/", host=SITE)[0] == 404 and allowed() == 403
    await send(host, "enable", **entry)
    await send(host, "ping")
    await get(host, "pong")
    assert allowed() == 200
    await send(host, "publish", **{**entry, "port": 3030, "public": True})
    edited = await get(host, "published")
    assert edited["id"] == entry["id"] and edited["revision"] != entry["revision"]
    assert allowed() == 403
    await send(host, "enable", **entry)
    assert (await get(host, "error"))["code"] == "missing"
    await send(host, "unpublish", id=entry["id"])
    print("PASS: HTTPS only, public opt-in, header isolation, health, pause, edit and stale revision")


async def mappings(host):
    async def sync():
        await send(host, "ping")
        await get(host, "pong")

    async def tunnel():
        [row] = [t for t in (await get(host, "state"))["tunnels"] if t["id"] == entry["id"]]
        return row

    for protocol, port in (("tcp", 30015), ("udp", 30016)):
        settings = dict(protocol=protocol, outside=port, port=8030)
        await send(host, "publish", **settings)
        assert (await get(host, "error"))["code"] == "protection"
        await send(host, "publish", **settings, source="127.0.0.1")
        entry = await get(host, "published")
        entry.pop("op")
        await send(host, "enable", **entry)
        await sync()
        # Only a manual TCP check opens an ingress window. A local success must not settle it.
        watching = "waiting" if protocol == "tcp" else None
        healthy = "connected" if protocol == "tcp" else "udp"
        await send(host, "check_route", id=entry["id"])
        query = await get(host, "check_route")
        await send(host, "route_health", id=query["id"], revision=query["revision"], health=healthy)
        for health in ("checking", healthy):
            row = await tunnel()
            assert (row["health"], row.get("ingress")) == (health, watching), row
        target = ("127.0.0.1",port)
        socktype = socket.SOCK_STREAM if protocol=="tcp" else socket.SOCK_DGRAM
        with socket.socket(type=socktype) as blocked, socket.socket(type=socktype) as visitor:
            for s,src in ((blocked,"127.0.0.2"),(visitor,"127.0.0.1")):
                s.settimeout(3)
                s.bind((src,0))
                s.connect(target)
            # A rejected peer can get either a FIN or a reset if the kernel has unread data.
            if protocol == "tcp":
                with contextlib.suppress(ConnectionResetError, BrokenPipeError):
                    blocked.sendall(b"unauthorized")
                    assert await asyncio.to_thread(blocked.recv, 512) == b""
            else:
                blocked.send(b"unauthorized")
            visitor.send(b"permitted")
            ticket = await get(host,"stream")
            async with link("stream") as stream:
                await send(stream,"stream",ticket=ticket["ticket"])
                assert await asyncio.wait_for(stream.recv(),3)==b"permitted"
                await stream.send(b"accepted")
                assert await asyncio.to_thread(visitor.recv,512)==b"accepted"
                # The rejected and the served visitor both used loopback, which no firewall filters.
                await send(host, "allow", enabled=True)
                assert (await tunnel()).get("ingress") == watching
                if protocol=="tcp":
                    visitor.shutdown(socket.SHUT_WR)
                    assert await asyncio.wait_for(stream.recv(),3)==b""
                    await stream.send(b"finished")
                    assert await asyncio.to_thread(visitor.recv,512)==b"finished"
                else:
                    blocked.settimeout(.15)
                    try:
                        await asyncio.to_thread(blocked.recv, 512)
                    except socket.timeout:
                        pass
                    else:
                        raise AssertionError("unauthorized UDP response")
                    for packet in [b"",os.urandom(35000),os.urandom(65507)]:
                        visitor.send(packet)
                        assert await asyncio.wait_for(stream.recv(),3)==packet
                        await stream.send(packet)
                        assert await asyncio.to_thread(visitor.recv,65535)==packet
                await send(host,"pause_route",id=entry["id"],revision=entry["revision"],paused=True)
                row = await tunnel()
                assert row["paused"] and "ingress" not in row
                await asyncio.wait_for(stream.wait_closed(),3)
        await send(host,"unpublish",id=entry["id"])
        await sync()
    print("PASS: TCP/UDP source authorization, loopback excluded from ingress, half-close, datagram sizes and cancellation")


def binding():
    import struct
    for family, host, width, tag in [(socket.AF_INET, "127.0.0.1", 4, 1), (socket.AF_INET6, "::1", 16, 2)]:
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.connect((host, 28748))
            # Simulate a UDP proxy sending ICE traffic to the STUN endpoint.
            # Such checks cannot exhaust the real mapping request budget.
            for _ in range(16):
                check = bytes.fromhex("0001000c2112a442") + os.urandom(12)
                udp.send(check + struct.pack("!HHQ", 0x802a, 8, 1))
            request = bytes.fromhex("000100002112a442") + os.urandom(12)
            udp.send(request)
            for _ in range(17):
                result = udp.recv(1024)
                if result[4:20] == request[4:]:
                    break
            assert result[:4] == struct.pack("!HH", 0x101, 8 + width) and result[4:20] == request[4:]
            kind, size, af, port = struct.unpack("!HHHH", result[20:28])
            assert (kind, size, af) == (32, 4 + width, tag)
            assert port ^ 0x2112 == udp.getsockname()[1]
            ip = bytes(b ^ result[4+i] for i, b in enumerate(result[28:]))
            assert ip == socket.inet_pton(family, host)
    print("PASS: IPv4 and IPv6 binding, separate budget for misdelivered peer checks")


async def check_control_limits(session):
    # No live peer is involved. Each socket has an independent byte budget.
    marker = b"R" + b"0" * 16 + b"S2"
    limit = len(marker) + 24 + 32768
    for header, size, allowed in ((marker, limit + 1, 0), (marker, limit, 3),
                                  (b"R", limit, 3), (b"P", limit, 15)):
        async with link() as ws:
            await attach(ws, session)
            record = header + bytes(size - len(header))
            for _ in range(allowed):
                await ws.send(record)
            await send(ws, "ping")
            await get(ws, "pong")
            with contextlib.suppress(ConnectionClosed):
                for _ in range(2):
                    await ws.send(record)
            await asyncio.wait_for(ws.wait_closed(), 4)
    async with link() as ws:
        await attach(ws, session)
        await send(ws, "ping")
        await get(ws, "pong")
    print("PASS: bounded desktop and mesh signaling, obsolete frame limits and reconnect")


async def test(password):
    binding()
    assert request("/health", key="bad")[0] == 403
    assert request("/health", more={"Origin": "https://" + SITE})[0] == 403
    assert request("/health")[0] == 200
    assert request("/", host=SITE)[0] == 404
    assert request("/api/v1/login", dict(user="admin", password="bad", version=VERSION, name="pc"))[0] == 401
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
        await send(w, "ask", id=one["id"], nonce=secrets.token_hex(16))
        invite = await get(a, "invite")
        sid = invite["sid"]
        assert invite["web"]
        assert (await get(w, "waiting"))["sid"] == sid
        await send(a, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
        assert (await get(a, "start"))["role"] == "host"
        assert (await get(w, "start"))["role"] == "viewer"
        frame = b"R" + sid.encode() + b"S2" + os.urandom(256)
        await a.send(b"R" + sid.encode() + b"\x00" * 2048)  # legacy opaque data must be dropped
        await a.send(frame)
        while True:
            data = await asyncio.wait_for(w.recv(), 4)
            if isinstance(data, bytes):
                assert data == frame
                break
        # Both directions are opaque, and participants cannot inject plaintext input.
        await w.send(frame)
        while True:
            data = await asyncio.wait_for(a.recv(),4)
            if isinstance(data,bytes):
                assert data == frame
                break
        await send(w,"input",sid=sid,kind="key",key=65,down=True)
        assert (await get(w,"error"))["action"]=="input"
        await send(a,"permission",sid=sid,control=False)
        await send(a,"history")
        audit=await get(a,"history")
        assert audit["entries"][0]["viewer_user"]=="admin" and audit["entries"][0]["control"]==0
        await send(w, "end", sid=sid)
        await get(a, "ended")
        await send(a, "create", name="家")
        aa = await get(a, "assigned")
        await send(b, "join", network=aa["network"])
        bb = await get(b, "assigned")
        await send(a,"ready",network=aa["network"],ip=aa["ip"])
        await send(b,"ready",network=bb["network"],ip=bb["ip"])
        pa,pb=await get(a,"pair"),await get(b,"pair")
        assert pa["id"]==two["id"] and pb["id"]==one["id"] and pa["sid"]==pb["sid"]
        for ws in (a,b):
            await send(ws,"pair_ready",sid=pa["sid"],nonce=secrets.token_hex(16))
        sa,sb=await get(a,"pair_start"),await get(b,"pair_start")
        assert sa["nonce"]==sb["peerNonce"] and sb["nonce"]==sa["peerNonce"]
        packet=b"P"+pa["sid"].encode()+b"S2"+os.urandom(261)
        await a.send(b"P"+pa["sid"].encode()+bytes(1327))
        await a.send(b"P"+bytes(40))
        await a.send(packet)
        assert await asyncio.wait_for(b.recv(),4)==packet
        await public_site(a)
        await website_lifecycle(a)
        await mappings(b)
        headers = {"Authorization": "Bearer " + web["token"]}
        change = dict(password=password, newPassword=secrets.token_hex(12))
        assert request("/api/v1/users", {**change, "user": "guest"}, more=headers)[0] == 200
        assert request("/api/v1/password", change, more=headers)[0] == 200
        await asyncio.wait_for(a.wait_closed(), 5)
        await asyncio.wait_for(b.wait_closed(), 5)
        async with link() as stale:
            await send(stale, "auth", token=one["token"], version=VERSION, publicKey=one["publicKey"])
            assert (await get(stale, "error"))["code"] == "unauthorized"
        assert request("/api/v1/login", dict(user="admin", password=password, version=VERSION, name="pc"))[0] == 401
        session = login(change["newPassword"], "desktop")
    await check_control_limits(session)
    print("PASS: authentication, web consent, encrypted signaling, access history, IPv4, HTTPS website streaming, revocation")


if __name__ == "__main__":
    PORT = port()
    with tempfile.TemporaryDirectory() as tmp, service(sys.argv[1], Path(tmp), PORT) as pwd:
        asyncio.run(asyncio.wait_for(test(pwd), timeout=60))
