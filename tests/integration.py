"""Exercise the release binary against real loopback sockets on Ubuntu."""
import asyncio
import contextlib
import http.client
import hashlib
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
    for name in ("winlogin.js", "winlogin_bg.wasm"):
        shutil.copy(ROOT / "build/login" / name, web)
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
    if more:
        headers.update(more)
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode() if obj is not None else None
    httpc.request("GET" if body is None else "POST", path, body, headers)
    res = httpc.getresponse()
    data = res.read()
    httpc.close()
    return res.status, data


def login(password, name, web=False, user="admin"):
    public = "04" + secrets.token_hex(64)
    device = dict(publicKey=public) if web else dict(deviceKey=secrets.token_hex(32), publicKey=public)
    code, body = request("/api/login", dict(user=user, name=name, password=password, version=VERSION, web=web, **device))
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
    return connect("ws://" + HOST + "/v1/" + name, host="127.0.0.1", port=PORT,
                   extra_headers={"X-NestLink-Gateway": KEY}, close_timeout=1)


async def attach(ws, session, stun_server=HOST + ":28748"):
    await send(ws, "auth", version=VERSION, token=session["token"], publicKey=session["publicKey"])
    hello = await get(ws, "welcome")
    assert hello["id"] == session["id"]
    assert hello["stunServer"] == stun_server and not hello["stunAddress"]
    return await get(ws, "state")


async def public_site(host):
    await send(host, "publish", protocol="http", public=True, label="music", port=3000)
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


async def protected_site(host):
    key = secrets.token_hex(16)
    guard = hashlib.sha256(key.encode()).hexdigest()
    await send(host, "publish", label="music", port=3000, protocol="https")
    assert (await get(host, "error"))["code"] == "protection"
    await send(host, "publish", label="music", port=3000, protocol="https", guard=guard)
    entry = await get(host, "published")
    assert "guard" not in entry
    entry.pop("op")
    await send(host, "enable", **entry)
    await send(host, "ping")
    await get(host, "pong")
    status, body = request("/page?a=1", host=SITE)
    assert status == 403 and b"nestlink-access?" in body and key.encode() not in body
    auth = "/.well-known/nestlink-access?" + b"/page?a=1".hex()
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://" + SITE}
    assert request(auth, b"code=wrong", SITE, more=headers)[0] == 403
    assert request(auth, b"code="+key.encode(), SITE, more={**headers, "Origin":"https://elsewhere.invalid"})[0] == 403
    client = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
    client.request("POST", auth, "code="+key, {**headers, "X-NestLink-Gateway":KEY, "Host":SITE})
    result=client.getresponse()
    assert result.status==303 and result.getheader("location")=="/page?a=1"
    cookies = result.getheader("Set-Cookie")
    assert "HttpOnly" in cookies and "Secure" in cookies and "SameSite=Strict" in cookies
    client.close()
    session=cookies.split(";")[0]
    for access in ({"Cookie":session+"; site=abc"}, {"X-NestLink-Access":key, "Cookie":"site=abc"}):
        visit=asyncio.create_task(asyncio.to_thread(request, "/page", host=SITE, more=access))
        ticket=await get(host,"stream")
        async with link("stream") as stream:
            await send(stream,"stream",ticket=ticket["ticket"])
            head=await asyncio.wait_for(stream.recv(),4)
            assert b"site=abc" in head and b"__Host-NestLink" not in head and key.encode() not in head
            await stream.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            assert await visit==(200,b"ok")
    await send(host, "check_route", id=entry["id"])
    query=await get(host, "check_route")
    await send(host, "route_health", id=query["id"], revision=query["revision"], health="http", status=200)
    while True:
        state = await get(host, "state")
        assert guard not in str(state)
        if state["tunnels"][0].get("health")=="http":
            assert state["tunnels"][0]["status"]==200
            break
    for pause in (True,False):
        await send(host,"pause_route",id=entry["id"],revision=entry["revision"],paused=pause)
        await send(host,"ping")
        await get(host,"pong")
        assert request("/",host=SITE)[0]==404
    await send(host,"enable",**entry)
    await send(host,"ping")
    await get(host,"pong")
    assert request("/",host=SITE,more={"Cookie":session})[0]==403
    await send(host,"publish",**{**entry, "port":3030, "guard":guard})
    edited=await get(host,"published")
    assert edited["id"]==entry["id"] and edited["revision"]!=entry["revision"]
    await send(host,"enable",**entry)
    assert (await get(host,"error"))["code"]=="missing"
    await send(host,"unpublish",id=entry["id"])
    print("PASS: fail-closed access, cookies, upstream header isolation, health, pause, edit and stale revision")


async def mappings(host):
    async def sync():
        await send(host, "ping")
        await get(host, "pong")

    for protocol, port in (("tcp", 30015), ("udp", 30016)):
        settings = dict(protocol=protocol, outside=port, port=8030)
        await send(host, "publish", **settings)
        assert (await get(host, "error"))["code"] == "protection"
        await send(host, "publish", **settings, guard="127.0.0.1")
        entry = await get(host, "published")
        entry.pop("op")
        await send(host, "enable", **entry)
        await sync()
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
                await asyncio.wait_for(stream.wait_closed(),3)
        await send(host,"unpublish",id=entry["id"])
        await sync()
    print("PASS: TCP/UDP source authorization, half-close, datagram sizes and cancellation")


def binding():
    import struct
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.connect(("127.0.0.1",28748))
        request=bytes.fromhex("000100002112a442")+os.urandom(12)
        udp.send(request)
        result=udp.recv(1024)
        assert result[:4]==bytes.fromhex("0101000c") and result[4:20]==request[4:]
        kind,size,family,port,ip=struct.unpack("!HHHHI",result[20:])
        assert (kind,size,family)==(32,8,1)
        assert port^0x2112==udp.getsockname()[1] and ip^0x2112a442==0x7f000001


async def test(password):
    binding()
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
        await send(w, "ask", id=one["id"], nonce=secrets.token_hex(16))
        invite = await get(a, "invite")
        sid = invite["sid"]
        assert invite["web"]
        assert (await get(w, "waiting"))["sid"] == sid
        await send(a, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
        assert (await get(a, "start"))["role"] == "host"
        assert (await get(w, "start"))["role"] == "viewer"
        frame = b"R" + sid.encode() + os.urandom(128000)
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
        packet=b"P"+pa["sid"].encode()+os.urandom(1327)
        await a.send(b"P"+bytes(40))
        await a.send(packet)
        assert await asyncio.wait_for(b.recv(),4)==packet
        await public_site(a)
        await protected_site(a)
        await mappings(b)
        headers = {"Authorization": "Bearer " + web["token"]}
        change = dict(password=password, newPassword=secrets.token_hex(12))
        assert request("/api/users", {**change, "user": "guest"}, more=headers)[0] == 200
        assert request("/api/password", change, more=headers)[0] == 200
        await asyncio.wait_for(a.wait_closed(), 5)
        await asyncio.wait_for(b.wait_closed(), 5)
        async with link() as stale:
            await send(stale, "auth", token=one["token"], version=VERSION, publicKey=one["publicKey"])
            assert (await get(stale, "error"))["code"] == "unauthorized"
        assert request("/api/login", dict(user="admin", password=password, version=VERSION, name="pc"))[0] == 401
        login(change["newPassword"], "desktop")
    print("PASS: authentication, web consent, opaque data, access history, IPv4, public HTTP streaming, revocation")


if __name__ == "__main__":
    PORT = port()
    with tempfile.TemporaryDirectory() as tmp, service(sys.argv[1], Path(tmp), PORT) as pwd:
        asyncio.run(asyncio.wait_for(test(pwd), timeout=60))
