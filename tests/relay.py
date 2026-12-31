"""Exercise dedicated relay sockets with the release binary. Usage: relay.py SERVER_BINARY"""
import asyncio
import contextlib
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

from websockets.exceptions import ConnectionClosed
from websockets.legacy.client import connect

import integration as base

REMOTE_LIMIT = 2 * 1024 * 1024
MESH_LIMIT = 1380 + 25
BLOCK, COUNT = 64 * 1024, 1024


def fresh():
    return secrets.token_hex(8)


async def sync(ws):
    await base.send(ws, "ping")
    await base.get(ws, "pong")


async def ticket(ws, sid, tag):
    await base.send(ws, "relay", sid=sid, tag=tag)
    reply = await base.get(ws, "relay")
    assert set(reply) == {"op", "sid", "tag", "ticket"} and (reply["sid"], reply["tag"]) == (sid, tag)
    assert len(reply["ticket"]) in (0, 32)
    return reply["ticket"]


async def dial(value, version=base.VERSION):
    assert value, "ticket refused"
    ws = await connect("ws://" + base.HOST + "/api/v1/stream", host="127.0.0.1", port=base.PORT,
                       extra_headers={"X-NestLink-Gateway": base.KEY}, close_timeout=1,
                       max_size=None, ping_interval=None)
    await base.send(ws, "relay", ticket=value, version=version)
    return ws


async def gone(*sockets, within=2):
    await asyncio.wait_for(asyncio.gather(*(ws.wait_closed() for ws in sockets)), within)


async def pair(one, two, sid):
    """The first side connects and sends before the second one even asks."""
    tag = fresh()
    a = await dial(await ticket(one, sid, tag))
    await a.send(b"early")
    b = await dial(await ticket(two, sid, tag))
    assert await asyncio.wait_for(b.recv(), 2) == b"early"
    await b.send(b"reply")
    assert await asyncio.wait_for(a.recv(), 2) == b"reply"
    return a, b


async def exchange(a, b, sizes):
    payloads = [os.urandom(size) for size in sizes]

    async def push(ws):
        for data in payloads:
            await ws.send(data)

    async def pull(ws):
        return [await asyncio.wait_for(ws.recv(), 5) for _ in payloads]

    results = await asyncio.gather(push(a), push(b), pull(a), pull(b))
    assert results[2] == payloads and results[3] == payloads


async def overflow(a, b, limit):
    with contextlib.suppress(ConnectionClosed):
        await a.send(bytes(limit + 1))
    await gone(a, b, within=4)


async def flood(ws, sent):
    while len(sent) < COUNT:
        await ws.send(len(sent).to_bytes(4, "big") + bytes(BLOCK - 4))
        sent.append(True)


async def call(host, viewer, target, files=False):
    await base.send(viewer, "ask", id=target, nonce=secrets.token_hex(16), filesOnly=files)
    sid = (await base.get(host, "invite"))["sid"]
    assert await ticket(host, sid, fresh()) == "", "issued before the call was accepted"
    await base.send(host, "answer", sid=sid, accept=True, control=not files, filesOnly=files,
                    nonce=secrets.token_hex(16))
    for ws in (host, viewer):
        assert (await base.get(ws, "start"))["sid"] == sid
    return sid


async def policy(page, host, desk, password, tab):
    # Admin permission is server-wide. It is independent of the user being
    # controlled, the operating system elevation and per-device allow settings.
    other_pw = secrets.token_hex(16)
    headers = {"Authorization": "Bearer " + tab["token"]}
    assert base.request("/api/v1/users", dict(user="member", password=password, newPassword=other_pw),
                        more=headers)[0] == 200
    member = base.login(other_pw, "Relay member", user="member")
    async with base.link() as visitor:
        assert not (await base.attach(visitor, member))["admin"]
        await base.send(visitor, "relay_policy", enabled=True)
        assert (await base.get(visitor, "error"))["code"] == "forbidden"
        await base.send(page, "relay_policy", enabled="true")
        assert (await base.get(page, "error"))["code"] == "invalid"
        await base.send(host, "assist", enabled=True, station=secrets.token_hex(32))
        code = (await base.get(host, "assist"))["code"]
        await base.send(visitor, "ask", code=code, nonce=secrets.token_hex(16))
        invite = await base.get(host, "invite")
        assert invite["temporary"]
        sid = invite["sid"]
        await base.send(host, "answer", sid=sid, accept=True, control=False, nonce=secrets.token_hex(16))
        for ws in (host, visitor):
            assert not (await base.get(ws, "start"))["control"]
            assert await ticket(ws, sid, fresh()) == "", "policy default should refuse"
        for enabled in (True, False, True):
            await base.send(page, "relay_policy", enabled=enabled)
            for ws in (host, visitor, page):
                assert (await base.get(ws, "relay_policy"))["enabled"] is enabled
            if enabled:
                a, b = await pair(host, visitor, sid)
                unused = await ticket(visitor, sid, fresh())
                await base.send(visitor, "relay_policy", enabled=False)
                assert (await base.get(visitor, "error"))["code"] == "forbidden"
                await exchange(a, b, [128])
            else:
                await gone(a, b)
                await gone(await dial(unused))
                assert await ticket(visitor, sid, fresh()) == ""
                await sync(host)
        await base.send(visitor, "end", sid=sid)
        await gone(a, b)
        await base.get(host, "ended")
    print("PASS: administrator policy, non-admin, temporary view-only and live shutdown")


async def remote(host, page, desk, laptop):
    viewer = await base.link()
    await base.attach(viewer, laptop)
    sid = await call(host, viewer, desk["id"])

    tag = fresh()
    mine, theirs = await ticket(host, sid, tag), await ticket(viewer, sid, tag)
    assert await ticket(host, sid, tag) == "", "duplicate request"
    assert await ticket(page, sid, tag) == "", "device outside the call"
    await gone(await dial(mine, version="0"))
    a, b = await dial(mine), await dial(theirs)
    await gone(await dial(mine))
    await gone(await dial(secrets.token_hex(16)))
    await exchange(a, b, (1, 125, 126, 1444, 65536, REMOTE_LIMIT))
    await overflow(a, b, REMOTE_LIMIT)

    a, b = await pair(viewer, host, sid)
    await a.send("text is not relayed")
    await gone(a, b)
    a, b = await pair(host, viewer, sid)
    await a.close()
    await gone(b)
    print("PASS: one-time tickets, either order, framing, limits and paired close")

    a, b = await pair(host, viewer, sid)
    sent = []
    task = asyncio.create_task(flood(a, sent))
    await asyncio.sleep(2)
    stalled = len(sent)
    assert not task.done() and stalled * BLOCK < 32 * 1024 * 1024, stalled
    await asyncio.wait_for(sync(host), 1)
    start = time.monotonic()
    for index in range(COUNT):
        data = await asyncio.wait_for(b.recv(), 5)
        assert len(data) == BLOCK and int.from_bytes(data[:4], "big") == index
    await task
    rate = (COUNT - stalled) * BLOCK * 8 / (time.monotonic() - start)
    assert rate >= 30e6, rate
    print(f"PASS: backpressure after {stalled * BLOCK >> 20} MiB, then {rate / 1e6:.0f} Mbit/s in order")

    unused = await ticket(viewer, sid, fresh())
    await viewer.close()
    await base.get(host, "suspended")
    await gone(a, b)
    assert await ticket(host, sid, fresh()) == "", "issued while suspended"
    await base.send(host, "resume", sid=sid, nonce=secrets.token_hex(16), control=True)
    viewer = await base.link()
    await base.attach(viewer, laptop)
    await base.send(viewer, "resume", sid=sid, nonce=secrets.token_hex(16))
    for ws in (host, viewer):
        await base.get(ws, "start")
    await gone(await dial(unused))

    start = time.monotonic()
    lone = await dial(await ticket(host, sid, fresh()))
    await gone(lone, within=16)
    assert time.monotonic() - start > 9
    a, b = await pair(viewer, host, sid)
    await base.send(viewer, "end", sid=sid)
    await gone(a, b)
    print("PASS: suspend, resume, stale ticket, expiry and end")
    return viewer


async def files(host, page, desk):
    sid = await call(host, page, desk["id"], files=True)
    a, b = await pair(page, host, sid)
    task = asyncio.create_task(flood(a, []))
    await asyncio.sleep(1)
    await base.send(host, "allow", enabled=False)
    await gone(a)
    with contextlib.suppress(ConnectionClosed):
        await task
    with contextlib.suppress(ConnectionClosed):
        while True:
            await asyncio.wait_for(b.recv(), 2)
    print("PASS: browser file session stops while a write is blocked")


async def mesh(host, guest, laptop):
    await base.send(host, "create", name="Relay")
    own = await base.get(host, "assigned")
    await base.send(host, "ready", network=own["network"], ip=own["ip"])
    await sync(host)
    await base.send(guest, "join", network=own["network"])
    other = await base.get(guest, "assigned")
    await base.send(guest, "ready", network=other["network"], ip=other["ip"])
    sid = (await base.get(host, "pair"))["sid"]
    assert (await base.get(guest, "pair"))["sid"] == sid
    await base.send(host, "pair_ready", sid=sid, nonce=secrets.token_hex(16))
    assert await ticket(host, sid, fresh()) == "", "issued before both sides were ready"
    await base.send(guest, "pair_ready", sid=sid, nonce=secrets.token_hex(16))
    for ws in (host, guest):
        await base.get(ws, "pair_start")

    for _ in range(44):
        await base.send(host, "relay", sid=fresh(), tag=fresh())
    for _ in range(44):
        assert (await base.get(host, "relay"))["ticket"] == ""
    a, b = await pair(host, guest, sid)
    await exchange(a, b, [1, 60, MESH_LIMIT] * 200)
    await overflow(b, a, MESH_LIMIT)
    a, b = await pair(guest, host, sid)
    unused = await ticket(host, sid, fresh())
    await base.send(host, "revoke", id=laptop["id"])
    await gone(a, b)
    await gone(await dial(unused))
    print("PASS: mesh readiness, request burst, packet limit and revocation")


async def scenario(password):
    desk, laptop = base.login(password, "Relay desk"), base.login(password, "Relay laptop")
    tab = base.login(password, "Relay tab", web=True)
    async with base.link() as host, base.link() as page:
        assert not (await base.attach(host, desk))["relayAllowed"]
        assert not (await base.attach(page, tab))["relayAllowed"]
        await base.send(host, "allow", enabled=True)
        await sync(host)
        await policy(page, host, desk, password, tab)
        viewer = await remote(host, page, desk, laptop)
        await files(host, page, desk)
        await mesh(host, viewer, laptop)
    return desk


async def persisted(desk):
    async with base.link() as ws:
        assert (await base.attach(ws, desk))["relayAllowed"] is True
    print("PASS: administrator policy survives service restart")


if __name__ == "__main__":
    base.PORT = base.port()
    with tempfile.TemporaryDirectory() as home:
        with base.service(str(Path(sys.argv[1]).resolve()), Path(home), base.PORT) as secret:
            desk = asyncio.run(asyncio.wait_for(scenario(secret), 75))
        with base.running(str(Path(sys.argv[1]).resolve()), Path(home) / "server.json", base.PORT):
            asyncio.run(persisted(desk))
