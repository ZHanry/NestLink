"""本地隔离的远控中继回归，使用一次性账号和回环端口。"""
import asyncio
import json
from pathlib import Path
import secrets
import sys
import tempfile
import time

from websockets.exceptions import ConnectionClosed, InvalidStatusCode
import integration as t


async def auth(ws, user, capable):
    await t.send(ws, "auth", token=user["token"], version=t.VERSION, publicKey=user["publicKey"],
                 callRelay=capable)
    await t.get(ws, "welcome")
    await t.get(ws, "state")


async def call(host, viewer, device, files=False):
    await t.send(host, "allow", enabled=True)
    await t.send(host, "ping")
    await t.get(host, "pong")
    await t.send(viewer, "ask", id=device["id"], nonce=secrets.token_hex(16), filesOnly=files)
    invite = await t.get(host, "invite")
    sid = invite["sid"]
    await t.get(viewer, "waiting")
    await t.send(host, "answer", sid=sid, accept=True, control=not files,
                 nonce=secrets.token_hex(16), filesOnly=files)
    a, b = await t.get(host, "start"), await t.get(viewer, "start")
    assert a.get("relayEpoch") == b.get("relayEpoch")
    assert a["control"] != files and b["control"] != files
    return sid, a.get("relayEpoch")


async def attach_data(ws, ticket):
    await t.send(ws, "relay", ticket=ticket)


async def closed(ws):
    await asyncio.wait_for(ws.wait_closed(), 4)


async def exercise(password, enabled):
    device = t.login(password, "Host")
    viewer = t.login(password, "Viewer", web=True)
    async with t.link() as a, t.link() as b:
        await auth(a, device, True)
        await auth(b, viewer, enabled)
        sid, epoch = await call(a, b, device)
        if not enabled:
            assert not epoch
            try:
                async with t.link("relay"):
                    raise AssertionError("disabled relay accepted")
            except InvalidStatusCode as e:
                assert e.status_code == 404
            print("PASS: default off, legacy peer, no relay endpoint")
            return
        assert len(epoch) == 16
        request = dict(sid=sid, epoch=epoch, round=3)
        await t.send(a, "request_relay", **request)
        for altered in (dict(epoch=""), dict(round=2), dict(sid="0"*16)):
            await t.send(b, "request_relay", **{**request, **altered})
        await t.send(a, "ping")
        await t.get(a, "pong")
        await t.send(b, "request_relay", **request)
        left, right = await t.get(a, "relay_ticket"), await t.get(b, "relay_ticket")
        assert left["ticket"] != right["ticket"] and left["round"] == right["round"] == 3
        async with t.link("relay") as x, t.link("relay") as y:
            await attach_data(x, left["ticket"])
            await attach_data(y, right["ticket"])
            packet = b"W1" + secrets.token_bytes(512 * 1024)
            before = time.monotonic()
            await x.send(packet)
            assert await asyncio.wait_for(y.recv(), 4) == packet
            assert time.monotonic() - before > .3
            async with t.link("relay") as reused:
                await attach_data(reused, left["ticket"])
                await closed(reused)
            await y.send(packet)
            assert await asyncio.wait_for(x.recv(), 4) == packet
            await t.send(a, "allow", enabled=False)
            await t.get(b, "ended")
            await asyncio.gather(closed(x), closed(y))
        async with t.link("relay") as stale:
            await attach_data(stale, right["ticket"])
            await closed(stale)
        print("PASS: double opt-in, per-call one-use tickets, bidirectional pacing and revocation")
        sid, epoch = await call(a, b, device, True)
        for peer in [a, b]:
            await t.send(peer, "request_relay", sid=sid, epoch=epoch, round=3)
        left, right = await t.get(a, "relay_ticket"), await t.get(b, "relay_ticket")
        async with t.link("relay") as x, t.link("relay") as y:
            await attach_data(x, left["ticket"])
            await attach_data(y, right["ticket"])
            await y.send(b"W1" + secrets.token_bytes(96))
            assert len(await x.recv()) == 98
            await t.send(a, "allow", enabled=True, locked=True, desktop="locked", lockState="ready")
            assert (await t.get(b, "ended"))["reason"] == "locked"
            await asyncio.gather(closed(x), closed(y))
        print("PASS: file-only relay closed on lock")
        sid, epoch = await call(a, b, device)
        for peer in [a, b]:
            await t.send(peer, "request_relay", sid=sid, epoch=epoch, round=3)
        left, right = await t.get(a, "relay_ticket"), await t.get(b, "relay_ticket")
        async with t.link("relay") as x, t.link("relay") as y:
            await attach_data(x, left["ticket"])
            await attach_data(y, right["ticket"])
            await x.send(b"P" + sid.encode() + b"S2" + bytes(256))
            await asyncio.gather(closed(x), closed(y))
        await t.send(a, "end", sid=sid)
        await t.get(b, "ended")
        print("PASS: mesh frames rejected on dedicated relay")
    async with t.link() as a, t.link() as b:
        await auth(a, device, True)
        await auth(b, viewer, False)
        _, epoch = await call(a, b, device)
        assert not epoch
        print("PASS: mixed versions remain direct-only")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        t.PORT = t.port()
        with t.service(sys.argv[1], directory, t.PORT) as pw:
            asyncio.run(asyncio.wait_for(exercise(pw, False), 20))
        cfg = directory / "server.json"
        cfg.write_text(json.dumps({**json.loads(cfg.read_text()), "callRelay": True}))
        with t.running(sys.argv[1], cfg, t.PORT):
            asyncio.run(asyncio.wait_for(exercise(pw, True), 30))
