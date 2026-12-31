"""Exercise anonymous host and viewer scopes and stable device numbers on loopback."""
import asyncio
import contextlib
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile

from websockets.exceptions import ConnectionClosed
from websockets.legacy.client import connect

import integration as base
from relay import dial, exchange, gone, pair, sync, ticket, fresh


def visit(source="127.0.0.1"):
    return connect("ws://" + base.HOST + "/api/v1/assist", host="127.0.0.1", port=base.PORT,
                   extra_headers={"X-NestLink-Gateway": base.KEY, "X-NestLink-IP": source},
                   close_timeout=1, ping_interval=None)


def public():
    return "04" + secrets.token_hex(64)


async def station(ws, secret):
    await base.send(ws, "host", version=base.VERSION, station=secret, publicKey=public())
    hello = await base.get(ws, "welcome")
    assert hello["station"] and len(hello["code"]) == 9 and hello["code"].isascii() and hello["code"].isdigit()
    assert not hello.get("token") and not hello.get("admin")
    await base.send(ws, "allow", enabled=True)
    await sync(ws)
    return hello["code"]


async def request(ws, code, password=False):
    await base.send(ws, "guest", version=base.VERSION, code=code, publicKey=public(),
                    access="password" if password else "consent", nonce=secrets.token_hex(16), web=True)


async def ring(host, viewer, code, password=False):
    await request(viewer, code, password)
    invitation = await base.get(host, "invite")
    assert invitation["temporary"] and invitation["user"] == "@guest"
    assert invitation["access"] == ("password" if password else "consent")
    hello = await base.get(viewer, "welcome")
    assert hello["guest"] and "token" not in hello
    waiting = await base.get(viewer, "waiting")
    assert waiting["user"] == "@remote" and waiting["temporary"] and not waiting["filesOnly"]
    assert waiting["sid"] == invitation["sid"]
    assert await ticket(viewer, invitation["sid"], fresh()) == ""
    return invitation["sid"]


async def manual(host, code):
    async with visit() as v:
        sid = await ring(host, v, code)
        await base.send(host, "answer", sid=sid, accept=False)
        assert (await base.get(v, "ended"))["reason"] == "denied"
        await gone(v)
        assert v.close_code == 1000
        await base.get(host, "ended")
    async with visit() as v:
        sid = await ring(host, v, code)
        await base.send(host, "answer", sid=sid, accept=True, control=False, nonce=secrets.token_hex(16))
        for ws in (v, host):
            start = await base.get(ws, "start")
            assert start["sid"] == sid and start["temporary"] and not start["control"]
        a, b = await pair(v, host, sid)
        await exchange(a, b, [44, 4096])
        await base.send(v, "history")
        await gone(v, a, b)
        assert (await base.get(host, "ended"))["reason"] == "disconnect"
    print("PASS anonymous manual decline, second invitation, view only, relay and guest isolation")


async def proofs(host, code):
    # These are artificial opaque records. The Windows and browser clients test
    # the actual password exchange. The hub only enforces phase and direction.
    async with visit() as v:
        sid = await ring(host, v, code, True)
        await base.send(host, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
        assert (await base.get(v, "ended"))["reason"] == "control_password"
        await base.get(host, "ended")
    async with visit() as v:
        sid = await ring(host, v, code, True)
        nonce, salt = secrets.token_hex(16), secrets.token_hex(16)
        await base.send(host, "challenge", sid=sid, nonce=nonce, salt=salt)
        assert (await base.get(v, "challenge"))["nonce"] == nonce
        await base.send(v, "prove", sid=sid, proof=secrets.token_hex(56))
        await base.get(host, "prove")
        await base.send(v, "prove", sid=sid, proof=secrets.token_hex(56))
        assert (await base.get(v, "error"))["code"] == "forbidden"
        await base.send(host, "answer", sid=sid, accept=True, control=True, nonce=nonce, proof=secrets.token_hex(56))
        for ws in (v, host):
            msg = await base.get(ws, "start")
            assert msg["temporary"] and msg["control"] and msg["hostNonce"] == nonce
        await base.send(host, "permission", sid=sid, control=False)
        await base.send(host, "end", sid=sid)
        assert (await base.get(v, "ended"))["reason"] == "closed"
        await gone(v)
        assert v.close_code == 1000
        await base.get(host, "ended")
    print("PASS password mode requires one challenge, one proof and matching host approval")


async def signed(password, secret):
    admin = base.login(password, "Owner")
    async with base.link() as owner:
        await base.attach(owner, admin)
        await base.send(owner, "relay_policy", enabled=True)
        await base.get(owner, "relay_policy")
        await base.send(owner, "allow", enabled=True)
        await base.send(owner, "assist", enabled=True, station=secret)
        code = (await base.get(owner, "assist"))["code"]
        await manual(owner, code)
        await base.send(owner, "assist", enabled=False)
        assert (await base.get(owner, "assist"))["code"] == ""
        async with visit() as v:
            await request(v, code)
            assert (await base.get(v, "error"))["code"] == "assist"
    # A new socket can register while the old one is still half open.
    # Its first response must be this same code, never a "replaced" event.
    async with base.link() as old, base.link() as reconnected:
        for active in (old, reconnected):
            await base.attach(active, admin)
            await base.send(active, "allow", enabled=True)
            await base.send(active, "assist", enabled=True, station=secret)
            reply = await base.get(active, "assist")
            assert reply["code"] == code and not reply.get("reason")
        await base.send(reconnected, "assist", enabled=False)
        assert (await base.get(reconnected, "assist"))["code"] == ""
    print("PASS same signed-in device reconnects without replacing its own code")
    return code, admin


async def unsigned(secret, code, admin):
    async with visit() as host:
        assert await station(host, secret) == code
        async with base.link() as manager:
            await base.attach(manager, admin)
            for enabled in (False, True):
                await base.send(manager, "relay_policy", enabled=enabled)
                assert (await base.get(host, "relay_policy"))["enabled"] is enabled
        print("PASS idle anonymous host follows administrator relay changes")
        await manual(host, code)
        await proofs(host, code)
        async with base.link() as viewer:
            await base.attach(viewer, admin)
            await base.send(viewer, "ask", code=code, access="consent", nonce=secrets.token_hex(16))
            invitation = await base.get(host, "invite")
            assert invitation["user"] == "admin" and invitation["temporary"]
            await base.send(host, "answer", sid=invitation["sid"], accept=True, control=True,
                            nonce=secrets.token_hex(16))
            assert (await base.get(host, "start"))["control"]
            assert (await base.get(viewer, "start"))["temporary"]
            await base.send(viewer, "end", sid=invitation["sid"])
            await base.get(host, "ended")
        await base.send(host, "relay_policy", enabled=False)
        await gone(host)
    async with visit() as host:
        assert await station(host, secret) == code
        await base.send(host, "history")
        await gone(host)
    print("PASS signed-in helper, station scope and stable device number across restart and sign-out")


def main(binary):
    base.PORT = base.port()
    secret = secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        with base.service(binary, home, base.PORT) as password:
            code, account = asyncio.run(signed(password, secret))
        with base.running(binary, home / "server.json", base.PORT):
            asyncio.run(unsigned(secret, code, account))
        with contextlib.closing(sqlite3.connect(home / "app.db")) as db:
            assert db.execute("SELECT COUNT(*) FROM stations WHERE code=?", (code,)).fetchone() == (1,)
            assert db.execute("SELECT COUNT(*) FROM devices").fetchone() == (1,)
            assert db.execute("SELECT COUNT(*) FROM access_log WHERE ended IS NULL").fetchone() == (0,)
            assert secret not in " ".join(db.iterdump())
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
