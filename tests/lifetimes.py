"""Optional five-minute loopback test. All timeouts run on the unmodified service clock."""
import asyncio
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import time

import integration as t


def previous_records(db):
    with sqlite3.connect(db) as connection:
        # Cross a 40-row page boundary as well as the retention deadline.
        for age in (179, 181, *range(41, 0, -1)):
            when = int(time.time()) - age * 86400
            connection.execute("""
                INSERT INTO access_log(sid,host_user,viewer_user,host,viewer,host_name,viewer_name,
                    web,temporary,requested,ended,reason)
                VALUES(?, 'admin', 'admin', 'host', 'viewer', ?, 'Viewer', 0, 0, ?, ?, 'closed')
            """, (secrets.token_hex(8), str(age), when, when + 1))


async def until(ws, op, seconds, keep=()):
    """Keep participants online without ever resuming on behalf of a missing peer."""
    end = time.monotonic() + seconds
    next_ping = 0
    while time.monotonic() < end:
        if time.monotonic() >= next_ping:
            for peer in (ws, *keep):
                await t.send(peer, "ping")
            next_ping = time.monotonic() + 8
        try:
            event = json.loads(await asyncio.wait_for(ws.recv(), 2))
        except asyncio.TimeoutError:
            continue
        assert event["op"] != "error", event
        if event["op"] == op:
            return event
    raise AssertionError("No " + op)


async def run(password):
    host = t.login(password, "Host")
    viewer = t.login(password, "Viewer")
    idle = t.login(password, "Idle", web=True)
    guest_password = secrets.token_hex(24)
    assert t.request("/api/v1/users", dict(user="helper", password=password, newPassword=guest_password),
                     more={"Authorization": "Bearer " + idle["token"]})[0] == 200
    helper = t.login(guest_password, "Helper", user="helper")
    async with t.link() as a, t.link() as b, t.link() as silent:
        await t.attach(a, host)
        await t.attach(b, viewer)
        await t.attach(silent, idle)
        await t.send(a, "history")
        first = (await t.get(a, "history"))["entries"]
        assert [r["host_name"] for r in first] == [str(i) for i in range(1, 41)]
        await t.send(a, "history", before=first[-1]["cursor"])
        second = (await t.get(a, "history"))["entries"]
        assert [r["host_name"] for r in second] == ["41", "179"]
        await t.send(a, "history", before=second[-1]["cursor"])
        assert not (await t.get(a, "history"))["entries"]
        await t.send(a, "allow", enabled=True)
        await t.send(a, "publish", protocol="https", label="music", port=8000, public=True)
        site = await t.get(a, "published")
        site.pop("op")
        await t.send(a, "enable", **site)
        await t.send(a, "check_route", id=site["id"])
        probe = await t.get(a, "check_route")
        await t.send(a, "route_health", id=site["id"], revision=probe["revision"], health="http", status=200)
        station = secrets.token_hex(32)
        await t.send(a, "assist", enabled=True, station=station)
        code = (await t.get(a, "assist"))["code"]
        began = time.monotonic()
        await t.send(b, "ask", id=host["id"], nonce=secrets.token_hex(16))
        invitation = await t.get(a, "invite")
        ended = await until(a, "ended", 50, keep=(b,))
        assert ended["sid"] == invitation["sid"] and ended["reason"] == "timeout"
        assert time.monotonic() - began >= 33
        await asyncio.wait_for(silent.wait_closed(), 10)
        print("PASS: history pagination and retention, unanswered invitation and silent client expiry", flush=True)

        await b.close()
        async with t.link() as back:
            await t.attach(back, viewer)
            await t.send(back, "ask", id=host["id"], nonce=secrets.token_hex(16))
            sid = (await t.get(a, "invite"))["sid"]
            await t.send(a, "answer", sid=sid, accept=True, control=False, nonce=secrets.token_hex(16))
            assert (await t.get(back, "start"))["sid"] == sid
        await t.get(a, "suspended")
        disconnected = time.monotonic()
        assert (await until(a, "ended", 105))["reason"] == "timeout"
        assert time.monotonic() - disconnected >= 88
        async with t.link() as late:
            await t.send(late, "auth", token=viewer["token"], version=t.VERSION, publicKey=viewer["publicKey"])
            assert not (await t.get(late, "welcome"))["resume"]
        print("PASS: disconnected session expired without a late automatic resume", flush=True)

        while time.monotonic() - began < 306:
            await t.send(a, "ping")
            await t.get(a, "pong")
            await asyncio.sleep(8)
        await t.send(a, "allow", enabled=True)
        route = (await t.get(a, "state"))["tunnels"][0]
        assert route["active"] and "health" not in route and "status" not in route
        await t.send(a, "assist", enabled=False)
        assert not (await t.get(a, "assist"))["code"]
        async with t.link() as c:
            await t.attach(c, helper)
            await t.send(c, "ask", code=code, nonce=secrets.token_hex(16))
            assert (await t.get(c, "error"))["code"] == "assist"
            await t.send(a, "assist", enabled=True, station=station)
            fresh = (await t.get(a, "assist"))["code"]
            assert fresh == code
            await t.send(c, "ask", code=fresh, nonce=secrets.token_hex(16))
            visit = await t.get(a, "invite")
            assert visit["temporary"] and visit["user"] == "helper"
            await t.send(a, "answer", sid=visit["sid"], accept=False)
            assert (await t.get(c, "ended"))["reason"] == "denied"
            await t.send(c, "history")
            rows = (await t.get(c, "history"))["entries"]
            assert len(rows) == 1 and rows[0]["viewer_user"] == "helper"
        print("PASS: five-minute check and assistance revocation, fresh cross-account consent and history", flush=True)


if __name__ == "__main__":
    t.PORT = t.port()
    with tempfile.TemporaryDirectory() as folder, t.service(sys.argv[1], Path(folder), t.PORT, previous_records) as pwd:
        asyncio.run(asyncio.wait_for(run(pwd), timeout=360))
