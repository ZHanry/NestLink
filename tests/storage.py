"""Verify database boundaries, service restarts and device authentication."""
import argparse
import asyncio
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile

import integration as t


def reject(binary, option, path, reason):
    result = subprocess.run([binary, option, path], capture_output=True, timeout=10)
    assert result.returncode == 1 and not result.stdout and reason in result.stderr, (option, result.stderr)


def boundaries(binary, home):
    path = home / "unrecognized.db"
    config = home / "other.json"
    config.write_text(json.dumps(dict(database=str(path))))
    reject(binary, "--reset-admin", path, b"Cannot open database")
    reject(binary, "--config", config, b"Cannot open database")
    assert not path.exists()
    for app, version in ((0, 0), (1, 2), (0x4E4C4E4B, 1), (0x4E4C4E4B, 2), (0x4E4C4E4B, 3), (0x4E4C4E4B, 4), (0x4E4C4E4B, 5), (0x4E4C4E4B, 6), (0x4E4C4E4B, 8)):
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE sample(name TEXT)")
            db.execute("INSERT INTO sample VALUES('unchanged')")
            db.execute(f"PRAGMA application_id={app}")
            db.execute(f"PRAGMA user_version={version}")
            db.commit()
        original = path.read_bytes()
        reject(binary, "--init", path, b"empty database")
        reject(binary, "--config", config, b"Unrecognized")
        reject(binary, "--reset-admin", path, b"Unrecognized")
        assert path.read_bytes() == original and not list(home.glob(path.name + "-*"))
        path.unlink()
    print("PASS: startup and reset require a recognized database, initialization preserves existing files")


async def enroll(password):
    form = dict(user="admin", name="Desk", password=password, version=t.VERSION, web=False)
    public = "04" + secrets.token_hex(64)
    proof = secrets.token_hex(32)
    device = dict(**form, deviceKey=proof, publicKey=public)
    for invalid in (form, dict(form, publicKey=public), dict(form, deviceKey=proof), {**device, "web": True}):
        code, body = t.request("/api/v1/login", invalid)
        assert code == 400 and json.loads(body)["error"] == "identity"
    for wrong in ("1.6.0", "1.5.0", "other", t.VERSION + " "):
        code, body = t.request("/api/v1/login", {**device, "version": wrong})
        assert code == 400 and json.loads(body)["error"] == "version"
    code, body = t.request("/api/v1/login", device)
    assert code == 200
    session = {**json.loads(body), "publicKey": public}
    browser = t.login(password, "Browser", web=True)
    async with t.link() as ws:
        await t.send(ws, "auth", token=browser["token"], version=t.VERSION, publicKey=public)
        assert (await t.get(ws, "error"))["code"] == "identity"
    for key in ("", "04" + secrets.token_hex(64)):
        async with t.link() as ws:
            await t.send(ws, "auth", token=session["token"], version=t.VERSION, publicKey=key)
            assert (await t.get(ws, "error"))["code"] == "identity"
    async with t.link() as ws:
        state = await t.attach(ws, session)
        assert len(state["devices"]) == 1
        assert state["devices"][0]["note"] == ""
        await t.send(ws, "device_note", id=session["id"], note="客厅电脑")
        assert (await t.get(ws, "state"))["devices"][0]["note"] == "客厅电脑"
        await t.send(ws, "create", name="Studio")
        assigned = await t.get(ws, "assigned")
        await t.send(ws, "publish", label="music", protocol="https", port=8080, public=True)
        route = await t.get(ws, "published")
        await t.send(ws, "pause_route", id=route["id"], revision=route["revision"], paused=True)
        await t.send(ws, "ping")
        await t.get(ws, "pong")
    return session, device, assigned, route


async def revoke_on_write_error(host, password, path, action):
    # Simulate a transient audit error during or just after the host's
    # resume. A local revoke must still apply when the viewer returns.
    viewer = t.login(password, "Viewer", web=True)
    async with t.link() as a:
        await t.attach(a, host)
        await t.send(a, "allow", enabled=True)
        await t.send(a, "ping")
        await t.get(a, "pong")
        async with t.link() as b:
            await t.attach(b, viewer)
            await t.send(b, "ask", id=host["id"], nonce=secrets.token_hex(16))
            sid = (await t.get(a, "invite"))["sid"]
            await t.send(a, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
            assert (await t.get(b, "start"))["control"]
            await t.send(a, "history")
            initial = (await t.get(a, "history"))["entries"][0]
            assert initial["control"] == 1 and initial["accepted"]
        assert (await t.get(a, "suspended"))["sid"] == sid
        if action == "permission":
            await t.send(a, "resume", sid=sid, control=True, nonce=secrets.token_hex(16))
        with closing(sqlite3.connect(path)) as db:
            db.execute("""CREATE TRIGGER fail_revoke BEFORE UPDATE OF control ON access_log
                          WHEN NEW.control=0 BEGIN SELECT RAISE(ABORT, 'fixture'); END""")
            await t.send(a, action, sid=sid, control=False, nonce=secrets.token_hex(16))
            error = await t.get(a, "error")
            assert error["action"] == action and error["code"] == "conflict"
            db.execute("DROP TRIGGER fail_revoke")
        async with t.link() as back:
            await t.attach(back, viewer)
            await t.send(back, "resume", sid=sid, control=True, nonce=secrets.token_hex(16))
            for peer in (a, back):
                start = await t.get(peer, "start")
                assert start["sid"] == sid and not start["control"], "stale grant after audit write failure"
            await t.send(a, "permission", sid=sid, control=False)
            await t.send(a, "history")
            final = (await t.get(a, "history"))["entries"][0]
            assert final["control"] == 0 and final["accepted"] == initial["accepted"]
            assert final["cursor"] == initial["cursor"] and final["ended"] is None
            await t.send(a, "end", sid=sid)
            await t.get(a, "ended")
    print(f"PASS: failed {action} audit write cannot restore control, retry preserves original acceptance")


async def verify(session, device, assigned, route):
    async with t.link() as ws:
        state = await t.attach(ws, session)
        assert state["devices"][0]["note"] == "客厅电脑"
        [site] = state["tunnels"]
        assert site["paused"] and not site["restricted"] and not site["active"]
        assert site["revision"] == route["revision"] and site["id"] == route["id"]
        await t.send(ws, "join", network=assigned["network"])
        assert (await t.get(ws, "assigned"))["ip"] == assigned["ip"]
        code, body = t.request("/api/v1/login", {**device, "version": t.VERSION, "name": "Renamed"})
        current = json.loads(body)
        assert current["version"] == t.VERSION
        assert code == 200 and current["id"] == session["id"] and current["token"] != session["token"]
        await asyncio.wait_for(ws.wait_closed(), 5)
    async with t.link() as stale:
        await t.send(stale, "auth", version=t.VERSION, token=session["token"], publicKey=device["publicKey"])
        assert (await t.get(stale, "error"))["code"] == "unauthorized"
    async with t.link() as invalid:
        await t.send(invalid, "auth", version=t.VERSION + ".0", token=current["token"],
                     publicKey=device["publicKey"])
        assert (await t.get(invalid, "error"))["code"] == "version"
    async with t.link() as fresh:
        state = await t.attach(fresh, {**current, "publicKey": device["publicKey"]})
        assert state["devices"][0]["name"] == "Renamed" and state["devices"][0]["note"] == "客厅电脑"
        assert state["tunnels"][0]["paused"]
        await t.send(fresh, "join", network=assigned["network"])
        assert (await t.get(fresh, "assigned"))["ip"] == assigned["ip"]
    print("PASS: required device keys, stable address, paused HTTPS site, token rotation and revocation")


def test(binary, home):
    boundaries(binary, home)
    t.PORT = t.port()
    def existing_v7(db_path):
        with closing(sqlite3.connect(db_path)) as db:
            db.execute("DROP TABLE device_notes")
            db.commit()

    with t.service(binary, home, t.PORT, prepare=existing_v7) as password:
        data = asyncio.run(enroll(password))
        for action in ("permission", "resume"):
            asyncio.run(revoke_on_write_error(data[0], password, home / "app.db", action))
    config = json.loads((home / "server.json").read_text())
    invalid = home / "bad-stun.json"
    for bad in ("stun://example.test:3478", "example.test:0", "host.test:3478?token=abc", 123):
        invalid.write_text(json.dumps({**config, "stunServer": bad}))
        reject(binary, "--config", invalid, b"Invalid STUN endpoint")
    print("PASS: invalid STUN endpoints refused")
    path = home / "app.db"
    reject(binary, "--init", path, b"empty database")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("PRAGMA application_id").fetchone() == (0x4E4C4E4B,)
        assert db.execute("PRAGMA user_version").fetchone() == (7,)
    with t.running(binary, home / "server.json", t.PORT):
        asyncio.run(verify(*data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        test(args.binary, Path(root))
