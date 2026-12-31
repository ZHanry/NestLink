"""Cross-account Windows mesh routes against the disposable Linux gateway."""
import argparse
import asyncio
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from urllib.parse import urlsplit

from native_pair import NativeLab
from overlap_lab import gateway

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import integration as base

CASES = ("relay-only", "relay-auto", "relay-smart", "relay-lan", "direct-only",
         "ready-change", "auto-retry", "auto-udp", "auto-adapter", "auto-peer-lost", "auto-local-back")


async def create_guest(env):
    # Remove the short-lived web session before testing the two desktop devices.
    url = urlsplit(env["NESTLINK_TEST_URL"])
    assert url.scheme == "http" and url.hostname == "127.0.0.1" and url.port
    base.PORT = url.port
    password = env["NESTLINK_TEST_PASSWORD"]
    session = base.login(password, "Setup", web=True)
    guest, credential = "guest-" + secrets.token_hex(6), secrets.token_hex(24)
    async with base.link() as ws:
        await base.send(ws, "auth", version=base.VERSION, token=session["token"],
                        publicKey=session["publicKey"])
        assert (await base.get(ws, "welcome"))["id"] == session["id"]
        headers = {"Authorization": "Bearer " + session["token"]}
        status, _ = base.request("/api/v1/users", dict(user=guest, password=password,
                                                      newPassword=credential), more=headers)
        assert status == 200, "could not create temporary guest"
        await base.send(ws, "logout")
        await asyncio.wait_for(ws.wait_closed(), 5)
    env.update(NESTLINK_GUEST=guest, NESTLINK_GUEST_PASSWORD=credential)


def exercise(exe, env, case):
    with ExitStack() as stack:
        lab = NativeLab(stack, "silent" if case == "relay-smart" else case)
        child = dict(env, NESTLINK_FIXTURE_MODE=case,
                     NESTLINK_FIXTURE_PRIMARY=str(lab.services[0].getsockname()[1]))
        if case == "relay-only" or case.startswith("auto-"):
            # Reserve without listening so that only the stream connection fails.
            offline = stack.enter_context(socket.socket())
            offline.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            offline.bind(("127.0.0.1", 0))
            child["NESTLINK_FIXTURE_OFFLINE"] = str(offline.getsockname()[1])
        if case == "relay-smart":
            child["NESTLINK_FIXTURE_SECONDARY"] = str(lab.services[1].getsockname()[1])
        if case == "relay-lan":
            child["NESTLINK_FIXTURE_LAN"] = "1"
        else:
            child["NESTLINK_FIXTURE_WAN"] = "1"
        try:
            subprocess.run([exe, "--relay"], env=child, timeout=235 if case.startswith("auto-") else 155,
                           check=True)
        finally:
            # The UDP thread adds sockets to the stack during discovery.
            lab.finish()
    if not lab.events.empty():
        raise lab.events.get()[1]
    if case in {"relay-only", "ready-change"}:
        assert not lab.blocked and not lab.normal, "forced relay contacted a UDP endpoint"
    elif case in {"relay-auto", "relay-smart", "direct-only", "auto-retry", "auto-udp",
                  "auto-peer-lost", "auto-local-back"}:
        assert lab.normal == {"127.0.0.1", "127.0.0.2"}, "missing blocked peer traffic"
    if case == "relay-smart":
        assert lab.anchor_auxiliary and lab.auxiliary, "missing enhanced UDP discovery"
        assert not lab.forwards, "traffic crossed the blocked direct path"
    else:
        assert not lab.tx and not lab.auxiliary, "unexpected enhanced probing"


def main():
    if sys.platform != "win32" or not __debug__:
        raise SystemExit("Use Windows Python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True, help="Linux x64 NestLink server")
    parser.add_argument("--bin", type=Path, default=ROOT / "build/win/client/Release")
    parser.add_argument("--signaling-ms", type=int, default=0)
    parser.add_argument("cases", nargs="*", metavar="CASE", help=", ".join(CASES))
    args = parser.parse_args()
    if not 0 <= args.signaling_ms <= 1000:
        parser.error("Use 0-1000 ms per signaling read")
    if not set(args.cases) <= set(CASES):
        parser.error("Choose from " + ", ".join(CASES))
    exe = (args.bin / "native_mesh_test.exe").resolve(strict=True)
    if not exe.is_file() or exe.name != "native_mesh_test.exe":
        raise ValueError("Use the dedicated mesh fixture")
    daemon = subprocess.check_output(["docker", "context", "inspect", "--format",
                                      "{{.Endpoints.docker.Host}}"], text=True)
    if os.getenv("DOCKER_HOST") or not daemon.startswith("npipe://"):
        raise RuntimeError("Only local Docker Desktop is supported")
    cases = args.cases or CASES
    # Web setup and account creation plus five pairs of desktop logins.
    for offset in range(0, len(cases), 5):
        with gateway(ROOT, args) as (env, console):
            asyncio.run(create_guest(env))
            for case in cases[offset:offset + 5]:
                exercise(exe, env, case)
                counts = subprocess.check_output([*console, "audit"], text=True).strip()
                assert counts == "0 0", "temporary device or call left behind"


if __name__ == "__main__":
    main()
