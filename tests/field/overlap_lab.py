"""Run two native Windows runtimes against a disposable loopback gateway."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time


# The three functions below run ONLY inside a disposable, networkless container.
SIGNALING = ("127.0.0.1", 28747)


def serve():
    os.umask(0o077)
    os.chdir("/lab")
    shutil.copytree("/frontend", "web")
    shutil.copyfile("/icon", "web/icon.svg")
    pw = subprocess.check_output(["/nestlink", "--init", "/lab/test.db"], text=True).strip()
    cfg = dict(port=SIGNALING[1], domain=sys.argv[2], web="/lab/web",
               database="/lab/test.db", gateway=secrets.token_hex(32))
    if len(sys.argv) > 3:
        cfg["relayMbps"] = int(sys.argv[3])
    Path("settings.json").write_text(json.dumps(cfg))
    with subprocess.Popen(["/nestlink", "--config", "/lab/settings.json"],
                          stdout=subprocess.DEVNULL) as child:
        try:
            for _ in range(100):
                if child.poll() is not None:
                    raise RuntimeError("Fixture stopped before login")
                try:
                    socket.create_connection(SIGNALING, .3).close()
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("Loopback startup")
            print(pw, flush=True)
            sys.stdin.buffer.read(1)
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()


def connect():
    # The only pipe into the isolated server is a fixture login or a WebSocket
    # signaling or authenticated stream session. There is no external network.
    head = bytearray()
    while b"\r\n\r\n" not in head:
        piece = os.read(0, 8192)
        if not piece or len(head) + len(piece) > 32768:
            return
        head.extend(piece)
    head, body = bytes(head).split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    public = {b"GET /" + name + b" HTTP/1.1" for name in
              (b"", b"health", b"style.css", b"icon.svg", b"channel.js", b"app.js", b"controls.js",
               b"remote.js", b"assist.js", b"exchange.js", b"signal.js")}
    if lines[0] not in public and lines[0] not in (b"POST /api/v1/login HTTP/1.1", b"POST /api/v1/users HTTP/1.1",
                        b"GET /api/v1/link HTTP/1.1",
                        b"GET /api/v1/stream HTTP/1.1", b"GET /api/v1/assist HTTP/1.1"):
        return
    key = json.loads(Path("/lab/settings.json").read_bytes())["gateway"].encode("ascii")
    lines = [line for line in lines if not line.lower().startswith((b"host:", b"x-nestlink-"))]
    lines += [b"Host: " + sys.argv[2].encode("ascii"), b"X-NestLink-IP: 127.0.0.1", b"X-NestLink-Gateway: " + key]
    with socket.create_connection(SIGNALING, 2) as sock:
        sock.settimeout(120)
        sock.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + body)
        while True:
            ready, _, _ = select.select([0, sock], [], [], 120)
            if not ready:
                return
            if 0 in ready:
                part = os.read(0, 32768)
                if not part:
                    return
                sock.sendall(part)
            if sock in ready:
                part = sock.recv(32768)
                if not part:
                    return
                sys.stdout.buffer.write(part)
                sys.stdout.buffer.flush()


def audit():
    with sqlite3.connect("file:/lab/test.db?mode=ro", uri=True) as db:
        # Ended calls retain the final permissions in the audit history.
        active = "ended IS NULL"
        print(db.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
              db.execute("SELECT COUNT(*) FROM access_log WHERE " + active).fetchone()[0])


class Link(socketserver.BaseRequestHandler):
    def handle(self):
        if self.client_address[0] != "127.0.0.1":
            return
        sock = self.request
        sock.settimeout(120)
        with subprocess.Popen(self.server.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as child:
            def feed():
                try:
                    with child.stdin:
                        while data := sock.recv(32768):
                            child.stdin.write(data)
                            child.stdin.flush()
                except (OSError, ValueError):
                    pass

            task = threading.Thread(target=feed, daemon=True)
            task.start()
            try:
                while data := child.stdout.read1(32768):
                    if self.server.delay:
                        time.sleep(self.server.delay)
                    sock.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                task.join(timeout=2)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()


@contextlib.contextmanager
def gateway(root, args, domain="console.localhost", relay_mbps=None):
    assert domain in ("console.localhost", "help.localhost")
    name = "nl-lab-" + secrets.token_hex(8)
    user = "65534:65534"
    run = ["docker", "run", "--rm", "-i", "--pull=never", "--network=none", "--name", name,
           "--log-driver=none", "--user", user, "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges", "--tmpfs", "/lab:rw,noexec,nosuid,size=32m,mode=1777",
           "--memory=256m", "--pids-limit=96"]
    for path, dst in [(args.server, "nestlink"), (root / "web", "frontend"), (root / "brand/icon.svg", "icon"),
                      (Path(__file__), "runner.py")]:
        src = path.resolve(strict=True)
        if "," in str(src):
            raise ValueError("Unsupported Docker bind path")
        run += ["--mount", f"type=bind,source={src},target=/{dst},readonly"]
    command = ["python", "-I", "-B", "-u", "/runner.py"]
    console = ["docker", "exec", "-i", "--user", user, name, *command]
    rate = [] if relay_mbps is None else [str(relay_mbps)]
    with subprocess.Popen([*run, "python:3.13-slim", *command, "serve", domain, *rate],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        try:
            pwd = server.stdout.readline().decode().strip()
            if not pwd:
                raise RuntimeError("Cannot start disposable signaling service")
            with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Link) as listener:
                listener.command = [*console, "connect", domain]
                listener.delay = args.signaling_ms / 1000
                thread = threading.Thread(target=listener.serve_forever, daemon=True)
                thread.start()
                try:
                    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("NESTLINK_")}
                    env.update(NESTLINK_TEST_URL=f"http://127.0.0.1:{listener.server_address[1]}",
                               NESTLINK_TEST_PASSWORD=pwd, NESTLINK_TEST_SOFTWARE="1", PYTHONUTF8="1")
                    yield env, console
                finally:
                    listener.shutdown()
                    thread.join(timeout=3)
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.terminate()
            if subprocess.check_output(["docker", "ps", "-aq", "--filter", f"name=^/{name}$"]).strip():
                raise RuntimeError("Temporary service has not exited")
            print("Temporary test server exited", flush=True)


def exercise(root, args, cases):
    with contextlib.ExitStack() as stack:
        # Exercise the real server's shared bandwidth budget, not a mock ACK.
        rate = 2 if "relay-quality" in cases else None
        env, console = stack.enter_context(gateway(root, args, relay_mbps=rate))
        checks = [console]
        if "guest-access" in cases:
            second, origin = stack.enter_context(gateway(root, args))
            env.update(NESTLINK_ORIGIN_URL=second["NESTLINK_TEST_URL"],
                       NESTLINK_ORIGIN_PASSWORD=second["NESTLINK_TEST_PASSWORD"])
            checks.append(origin)
        for case in cases:
            subprocess.run([sys.executable, "-B", str(root / "tests/field/native_pair.py"),
                            str(args.exe), "--mode", case, *(["--media-link"] if args.media_link else [])],
                           env=env, check=True, timeout=300)
            for service in checks:
                counts = subprocess.check_output([*service, "audit"], text=True).strip()
                print("Remaining devices, unfinished calls:", counts, flush=True)
                if counts != "0 0":
                    raise RuntimeError("Temporary account cleanup failed")


def main():
    if sys.platform != "win32" or not __debug__:
        raise SystemExit("Use Windows Python without -O")
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    from native_pair import SINGLE, PAIRED, SUCCESS
    parser.add_argument("--native", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("cases", nargs="+", metavar="CASE", choices=sorted(SINGLE | PAIRED),
                        help="one or more native scenarios, e.g. standard wan recovery")
    parser.add_argument("--server", type=Path, required=True, help="Linux x64 NestLink server")
    parser.add_argument("--bin", type=Path, default=root / "build/win/client/Release")
    parser.add_argument("--media-link", action="store_true")
    parser.add_argument("--signaling-ms", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.signaling_ms <= 1000:
        parser.error("Use 0-1000 ms per signaling read")
    if args.media_link and not set(args.cases) <= SUCCESS:
        parser.error("Delayed media requires a successful video case")
    file = "native_pair_test.exe"
    args.exe = (args.bin / file).resolve(strict=True)
    if not args.exe.is_file() or args.exe.name != file:
        raise ValueError("Use the dedicated local fixture")
    daemon = subprocess.check_output(["docker", "context", "inspect", "--format",
                                      "{{.Endpoints.docker.Host}}"], text=True)
    if os.getenv("DOCKER_HOST") or not daemon.startswith("npipe://"):
        raise RuntimeError("Only local Docker Desktop is supported")
    # The two-server test deliberately toggles persistent admin policy. Run
    # it on its own stores so the following direct-only experiments retain
    # their default configuration and stay within the login rate limit.
    batch = []
    for case in args.cases:
        if case in {"guest-access", "guest-lan", "relay-quality"}:
            if batch:
                exercise(root, args, batch)
                batch = []
            exercise(root, args, [case])
        else:
            batch.append(case)
            if len(batch) == 6:
                exercise(root, args, batch)
                batch = []
    if batch:
        exercise(root, args, batch)


if __name__ == "__main__":
    if sys.platform == "linux" and Path(__file__) == Path("/runner.py") and Path("/.dockerenv").exists():
        {"serve": serve, "connect": connect, "audit": audit}[sys.argv[1]]()
    else:
        main()
