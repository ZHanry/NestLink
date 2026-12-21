"""Disposable NLA host for the Linux runner. Use a fresh Xvfb only."""
import contextlib
import hashlib
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time


@contextlib.contextmanager
def child(*args, env, out):
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=sys.stderr)
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def fixture(home):
    # The shadow server must never attach to an existing display or service.
    env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    password = sys.stdin.buffer.readline().strip().decode("ascii")
    assert len(password) == 32 and password.isalnum()
    sam = home / "test.sam"
    sam.write_bytes(subprocess.check_output(["winpr-hash3", "-u", "demo", "-p", password, "-f", "sam"], env=env))
    with contextlib.ExitStack() as stack:
        x = stack.enter_context(child("Xvfb", "-displayfd", "1", "-nolisten", "tcp", "-noreset",
                                      "-screen", "0", "1024x768x24", env=env, out=subprocess.PIPE))
        display = x.stdout.readline().strip()
        assert display.isdigit() and x.poll() is None
        env["DISPLAY"] = ":" + display.decode()
        subprocess.run(["xsetroot", "-solid", "#225599"], check=True, env=env)
        events = stack.enter_context((home / "events").open("wb"))
        stack.enter_context(child("xev", "-root", "-event", "keyboard", env=env, out=events))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = stack.enter_context(child("freerdp-shadow-cli3", "/bind-address:127.0.0.1",
            "/port:" + str(port), "/sec:nla", "/sam-file:" + str(sam), "-gfx", "-rfx", "-nsc",
            "/log-level:ERROR", env=env, out=subprocess.DEVNULL))
        cert = home / ".config/freerdp/shadow/shadow.crt"
        for _ in range(100):
            assert x.poll() is None and server.poll() is None
            if cert.exists() and cert.stat().st_size:
                try:
                    conn = socket.create_connection(("127.0.0.1", port), timeout=8)
                    break
                except ConnectionRefusedError:
                    pass
            time.sleep(.05)
        else:
            raise AssertionError("NLA test server not listening")
        with conn:
            der = ssl.PEM_cert_to_DER_cert(cert.read_text().rstrip("\0"))
            print(hashlib.sha256(der).hexdigest(), flush=True)
            while True:
                r, _, _ = select.select([conn, 0], [], [], 15)
                if not r:
                    raise TimeoutError("RDP fixture idle")
                if 0 in r:
                    data = os.read(0, 32768)
                    if not data:
                        break
                    conn.sendall(data)
                if conn in r:
                    data = conn.recv(32768)
                    if not data:
                        break
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
            assert b"keysym 0x71, q" in (home / "events").read_bytes(), "no virtual keyboard event"


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        fixture(Path(tmp))
