"""Run only inside a fresh, disposable hosted Windows CI VM."""
import asyncio
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile

from aiohttp import web


async def check(exe, folder):
    password, token = secrets.token_hex(16), secrets.token_hex(32)
    visited = []

    async def login(request):
        body = await request.json()
        assert body["user"] == "test" and body["password"] == password
        visited.append(body["name"])
        if body["name"] == "redirect":
            raise web.HTTPTemporaryRedirect("/unexpected")
        return web.json_response(dict(token=token, id=secrets.token_hex(8), version=body["version"]))

    async def unexpected(request):
        visited.append("unexpected")
        return web.Response(status=403)

    async def link(request):
        ws = web.WebSocketResponse(compress=False)
        await ws.prepare(request)
        auth = await ws.receive_json()
        assert auth["op"] == "auth" and auth["token"] == token
        await ws.send_json({"op": "welcome"})
        await ws.send_bytes(await ws.receive_bytes())
        await ws.close()
        return ws

    cert, key = folder / "test.crt", folder / "test.key"
    serial = "01" + secrets.token_hex(14)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
                    "-set_serial", "0x" + serial,
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
                    "-out", cert, "-keyout", key], check=True, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    app = web.Application()
    app.router.add_post("/api/login", login)
    app.router.add_route("*", "/unexpected", unexpected)
    app.router.add_get("/v1/link", link)
    runner = web.AppRunner(app)
    await runner.setup()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        await web.SockSite(runner, sock, ssl_context=context).start()

        async def run_client(mode):
            env = {**os.environ, "NESTLINK_TEST_URL": f"https://localhost:{port}",
                   "NESTLINK_TLS_FIXTURE": mode, "NESTLINK_TEST_PASSWORD": password}
            await asyncio.to_thread(subprocess.run, [exe], env=env, check=True, timeout=40)

        try:
            await run_client("untrusted")
            assert not visited
            subprocess.run(["certutil", "-f", "-addstore", "Root", cert], check=True)
            try:
                subprocess.run(["certutil", "-store", "Root", serial], check=True, stdout=subprocess.DEVNULL)
                await run_client("trusted")
                assert visited == ["native", "redirect"]
            finally:
                subprocess.run(["certutil", "-delstore", "Root", serial], check=True)
                assert subprocess.run(["certutil", "-store", "Root", serial], stdout=subprocess.DEVNULL).returncode
        finally:
            await runner.cleanup()
    print("PASS: untrusted certificate blocked, HTTPS, WSS binary, login redirect blocked")


if __name__ == "__main__":
    if not (os.name == "nt" and os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("NESTLINK_RUNNER") == "github-hosted" and os.getenv("RUNNER_OS") == "Windows"):
        sys.exit("Only for disposable, hosted Windows CI runners.")
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(check(sys.argv[1], Path(folder)))
