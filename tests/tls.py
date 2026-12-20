"""Only the rejection test is allowed outside disposable Windows CI."""
import asyncio
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


async def check(exe, folder, untrusted_only):
    password, token = secrets.token_hex(16), secrets.token_hex(32)
    visited = []

    async def login(request):
        body = await request.json()
        assert body["user"] == "test" and body["password"] == password
        assert not body["web"] and len(body["deviceKey"]) == 64 and len(body["publicKey"]) == 130
        visited.append(body["name"])
        if body["name"] == "redirect":
            raise web.HTTPTemporaryRedirect("/unexpected")
        return web.json_response(dict(token=token, id=secrets.token_hex(8), version=body["version"]))

    async def health(request):
        if "X-NestLink-Access" not in request.headers:
            raise web.HTTPTemporaryRedirect("/unexpected")
        assert request.headers["X-NestLink-Access"] == "a" * 32
        visited.append(request.method)
        return web.Response(status=405 if request.method == "HEAD" else 204)

    async def echo(request):
        data = await request.read()
        assert data == b"z" * 70001
        visited.append("echo")
        return web.Response(body=data)

    async def unexpected(request):
        visited.append("unexpected")
        return web.Response(status=403)

    async def link(request):
        ws = web.WebSocketResponse(compress=False)
        await ws.prepare(request)
        auth = await ws.receive_json()
        assert auth["op"] == "auth" and auth["token"] == token and len(auth["publicKey"]) == 130
        await ws.send_json({"op": "welcome"})
        await ws.send_bytes(await ws.receive_bytes())
        await ws.close()
        return ws

    cert, key = folder / "test.crt", folder / "test.key"
    serial = "01" + secrets.token_hex(14)
    now = datetime.now(timezone.utc)
    secret = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    local = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf = (x509.CertificateBuilder().subject_name(local).issuer_name(local)
            .serial_number(int(serial, 16)).public_key(secret.public_key())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(IPv4Address("127.0.0.1"))]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(secret, hashes.SHA256()))
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(secret.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    app = web.Application()
    app.router.add_get("/", health)
    app.router.add_post("/echo", echo)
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
            if untrusted_only:
                print("PASS: WinHTTP and Schannel both rejected the temporary untrusted certificate")
                return
            subprocess.run(["certutil", "-f", "-addstore", "Root", cert], check=True)
            try:
                subprocess.run(["certutil", "-store", "Root", serial], check=True, stdout=subprocess.DEVNULL)
                await run_client("trusted")
                assert visited == ["HEAD", "GET", "echo", "native", "redirect"]
            finally:
                subprocess.run(["certutil", "-delstore", "Root", serial], check=True)
                assert subprocess.run(["certutil", "-store", "Root", serial], stdout=subprocess.DEVNULL).returncode
        finally:
            await runner.cleanup()
    print("PASS: TLS validation, HEAD fallback, HTTPS echo, WSS binary and blocked redirects")


if __name__ == "__main__":
    untrusted = sys.argv[2:] == ["--untrusted-only"]
    if not untrusted and not (os.name == "nt" and os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("NESTLINK_RUNNER") == "github-hosted" and os.getenv("RUNNER_OS") == "Windows"):
        sys.exit("Only for disposable, hosted Windows CI runners.")
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(check(sys.argv[1], Path(folder), untrusted))
