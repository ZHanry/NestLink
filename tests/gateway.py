"""A self-contained HTTPS deployment for functional and Windows loopback tests.

Run only in a disposable Linux test environment. Caddy uses its own test CA.
"""
import asyncio
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import tempfile
from pathlib import Path
from contextlib import closing, contextmanager

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging/server"))
from gateway import certificate_bridge, domain_ok, fragments, merge  # noqa: E402

HOST = "console.localhost"
VERSION = (ROOT / "VERSION").read_text().strip()


@contextmanager
def gateway(binary, where, bridge=False):
    os.umask(0o077)
    where.mkdir(parents=True, exist_ok=True)
    web = where / "web"
    web.mkdir(exist_ok=True)
    for file in (ROOT / "web").glob("*"):
        shutil.copy(file, web)
    shutil.copy(ROOT / "brand/icon.svg", web)
    db = where / "test.db"
    if not db.exists():
        (where / "password").write_bytes(subprocess.check_output([binary, "--init", db]))
    key = os.urandom(32).hex()
    cfg = where / "config.json"
    config = dict(database=str(db), web=str(web), gateway=key, port=28747, domain=HOST)
    if os.getenv("NESTLINK_TEST_STUN_PORT"):
        config.update(stunPort=28748, stunServer="127.0.0.1:" + str(int(os.environ["NESTLINK_TEST_STUN_PORT"])))
    cfg.write_text(json.dumps(config))
    options, sites = fragments(HOST, key)
    if bridge:
        options = options.replace("127.0.0.1:28747/allow", "127.0.0.1:28992/allow")
    # Use the product proxy rules, but issue certificates from an isolated local CA.
    caddy = where / "Caddyfile"
    test_rules = """{
    admin off
    http_port 8081
    https_port 8443
    skip_install_trust
    local_certs
    %s
}
%s
:8080 {
    @tunnel host *.tunnel.%s
    handle @tunnel {
        reverse_proxy 127.0.0.1:28747 {
            header_up X-NestLink-Gateway %s
            header_up X-NestLink-IP {remote_host}
        }
    }
    handle {
        reverse_proxy 127.0.0.1:28747 {
            header_up Host %s
            header_up X-NestLink-Gateway %s
            header_up X-NestLink-IP {remote_host}
        }
    }
}
""" % (options, sites, HOST, key, HOST, key)
    caddy.write_text(test_rules)
    settings = {**os.environ, "XDG_DATA_HOME": str(where / "data"), "XDG_CONFIG_HOME": str(where / "conf")}
    command = ["caddy", "run", "--config", caddy, "--adapter", "caddyfile"]
    if bridge:
        prepared = json.loads(subprocess.check_output(
            ["caddy", "adapt", "--config", caddy, "--adapter", "caddyfile"], env=settings))
        prepared["admin"] = {"listen": "unix/" + str(where / "admin.sock")}
        socket_path = str(where / "upstream.sock")
        servers = prepared["apps"]["http"]["servers"]
        # The second listener keeps the incoming Host unchanged, just like
        # the byte-forwarding Unix socket used by an external container.
        servers["bridge"] = {"listen": ["unix/" + socket_path], "routes": [
            {"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:28747"}]}]},
        ]}
        permit = servers["nestlink_permit"] = certificate_bridge(socket_path)
        (where / "fixed.json").write_text(json.dumps(prepared))
        del permit["routes"][0]["handle"][0]["headers"]
        (where / "broken.json").write_text(json.dumps(prepared))
        command = ["caddy", "run", "--config", where / "broken.json"]
    service = subprocess.Popen([binary, "--config", cfg])
    proxy = subprocess.Popen(command,
                             env=settings, stdout=(where / "caddy.log").open("w"), stderr=subprocess.STDOUT)
    try:
        ca = where / "data/caddy/pki/authorities/local/root.crt"
        for _ in range(100):
            if service.poll() is not None or proxy.poll() is not None:
                raise RuntimeError("deployment failed")
            if ca.exists() and test_ready(ca):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("TLS service did not start")
        yield ca
    finally:
        for proc in (proxy, service):
            proc.terminate()
            proc.wait(timeout=10)


def test_ready(ca):
    # TLS can be ready while the backend is still starting (e.g. QEMU).
    # Wait for the real health response within the existing startup limit.
    try:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_verify_locations(cafile=str(ca))
        with socket.create_connection(("127.0.0.1", 8443), timeout=.5) as conn:
            with tls.wrap_socket(conn, server_hostname=HOST) as https:
                https.sendall(f"GET /health HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
                reply = http.client.HTTPResponse(https)
                reply.begin()
                return reply.status == 200 and json.loads(reply.read()).get("ok") is True
    except (OSError, http.client.HTTPException, ValueError):
        return False


def check(ca, where, bridge=False):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cafile=str(ca))

    def get(host, path="/health"):
        with socket.create_connection(("127.0.0.1", 8443), timeout=4) as conn:
            with tls.wrap_socket(conn, server_hostname=host) as https:
                https.sendall(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n").encode())
                resp = http.client.HTTPResponse(https)
                resp.begin()
                return resp.status, resp.read()

    status, raw = get(HOST)
    assert status == 200 and json.loads(raw)["version"] == VERSION
    bad_site = "inactive.tunnel." + HOST
    try:
        get(bad_site)
    except ssl.SSLError:
        pass
    else:
        raise AssertionError("unpublished site got a certificate")
    async def published():
        import integration as test
        test.PORT = 28747
        config = json.loads((where / "config.json").read_text())
        test.KEY = config["gateway"]
        session = test.login((where / "password").read_text().strip(), "Gateway")
        async with test.link() as host:
            await test.attach(host, session, config.get("stunServer", ""))
            await test.send(host, "publish", protocol="https", public=True, label="music", port=3000)
            entry = await test.get(host, "published")
            entry.pop("op")
            def allowed():
                return test.request("/allow?domain=" + test.SITE, host="127.0.0.1:28747", key=None)[0]
            def permit(site=test.SITE, method="GET", path="/allow", headers=None):
                with closing(http.client.HTTPConnection("127.0.0.1", 28992, timeout=3)) as conn:
                    conn.request(method, path + "?domain=" + site, headers=headers or {})
                    return conn.getresponse().status
            async def sync():
                await test.send(host, "ping")
                await test.get(host, "pong")
            assert allowed() == 403
            if bridge:
                assert permit() == 403
            try:
                get(test.SITE)
            except ssl.SSLError:
                pass
            else:
                raise AssertionError("saved but inactive site got a certificate")
            await test.send(host, "enable", **entry)
            await sync()
            assert allowed() == 200
            if bridge:
                assert permit() == 403 and permit(headers={"Host": "127.0.0.1:28747"}) == 200
                try:
                    get(test.SITE)
                except ssl.SSLError:
                    pass
                else:
                    raise AssertionError("invalid Host still issued a certificate")
                current = json.loads((where / "broken.json").read_text())
                internal = current["apps"]["http"]["servers"]["nestlink_permit"]
                internal["routes"][0]["handle"][0]["headers"] = {
                    "request": {"set": {"Host": ["127.0.0.1:28747"]}}}
                assert current == json.loads((where / "fixed.json").read_text())
                config_file = ["--config", where / "fixed.json"]
                env = {**os.environ, "XDG_DATA_HOME": str(where / "data"), "XDG_CONFIG_HOME": str(where / "conf")}
                subprocess.run(["caddy", "validate", *config_file], env=env, check=True, capture_output=True)
                subprocess.run(["caddy", "reload", "--address", current["admin"]["listen"], *config_file],
                               env=env, check=True, timeout=10)
                assert permit() == 200 and permit(bad_site) == 403
                assert permit(method="POST") == 403 and permit(path="/health") == 403
                assert permit(headers={"X-NestLink-Gateway": "invalid"}) == 403
                assert get(HOST, "/allow?domain=" + test.SITE)[0] in (403, 404)
                assert get(HOST)[0] == 200
                print("PASS: reproduced wrong Host and TLS failure, private Host-only reload, "
                      "active domain only, public /allow denied", flush=True)
            assert test.request("/health", host=test.SITE, more={"X-Forwarded-Proto": "http"})[0] == 404
            # Never forward a cleartext visitor, even with an untrusted spoofed scheme.
            plain = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
            plain.request("GET", "/", headers={"Host": test.SITE, "X-Forwarded-Proto": "https"})
            assert plain.getresponse().status == 404
            plain.close()
            visitor = asyncio.create_task(asyncio.to_thread(get, test.SITE))
            ticket = await test.get(host, "stream")
            async with test.link("stream") as stream:
                await test.send(stream, "stream", ticket=ticket["ticket"])
                head = await asyncio.wait_for(stream.recv(), 5)
                assert test.KEY.encode() not in head and head.startswith(b"GET /health")
                await stream.send(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nactive")
                assert await visitor == (200, b"active")
                await asyncio.wait_for(stream.wait_closed(), 5)
            for pause in (True, False):
                await test.send(host, "pause_route", id=entry["id"], revision=entry["revision"], paused=pause)
                await sync()
                assert get(test.SITE)[0] == 404 and allowed() == 403
                if bridge:
                    assert permit() == 403
            await test.send(host, "enable", **entry)
            await sync()
            assert allowed() == 200
            await test.send(host, "unpublish", id=entry["id"])
            await sync()
            assert get(test.SITE)[0] == 404 and allowed() == 403
            if bridge:
                assert permit() == 403
            await test.send(host, "logout")
            await asyncio.wait_for(host.wait_closed(), 5)
    asyncio.run(published())
    print("PASS: trusted HTTPS, inactive domain denial, live site and removal with cached certificate", flush=True)


if __name__ == "__main__":
    assert domain_ok(HOST)
    for bad in ("a", "1.2.3.4", "host.test/path", "user@host.test", "a.b\n", "*.test", "bad-.test"):
        assert not domain_ok(bad)
    original = "# Existing site\n{\n  admin localhost:2019\n}\nother.test {\n respond 200\n}\n"
    assert "other.test {" in merge(original)
    assert merge(original).count("import /etc/nestlink") == 2
    for bad in ("", "host:1234", "/a/../b", "/run//x", "/tmp/{name}", "/tmp/sock\n"):
        try:
            certificate_bridge(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid bridge name")
    if len(sys.argv) == 2 and not os.getenv("NESTLINK_BROWSER_PYTHON"):
        with tempfile.TemporaryDirectory() as tmp:
            with gateway(sys.argv[1], Path(tmp), bridge=True) as ca:
                check(ca, Path(tmp), bridge=True)
    with tempfile.TemporaryDirectory() as tmp:
        where = Path(sys.argv[2] if len(sys.argv) == 3 else tmp)
        with gateway(sys.argv[1], where) as ca:
            check(ca, where)
            if os.getenv("NESTLINK_BROWSER_PYTHON"):
                env = {**os.environ, "NESTLINK_TEST_BROWSER": "chrome", "NESTLINK_TEST_UI_ONLY": "1",
                       "NESTLINK_TEST_HTTP": "8080", "NESTLINK_TEST_HTTPS": "8443",
                       "NESTLINK_TEST_PASSWORD": (where / "password").read_text().strip()}
                subprocess.run([env["NESTLINK_BROWSER_PYTHON"], "-B", ROOT / "tests/browser.py"],
                               check=True, timeout=90, env=env)
            if len(sys.argv) == 3:
                signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
                signal.pause()
