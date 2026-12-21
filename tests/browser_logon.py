"""Exercise the actual worker through a disposable encrypted browser session.

The test listener terminates TLS and stops at the opening CredSSP message.
No Windows service, real desktop, account or password is used.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import json
import secrets
import ssl
import tempfile
import time
import os
import queue
import subprocess
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def listener():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TEST-PC")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .sign(key, hashes.SHA256()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.TemporaryDirectory() as tmp:
        private, public = Path(tmp) / "key.pem", Path(tmp) / "cert.pem"
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        context.load_cert_chain(public, private)
    return context, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def login(tab, ws, channel, pin, password):
    ws.send(channel.seal(dict(kind="rights", control=True, locked=True, desktop="locked", unlock=True)))
    tab.locator("#windows-open").click()
    tab.locator("#windows-user").fill(".\\demo")
    tab.locator("#windows-password").fill(password)
    tab.locator("#windows-submit").click(timeout=20000)
    j = channel.event(ws, "windows")
    assert j["action"] == "open" and set(j) == {"kind", "action", "id"}
    tag = j["id"]
    ws.send(channel.seal(dict(kind="rights", control=True, locked=True, desktop="login", unlock=False)))
    ws.send(channel.seal(dict(kind="windows", action="ready", id=tag, certificate=pin, computer="TEST-PC")))
    tab.locator("#windows-stop").wait_for()
    assert not tab.locator("#windows-password").input_value()
    return b"D" + tag.encode()


def read_record(ws, channel, prefix):
    until = time.monotonic() + 12
    while time.monotonic() < until:
        packet = ws.recv(timeout=10)
        if isinstance(packet, str):
            assert json.loads(packet)["op"] not in ("error", "ended")
            continue
        data = channel.open(packet)
        if data.startswith(prefix + b"d"):
            block = data[18:]
            assert 0 < len(block) <= 32768
            ws.send(channel.seal(prefix + b"a" + str(len(block)).encode()))
            return block
        if data[:1] == b"J":
            j = json.loads(data[1:])
            if j.get("kind") == "windows" and j.get("action") == "close" and j.get("id") == prefix[1:].decode():
                return None
    raise AssertionError("Windows login record timeout")


def check_login(tab, ws, channel):
    ws.send(channel.seal(dict(kind="rights", control=True, locked=True, desktop="secure", unlock=False)))
    tab.get_by_text("请在对方电脑完成系统确认", exact=False).wait_for()
    assert not tab.locator("#windows-open").is_visible()
    ws.send(channel.seal(dict(kind="rights", control=False, locked=True, desktop="locked", unlock=True)))
    tab.get_by_text("对方电脑已锁屏，解锁后自动继续").wait_for()
    assert not tab.locator("#windows-open").is_visible()
    context, valid = listener()
    password = secrets.token_hex(18)
    for case in ("downgrade", "mismatch", "tls"):
        prefix = login(tab, ws, channel, "0" * 64 if case == "mismatch" else valid, password)
        request = read_record(ws, channel, prefix)
        assert request and request[:2] == b"\x03\x00" and request[5] == 0xe0
        assert password.encode() not in request and int.from_bytes(request[-4:], "little") == 10
        selected = 1 if case == "downgrade" else 2
        ws.send(channel.seal(prefix + b"d" + bytes.fromhex("030000130ed0000012340002000800")
                             + selected.to_bytes(4, "little")))
        if case == "downgrade":
            assert read_record(ws, channel, prefix) is None
            tab.get_by_text("对方电脑未提供可用的网络级别身份验证。").wait_for()
            continue
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = context.wrap_bio(incoming, outgoing, server_side=True)
        connected = rejected = False
        for _ in range(12):
            packet = read_record(ws, channel, prefix)
            if packet is None:
                rejected = True
                break
            assert password.encode() not in packet and password.encode("utf-16le") not in packet
            incoming.write(packet)
            try:
                if not connected:
                    tls.do_handshake()
                    connected = True
                block = tls.read(32768)
                assert case == "tls" and block.startswith(b"\x30") and len(block) > 16
                ws.send(channel.seal(dict(kind="windows", action="failed", id=prefix[1:].decode())))
                tab.get_by_text("对方电脑的远程桌面服务或证书暂不可用。").wait_for()
                break
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                assert case == "mismatch" and read_record(ws, channel, prefix) is None
                rejected = True
                break
            while outgoing.pending:
                ws.send(channel.seal(prefix + b"d" + outgoing.read(1100)))
        else:
            raise AssertionError("TLS/CredSSP incomplete")
        if case == "mismatch":
            assert rejected and not connected
            tab.get_by_text("无法验证这台电脑的远程桌面证书，登录已停止。").wait_for()
        else:
            assert connected and not rejected
    assert not tab.evaluate("p => JSON.stringify([localStorage, sessionStorage]).includes(p)", password)
    assert not tab.locator("#windows-password").input_value()
    print("PASS: secure desktop isolation, NLA downgrade refusal, certificate pin, TLS and CredSSP start", flush=True)
    if os.getenv("NESTLINK_TEST_RDP"):
        check_virtual_desktop(tab, ws, channel)


def check_virtual_desktop(tab, ws, channel):
    """Real NLA, bitmap output and keyboard input against a throwaway Xvfb."""
    command = [sys.executable, "-B", "tests/rdp_fixture.py"]
    if os.getenv("NESTLINK_TEST_RDP_CONTAINER"):
        command = ["docker", "exec", "-i", os.environ["NESTLINK_TEST_RDP_CONTAINER"],
                   "python3", "-B", "tests/rdp_fixture.py"]
    secret = secrets.token_hex(16)
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        try:
            server.stdin.write((secret + "\n").encode())
            server.stdin.flush()
            pin = server.stdout.readline().decode("ascii").strip()
            assert len(pin) == 64
            prefix = login(tab, ws, channel, pin, secret)
            packets = queue.Queue(32)

            def read():
                while block := server.stdout.read1(32768):
                    packets.put(block)
                packets.put(None)

            threading.Thread(target=read, daemon=True).start()
            until = time.monotonic() + 20
            typed = False
            while time.monotonic() < until:
                while not packets.empty():
                    block = packets.get()
                    assert block is not None, "RDP fixture disconnected"
                    ws.send(channel.seal(prefix + b"d" + block))
                try:
                    packet = ws.recv(timeout=.04)
                except TimeoutError:
                    packet = None
                if isinstance(packet, bytes):
                    block = channel.open(packet)
                    if block.startswith(prefix + b"d"):
                        server.stdin.write(block[18:])
                        server.stdin.flush()
                        ws.send(channel.seal(prefix + b"a" + str(len(block)-18).encode()))
                    elif block.startswith(b"J") and json.loads(block[1:]).get("kind") == "windows":
                        raise AssertionError("RDP client stopped: " + tab.locator("#toast").inner_text())
                if not typed and tab.evaluate("Boolean(windowsLogin?.active)"):
                    color = tab.evaluate("Array.from(context.getImageData(10,10,1,1).data)")
                    if not (color[2] > color[1] > color[0]):
                        continue
                    tab.locator("#screen").press("q")
                    typed = True
                    until = time.monotonic() + 1
            assert typed, "no RDP graphics"
            tab.locator("#windows-stop").click()
            server.stdin.close()
            assert server.wait(timeout=6) == 0
            print("PASS: real NLA, RDP graphics, keyboard and exit on an isolated virtual display", flush=True)
        finally:
            if not server.stdin.closed:
                server.stdin.close()
            if server.poll() is None:
                server.wait(timeout=8)
