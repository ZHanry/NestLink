"""Use a separate browser profile and the disposable gateway in tests/gateway.py."""
import http.client
import hashlib
from concurrent.futures import ThreadPoolExecutor
import struct
import secrets
from secure import Channel, Identity
import json
import os
from pathlib import Path

from playwright.sync_api import sync_playwright
from websockets.sync.client import connect

HOST = "console.localhost"
SITE = "preview.tunnel." + HOST
ACCESS = secrets.token_hex(16)
VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
PASSWORD = os.environ["NESTLINK_TEST_PASSWORD"]
PORT = int(os.getenv("NESTLINK_TEST_HTTP", "19241"))
TLS_PORT = int(os.getenv("NESTLINK_TEST_HTTPS", "19242"))


def receive(ws, op):
    for _ in range(30):
        j = json.loads(ws.recv(timeout=8))
        if j["op"] == op:
            return j
        assert j["op"] != "error", j
    raise AssertionError(op)


def send(ws, op, **args):
    ws.send(json.dumps({"op": op, **args}))


def host(ws):
    global identity, host_id, route, guest
    identity=Identity()
    httpc = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    body = dict(version=VERSION, name="Studio-PC", user="admin", password=PASSWORD,
                web=False, deviceKey=secrets.token_hex(32), publicKey=identity.public)
    httpc.request("POST", "/api/login", json.dumps(body), {"Content-Type": "application/json"})
    res = httpc.getresponse()
    assert res.status == 200
    account = json.load(res)
    host_id = account["id"]
    guest = "lin-" + secrets.token_hex(4)
    setup=http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    setup.request("POST","/api/users",json.dumps(dict(user=guest, password=PASSWORD, newPassword=secrets.token_hex(16))),
        {"Content-Type":"application/json","Authorization":"Bearer "+account["token"]})
    assert setup.getresponse().status==200
    setup.close()
    send(ws, "auth", token=account["token"], version=VERSION, publicKey=identity.public)
    httpc.close()
    receive(ws, "welcome")
    send(ws, "allow", enabled=True)
    send(ws, "create", name="工作室")
    info = receive(ws, "assigned")
    send(ws, "ready", network=info["network"], ip=info["ip"])
    send(ws,"grant_service",guest=guest,network=info["network"],protocol="tcp",port=8080)
    receive(ws,"granted")
    send(ws, "publish", protocol="http", guard=hashlib.sha256(ACCESS.encode()).hexdigest(),
         label="preview", port=8080)
    route = receive(ws, "published")
    route.pop("op")
    send(ws, "enable", **route)
    send(ws, "ping")
    receive(ws, "pong")
    return info["network"]


def protected_share(ws, engine):
    # Use the browser's normal Origin and secure cookie rules, including the
    # redirect back to the originally requested URL after a failed attempt.
    page = engine.new_page(ignore_https_errors=True, viewport=dict(width=376, height=710))
    page.set_default_timeout(10000)
    page.route("**/favicon.ico", lambda route: route.abort())
    url = "https://" + SITE + "/documents?section=5"
    assert page.goto(url).status == 403
    if os.getenv("NESTLINK_PREVIEW"):
        page.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-access.png")
    page.locator("[name=code]").fill("0" * 32)
    page.get_by_role("button", name="继续访问").click()
    page.get_by_text("访问码不正确", exact=False).wait_for()
    page.locator("[name=code]").fill(ACCESS)

    def respond():
        ticket = receive(ws, "stream")
        with connect(f"ws://127.0.0.1:{PORT}/v1/stream", proxy=None, close_timeout=2) as stream:
            send(stream, "stream", ticket=ticket["ticket"])
            header = stream.recv(timeout=8)
            assert header.startswith(b"GET /documents?section=5 HTTP/1.1")
            assert b"__Host-NestLink" not in header and ACCESS.encode() not in header
            assert b"x-nestlink" not in header.lower()
            stream.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n"
                        b"Connection: close\r\n\r\nVerified")

    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(respond)
        page.get_by_role("button", name="继续访问").click()
        result.result(timeout=10)
        page.get_by_text("Verified").wait_for()
        assert page.url == url
        cookie = next(c for c in page.context.cookies() if c["name"] == "__Host-NestLink")
        assert cookie["httpOnly"] and cookie["secure"] and cookie["sameSite"] == "Strict"
        result = pool.submit(respond)
        assert page.reload().status == 200
        result.result(timeout=10)
    send(ws, "pause_route", id=route["id"], revision=route["revision"], paused=True)
    send(ws, "pause_route", id=route["id"], revision=route["revision"], paused=False)
    send(ws, "enable", **route)
    send(ws, "ping")
    receive(ws, "pong")
    assert page.reload().status == 403
    page.close()
    print("PASS: protected share, bad code, HTTPS redirect, private cookie and revocation", flush=True)


def browser(ws):
    with sync_playwright() as p:
        engine = p.chromium.launch(channel=os.environ.get("NESTLINK_TEST_BROWSER", "msedge"),
            args=[f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{TLS_PORT}, MAP {SITE} 127.0.0.1:{TLS_PORT}"])
        protected_share(ws, engine)
        tab = engine.new_page(ignore_https_errors=True, has_touch=True, viewport=dict(width=1152, height=704))
        failures = []
        tab.on("pageerror", lambda e: failures.append(str(e)))
        tab.set_default_timeout(8000)
        assert tab.goto("https://" + HOST + "/").status == 200
        if os.getenv("NESTLINK_PREVIEW"):
            tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-login.png")
        assert tab.evaluate("""() => {
          const endpoint = 'stun:example.test:28748';
          return stunAddress('8.8.8.8', endpoint) === 'stun:8.8.8.8:28748' &&
            !stunAddress('8.8.8.8', 'stun:127.0.0.1:3478') &&
            ['198.18.0.2','192.168.0.1','127.1.1.1','100.64.0.1','1.2.3.256','1.2.3.04','example.test']
              .every(s => !stunAddress(s, endpoint));
        }""")
        tab.locator("[name=user]").fill("admin")
        tab.locator("[name=password]").fill(PASSWORD)
        tab.get_by_role("button", name="登录", exact=True).click()
        tab.locator("#workspace").wait_for()
        tab.get_by_text("Studio-PC", exact=True).wait_for()
        for section in ["tunnels", "networks", "devices"]:
            tab.locator(f'button[data-page="{section}"]').click()
            if section=="tunnels":
                tab.get_by_role("button",name="检查",exact=True).first.click()
                check=receive(ws,"check_route")
                assert check["id"]==route["id"]
                send(ws,"route_health",id=check["id"],revision=check["revision"],health="http",status=200)
                tab.get_by_text("公网可达",exact=False).first.wait_for()
                tab.get_by_role("button",name="暂停",exact=True).first.click()
                tab.get_by_role("button",name="恢复",exact=True).first.click()
                tab.get_by_role("button",name="暂停",exact=True).first.wait_for()
                send(ws,"enable",**route)
                tab.get_by_text("转发中",exact=False).first.wait_for()
            for w, h in [(320, 680), (376, 710), (1152, 704)]:
                tab.set_viewport_size(dict(width=w, height=h))
                assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth")
                if section == "tunnels" and w <= 376:
                    assert tab.locator(".tunnel .actions").first.evaluate(
                        "(a) => new Set([...a.children].map(b => b.offsetTop)).size") == 1
                if os.getenv("NESTLINK_PREVIEW"):
                    tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-{section}-{w}.png", animations="disabled")
            if section=="networks":
                rule=tab.get_by_text(guest+" → Studio-PC · TCP 8080", exact=True)
                rule.wait_for()
                tab.get_by_role("button",name="撤销服务授权",exact=True).click()
                tab.get_by_role("dialog").get_by_role("button",name="撤销服务授权",exact=True).click()
                rule.wait_for(state="detached")
        studio = tab.locator(".row:not(.off)").filter(has_text="Studio-PC")
        studio.get_by_role("button", name="连接", exact=True).click()
        sid = receive(ws, "invite")["sid"]
        assert tab.get_by_role("dialog").is_visible()
        send(ws, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
        channel = Channel(identity, host_id, receive(ws, "start"))
        channel.event(ws,"hello")
        grant = secrets.token_hex(8)
        ws.send(channel.seal(dict(kind="rights",control=True,locked=False,grant=grant)))
        ws.send(channel.seal(dict(kind="display",count=2,screen=0)))
        # A real, self-contained Annex B IDR. Native/browser tests separately
        # exercise Media Foundation output and predictive frames.
        image = bytes(tab.evaluate("""async () => {
          const canvas = new OffscreenCanvas(640, 360);
          const c = canvas.getContext('2d');
          c.fillStyle = '#272549';
          c.fillRect(0, 0, 640, 360);
          let encoded;
          const encoder = new VideoEncoder({
            output(chunk) { encoded = new Uint8Array(chunk.byteLength); chunk.copyTo(encoded); },
            error(err) { throw err; }
          });
          encoder.configure({codec:'avc1.42e01f', width:640, height:360, bitrate:1800000, framerate:30,
                             latencyMode:'realtime', avc:{format:'annexb'}});
          const frame = new VideoFrame(canvas, {timestamp:0});
          encoder.encode(frame, {keyFrame:true});
          frame.close();
          await encoder.flush();
          encoder.close();
          return Array.from(encoded);
        }"""))

        def video(serial, screen):
            return b"V" + struct.pack(">IBBHH", serial, screen, 1, 640, 360) + image

        ws.send(channel.seal(video(1, 0)))
        tab.get_by_text("640 × 360").wait_for()
        assert channel.event(ws,"seen")["frame"] == 1
        assert tab.locator("#screen").evaluate("c => getComputedStyle(c).cursor") == "default"
        tab.locator('[data-action="full"]').click()
        tab.wait_for_function("document.fullscreenElement === document.getElementById('viewer')")
        tab.locator(".viewer-bar").wait_for(state="hidden")
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        tab.mouse.move(80, 2)
        tab.locator(".viewer-bar").wait_for()
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        tab.mouse.move(80, 300)
        tab.locator(".viewer-bar").wait_for(state="hidden")
        tab.touchscreen.tap(100, 2)
        tab.locator(".viewer-bar").wait_for()
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        tab.evaluate("document.exitFullscreen()")
        tab.locator(".viewer-bar").wait_for()
        # A headless browser cannot operate the OS window manager. Simulate only
        # F11 and the resulting viewport notification, independently of the API.
        assert tab.evaluate("""() => {
          const toggle = () => {
            window.dispatchEvent(new KeyboardEvent('keydown', {key: 'F11'}));
            window.dispatchEvent(new Event('resize'));
          };
          toggle();
          const hidden = getComputedStyle(document.querySelector('.viewer-bar')).visibility === 'hidden';
          toggle();
          return hidden && !document.querySelector('#viewer').classList.contains('immersive');
        }""")
        tab.get_by_role("button", name="屏幕 1/2").click()
        assert channel.event(ws,"select")["screen"] == 1
        ws.send(channel.seal(dict(kind="display", count=2, screen=1)))
        ws.send(channel.seal(video(2, 1)))
        assert channel.event(ws,"seen")["frame"] == 2
        tab.locator("#screen").click(position=dict(x=130, y=70))
        event = channel.event(ws)
        for _ in range(5):
            if event["kind"] == "button" and event["down"]:
                break
            event = channel.event(ws)
        assert event["kind"] == "button" and event["down"] and 0 < event["x"] < 65535
        tab.keyboard.press("a")
        for _ in range(5):
            key = channel.event(ws)
            if key["kind"] == "key":
                break
        assert key["kind"] == "key" and key["key"] == 65
        assert key["grant"] == event["grant"] == grant and key["sequence"] > event["sequence"]
        tab.locator("#transfer").click()
        tab.locator("textarea").fill("传递测试 123")
        tab.get_by_role("button", name="发送文字").click()
        offer = channel.event(ws,"offer")
        assert offer["type"]=="text"
        ws.send(channel.seal(dict(kind="accept",id=offer["id"])))
        while True:
            payload=ws.recv(timeout=5)
            if isinstance(payload,bytes):
                clear=channel.open(payload)
                if clear.startswith(b"B"):
                    break
        assert clear[1:17]==offer["id"].encode() and clear[17:21]==bytes(4) and clear[21:].decode()=="传递测试 123"
        ws.send(channel.seal(dict(kind="receipt",id=offer["id"],offset=offer["size"])))
        data=os.urandom(70400)
        file_id=secrets.token_hex(8)
        ws.send(channel.seal(dict(kind="offer",id=file_id,name="fixture.bin",size=len(data),type="file")))
        tab.get_by_role("button", name="待接收", exact=True).click()
        tab.get_by_role("button", name="接收",exact=True).click()
        assert channel.event(ws,"accept")["id"]==file_id
        for offset,confirmed in [(32768,0),(32768,0),(0,65536),(65536,len(data))]:
            ws.send(channel.seal(b"B"+file_id.encode()+offset.to_bytes(4,"big")+data[offset:offset+32768]))
            assert channel.event(ws,"receipt")["offset"]==confirmed
        with tab.expect_download() as download:
            tab.get_by_role("link",name="保存文件").click()
        assert download.value.path().read_bytes()==data
        tab.get_by_role("button",name="关闭",exact=True).click()
        ws.send(channel.seal(dict(kind="offer",id=file_id,name="demo.txt",size=6,type="file")))
        tab.get_by_role("button", name="待接收", exact=True).click()
        tab.get_by_role("button", name="拒绝").click()
        assert channel.event(ws,"cancel")["id"]==file_id
        tab.set_viewport_size(dict(width=376, height=710))
        bounds = tab.locator("#screen").bounding_box()
        tab.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
        for _ in range(10):
            event = channel.event(ws)
            if event["kind"] == "button" and event["down"]:
                break
        assert event["kind"] == "button" and event["down"]
        assert abs(event["x"] - 32768) < 400 and abs(event["y"] - 32768) < 400
        ws.send(channel.seal(dict(kind="rights", control=True, locked=True, desktop="secure")))
        tab.get_by_text("请在对方电脑完成系统确认", exact=False).wait_for()
        assert tab.locator("#transfer").is_disabled()
        login_grant = secrets.token_hex(8)
        ws.send(channel.seal(dict(kind="rights", control=True, locked=False,
                                  desktop="console", grant=login_grant, first=3)))
        ws.send(channel.seal(video(3, 0)))
        tab.locator("#access").filter(has_text="Windows 登录").wait_for()
        tab.locator("#cover").wait_for(state="hidden")
        channel.event(ws, "seen")
        assert tab.locator("#transfer").is_disabled()
        assert tab.locator("#monitor").is_hidden()
        tab.locator("#screen").press("q")
        key = channel.event(ws, "key")
        assert key["grant"] == login_grant and key["screen"] == 0 and key["down"] and key["key"] == 81
        assert channel.event(ws, "key")["down"] is False
        ws.send(channel.seal(dict(kind="rights",control=False,locked=False)))
        tab.get_by_text("仅查看 · 中继").wait_for()
        tab.keyboard.press("q")
        ws.send(channel.seal(dict(kind="rights",control=False,locked=True)))
        tab.locator("#cover").wait_for()
        ws.send(channel.seal(dict(kind="rights",control=False,locked=False)))
        ws.send(channel.seal(dict(kind="display",count=2,screen=1,first=4)))
        ws.send(channel.seal(video(4, 1)))
        for _ in range(20):
            response=channel.event(ws)
            assert not (response["kind"]=="key" and response["key"]==81)
            if response["kind"]=="seen" and response["frame"]==4:
                break
        else:
            raise AssertionError("unlock resume")
        # Cut the viewer's control link, keep its tab and host running, then require a fresh
        # encrypted proof and another picture on the original session.
        tab.evaluate("socket.close()")
        interrupted = receive(ws, "suspended")
        assert interrupted["sid"] == sid
        send(ws, "resume", sid=sid, nonce=secrets.token_hex(16), control=False)
        restarted = receive(ws, "start")
        assert restarted["sid"] == sid
        old = channel
        channel = Channel(identity, host_id, restarted)
        channel.event(ws, "hello")
        ws.send(old.seal(dict(kind="rights", control=True, locked=False, grant=grant)))
        ws.send(channel.seal(dict(kind="rights", control=False, locked=False)))
        ws.send(channel.seal(video(1, 0)))
        assert channel.event(ws, "seen")["frame"] == 1
        tab.get_by_text("仅查看 · 中继").wait_for()
        tab.get_by_role("button", name="结束远控").click()
        receive(ws, "ended")
        tab.get_by_role("button", name="访问记录").click()
        tab.locator(".audit").first.wait_for()
        tab.keyboard.press("Escape")
        tab.get_by_role("button", name="账号设置").click()
        tab.get_by_role("button", name="网页远控 · 自动直连").click()
        assert tab.evaluate("relayOnly && localStorage.getItem('nestlink.relayOnly') === '1'")
        tab.get_by_role("button", name="网页远控 · 仅中继").click()
        assert tab.evaluate("!relayOnly && localStorage.getItem('nestlink.relayOnly') === '0'")
        tab.get_by_role("button", name="修改密码").click()
        tab.locator("input[name=newPassword]").wait_for()
        tab.keyboard.press("Escape")
        tab.get_by_role("button", name="退出登录").click()
        tab.locator("#login").wait_for()
        assert not failures, failures
        engine.close()


if __name__ == "__main__":
    with connect(f"ws://127.0.0.1:{PORT}/v1/link", proxy=None, close_timeout=2) as ws:
        network = host(ws)
        try:
            browser(ws)
        finally:
            send(ws, "delete_network", network=network)
            send(ws, "logout")
            try:
                while True:
                    ws.recv(timeout=3)
            except Exception:
                pass
    print("PASS: desktop and mobile layouts, sign in, web remote, input, recovery, account and sign out")
