"""Use a separate browser profile and the disposable gateway in tests/gateway.py."""
import base64
import http.client
from concurrent.futures import ThreadPoolExecutor
import struct
import secrets
import socket
from secure import Channel, Identity
import json
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from websockets.sync.client import connect

HOST = "console.localhost"
SITE = "preview.tunnel." + HOST
VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
PASSWORD = os.environ["NESTLINK_TEST_PASSWORD"]
PORT = int(os.getenv("NESTLINK_TEST_HTTP", "19241"))
TLS_PORT = int(os.getenv("NESTLINK_TEST_HTTPS", "19242"))
TCP_PORT = int(os.getenv("NESTLINK_TEST_TCP", "19243"))  # Forwarded to port 30005 of the gateway.


def receive(ws, op):
    for _ in range(30):
        message = ws.recv(timeout=8)
        if isinstance(message, bytes):
            assert message[:1] == b"R" and message[17:19] == b"S2"
            continue
        j = json.loads(message)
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
    httpc.request("POST", "/api/v1/login", json.dumps(body), {"Content-Type": "application/json"})
    res = httpc.getresponse()
    assert res.status == 200
    account = json.load(res)
    host_id = account["id"]
    guest = "lin-" + secrets.token_hex(4)
    setup=http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    setup.request("POST","/api/v1/users",json.dumps(dict(user=guest, password=PASSWORD, newPassword=secrets.token_hex(16))),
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
    send(ws, "publish", protocol="https", public=True,
         label="preview", port=8080)
    route = receive(ws, "published")
    route.pop("op")
    send(ws, "enable", **route)
    send(ws, "ping")
    receive(ws, "pong")
    return info["network"]


def public_share(ws, engine):
    page = engine.new_page(ignore_https_errors=True, viewport=dict(width=376, height=710))
    page.set_default_timeout(10000)
    page.route("**/favicon.ico", lambda route: route.abort())
    url = "https://" + SITE + "/documents?section=5"

    def respond():
        ticket = receive(ws, "stream")
        with connect(f"ws://127.0.0.1:{PORT}/api/v1/stream", proxy=None, close_timeout=2) as stream:
            send(stream, "stream", ticket=ticket["ticket"])
            header = stream.recv(timeout=8)
            assert header.startswith(b"GET /documents?section=5 HTTP/1.1")
            assert b"__Host-NestLink" not in header
            assert b"x-nestlink" not in header.lower()
            stream.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n"
                        b"Connection: close\r\n\r\nVerified")

    with ThreadPoolExecutor(max_workers=1) as pool:
        for attempt in range(2):
            if attempt:
                for paused in (True, False):
                    send(ws, "pause_route", id=route["id"], revision=route["revision"], paused=paused)
                    send(ws, "ping")
                    receive(ws, "pong")
                    assert page.reload().status == 404
                send(ws, "enable", **route)
                send(ws, "ping")
                receive(ws, "pong")
            result = pool.submit(respond)
            assert page.goto(url).status == 200
            result.result(timeout=10)
            page.get_by_text("Verified").wait_for()
            assert page.url == url and not page.context.cookies()
    page.close()
    print("PASS: public HTTPS, no interstitial or cookies, pause and exact reactivation", flush=True)


def tcp_ingress(ws, tab):
    # Only a forwarded container port shows the server a non-loopback visitor, so that part is opt-in.
    bridged = os.getenv("NESTLINK_TEST_INGRESS") == "1"
    send(ws, "publish", protocol="tcp", public=bridged, source="" if bridged else "127.0.0.1",
         outside=30005, port=8080)
    entry = receive(ws, "published")
    entry.pop("op")
    row = tab.locator(".tunnel").filter(has_text=HOST + ":30005")
    check = row.get_by_role("button", name="检查", exact=True)

    def shows(text):
        text = "转发中 · " + text
        expect(row.locator(".status")).to_have_text(text, timeout=8000)
        for w, h in [(320, 680), (376, 710)]:
            tab.set_viewport_size(dict(width=w, height=h))
            # Find and measure in one step, because every state message replaces the row.
            assert tab.evaluate("""text => {
              const status = [...document.querySelectorAll('.tunnel .status')].find(s => s.textContent === text);
              const box = status.getBoundingClientRect();
              const card = status.closest('.tunnel').getBoundingClientRect();
              const range = document.createRange();
              range.selectNodeContents(status);
              const lines = [...range.getClientRects()];
              return lines.length > 0 && lines.every(r => r.left >= box.left - 1 && r.right <= box.right + 1 &&
                  r.top >= box.top - 1 && r.bottom <= box.bottom + 1) &&
                box.right <= card.right && box.bottom <= card.bottom && card.right <= innerWidth &&
                document.documentElement.scrollWidth <= innerWidth;
            }""", text), (w, text)

    try:
        send(ws, "enable", **entry)
        send(ws, "ping")
        receive(ws, "pong")
        expect(check).to_be_enabled(timeout=8000)
        check.click()
        query = receive(ws, "check_route")
        assert query["id"] == entry["id"]
        waiting = "等待外部连接，请在 15 秒内用其他网络连接端口 30005"
        shows("正在检查内网 · " + waiting)
        expect(check).to_be_disabled()
        # The local result must not end the wait, which alone keeps the button disabled now.
        send(ws, "route_health", id=query["id"], revision=query["revision"], health="connected")
        shows("内网可连接 · " + waiting)
        expect(check).to_be_disabled()
        if bridged:
            with socket.create_connection(("127.0.0.1", TCP_PORT), timeout=8) as visitor:
                ticket = receive(ws, "stream")
                assert ticket["id"] == entry["id"]
                with connect(f"ws://127.0.0.1:{PORT}/api/v1/stream", proxy=None, close_timeout=2) as stream:
                    send(stream, "stream", ticket=ticket["ticket"])
                    # As with SSH or SMTP, the service speaks before its visitor has sent anything.
                    stream.send(b"220 ready\r\n")
                    assert visitor.recv(64) == b"220 ready\r\n"
                    visitor.sendall(b"QUIT\r\n")
                    assert stream.recv(timeout=8) == b"QUIT\r\n"
            shows("内网可连接 · 有外部连接，仅确认入站，服务请自行验证")
            expect(check).to_be_enabled()
    finally:
        send(ws, "unpublish", id=entry["id"])
    expect(row).to_have_count(0, timeout=8000)
    send(ws, "ping")
    receive(ws, "pong")
    print("PASS: TCP check, local result, ingress wait and narrow status layout" +
          (", permitted arrival and server-first data" if bridged else
           " (arrival skipped, set NESTLINK_TEST_INGRESS=1)"), flush=True)


def browser(ws):
    with sync_playwright() as p:
        engine = p.chromium.launch(channel=os.environ.get("NESTLINK_TEST_BROWSER", "msedge"),
            args=[f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{TLS_PORT}, MAP {SITE} 127.0.0.1:{TLS_PORT}"])
        public_share(ws, engine)
        tab = engine.new_page(ignore_https_errors=True, has_touch=True, viewport=dict(width=1152, height=704))
        failures = []
        tab.on("pageerror", lambda e: failures.append(str(e)))
        tab.set_default_timeout(8000)
        assert tab.goto("https://" + HOST + "/").status == 200
        if os.getenv("NESTLINK_PREVIEW"):
            tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-login.png")
        assert tab.evaluate("""() => {
          const endpoint = 'stun:example.test:28748';
          const extra = stunAddress6('2606:4700:4700::1111', endpoint);
          if (extra !== 'stun:[2606:4700:4700::1111]:28748' ||
              stunAddress6('2606:4700::1', 'stun:127.0.0.1:3478') ||
              ['2001:db8::1', '::1', '2002:402::1', '::ffff:192.168.1.1', '3fff::1', 'fe80::2', '2001::1',
               'fd00::1', 'ff02::1', '2001:xyz::1', '2001:a::1]:443'].some(s => stunAddress6(s, endpoint)))
            return false;
          const primary = "stun:127.0.0.1:3478";
          const mock = {masked:0, global6:0};
          DirectRoute.prototype.countFamily.call(mock, 'example.local', true);
          if (mock.masked !== 1 || mock.global6) return false;
          const pc = directPeer(primary, "stun:[::1]:3478");
          const targets = pc.getConfiguration().iceServers.flatMap(s => s.urls);
          pc.close();
          if (!targets.includes(primary) || targets.some(s => !s.startsWith("stun:"))) return false;
          const previous = window.RTCPeerConnection;
          let tried = false;
          try {
            window.RTCPeerConnection = class extends previous {
              constructor(c) {
                if (Array.isArray(c.iceServers[0].urls)) { tried = true; throw Error("unsupported"); }
                super(c);
              }
            };
            directPeer(primary, "stun:[::1]:3478").close();
          } finally { window.RTCPeerConnection = previous; }
          return tried && stunAddress('8.8.8.8', endpoint) === 'stun:8.8.8.8:28748' &&
            !stunAddress('8.8.8.8', 'stun:127.0.0.1:3478') &&
            ['198.18.0.2','192.168.0.1','127.1.1.1','100.64.0.1','1.2.3.256','1.2.3.04','example.test']
              .every(s => !stunAddress(s, endpoint));
        }""")
        tab.locator("[name=user]").fill("admin")
        tab.locator("[name=password]").fill(PASSWORD)
        tab.get_by_role("button", name="登录", exact=True).click()
        tab.locator("#workspace").wait_for()
        tab.get_by_text("Studio-PC", exact=True).wait_for()
        card = tab.locator(".device").filter(has_text="Studio-PC")
        edit = card.get_by_role("button", name="备注", exact=True)
        edit.click()
        note = tab.get_by_role("textbox", name="设备备注")
        note.fill("测" * 33)
        note.press("Enter")
        expect(tab.locator("#modal .error")).to_contain_text("32")
        note.fill("  书房 <PC>  ")
        tab.get_by_role("button", name="保存", exact=True).click()
        expect(card.locator("b")).to_have_text("书房 <PC>")
        assert not card.locator("pc").count()
        for _ in range(16):
            if any(d.get("note") == "书房 <PC>" for d in receive(ws, "state")["devices"]):
                break
        else:
            raise AssertionError("web note not synchronized to desktop")
        send(ws, "device_note", id=host_id, note="办公机")
        expect(card.locator("b")).to_have_text("办公机")
        edit.click()
        expect(note).to_have_value("办公机")
        note.fill("")
        note.press("Enter")
        expect(card.locator("b")).to_have_text("Studio-PC")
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
                tcp_ingress(ws, tab)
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
        start = studio.get_by_role("button", name="连接", exact=True)
        files = studio.get_by_role("button", name="文件传输", exact=True)
        for code, caption in (("off", "已锁屏，等待本机解锁"), ("authorization", "当前 Windows 会话未授权"),
                              ("service", "锁屏服务准备中"), ("system", "等待本机确认"),
                              ("ready", "已锁屏 · 可登录 Windows")):
            send(ws, "allow", enabled=True, locked=True, desktop="locked", lockState=code)
            studio.get_by_text(caption, exact=False).wait_for()
            assert start.is_enabled() == (code == "ready")
            assert files.is_disabled()
        # An unsupported browser must not ask the host for access.
        supported = tab.evaluate("canDecodeVideo()")
        tab.evaluate("""() => {
          window.originalDecoder = window.VideoDecoder;
          window.VideoDecoder = {isConfigSupported: async () => ({supported:false})};
        }""")
        start.click()
        tab.locator("#toast").filter(has_text="无法解码 H.265").wait_for()
        assert tab.evaluate("!waiting && !session && !checkingVideo")
        # File access is a separate authenticated context, also on browsers without HEVC.
        send(ws, "allow", enabled=True, locked=False, desktop="")
        expect(files).to_be_enabled()
        files.click()
        invite = receive(ws, "invite")
        assert invite["filesOnly"] and not invite["temporary"]
        send(ws, "answer", sid=invite["sid"], accept=True, filesOnly=True, control=False,
             nonce=secrets.token_hex(16))
        opened = receive(ws, "start")
        assert opened["filesOnly"] and not opened["control"]
        channel = Channel(identity, host_id, opened)
        channel.connect(tab, ws)
        assert channel.hello == {"kind": "hello", "filesOnly": True}
        channel.send(dict(kind="rights", filesOnly=True, control=False))
        expect(tab.locator("#file-pick")).to_be_enabled()
        assert tab.evaluate("filesReady && !control && !inputGrant && !firstFrame && $('viewer').hidden")
        file_id = secrets.token_hex(8)
        channel.send(dict(kind="offer", id=file_id, name="decline.bin", size=4, type="file"))
        tab.locator("#file-accept").wait_for()
        assert tab.evaluate("exchange.incoming && !exchange.accepted")
        assert tab.evaluate("""endedMessage('closed').includes('未完成的文件') &&
            !$('file-session').dispatchEvent(new Event('drop', {cancelable:true}))""")
        tab.locator("#file-accept").focus()
        tab.keyboard.press("Escape")
        tab.get_by_role("button", name="继续传输", exact=True).click()
        assert tab.evaluate("filesOnly && exchange.incoming && !exchange.accepted")
        tab.locator("#file-cancel").click()
        assert channel.event("cancel")["id"] == file_id
        assert tab.evaluate("!exchange && !downloadUrl")
        channel.send(dict(kind="rights", filesOnly=True, control=False, locked=True))
        assert receive(ws, "ended")["sid"] == invite["sid"]
        expect(tab.locator("#file-session")).to_be_hidden()
        assert tab.evaluate("""!filesOnly && !session && !filesReady && !inputGrant &&
            lastReport.includes('用途  文件传输') && !lastReport.includes('传输画面') &&
            !lastReport.includes('decline.bin') && !lastReport.includes('Studio-PC')""")
        print("PASS: file-only without HEVC, manual decline, lock ends access, redacted log", flush=True)
        tab.evaluate("() => { window.VideoDecoder = window.originalDecoder; }")
        if not supported:
            assert os.getenv("NESTLINK_TEST_UI_ONLY") == "1", "HEVC required for the real browser test"
            print("SKIP: real HEVC decode unavailable. Using a test canvas for UI and signaling only.", flush=True)
            tab.evaluate("""() => {
              window.VideoDecoder = class {
                static async isConfigSupported(c) { return {supported:c.codec.startsWith("hvc1.")}; }
                constructor({output}) { this.output = output; }
                configure({codec}) { if (codec !== 'hvc1.1.6.L63.B0') throw Error('unexpected codec'); }
                decode(chunk) {
                  const canvas = new OffscreenCanvas(640, 360);
                  canvas.getContext("2d").fillRect(0, 0, canvas.width, canvas.height);
                  this.output(new VideoFrame(canvas, {timestamp:chunk.timestamp}));
                }
                close() { this.state = "closed"; }
              };
            }""")
        # Check the browser's request after the last ICE pause and after
        # a failed relay. The native peer must receive a new route search,
        # with the controller's original preference, not another stale offer.
        assert tab.evaluate("""() => {
          const retry = (mode, allowed, stage) => {
            const sent = [];
            const session = new SecureChannel("test", null, null, null, () => {});
            Object.assign(session, {authenticated:true, stage, mode, allowed});
            session.signal = event => sent.push(event);
            session.retry();
            session.retry(); // double-click must not start a second attempt
            return sent.length === 1 && sent[0];
          };
          const auto = retry("auto", true, "failed");
          const forced = retry("relay", true, "relay_failed");
          const direct = retry("direct", true, "failed");
          const disabled = retry("auto", false, "failed");
          return auto.op === "route" && auto.restart && auto.route === "auto" &&
            forced.op === "route" && forced.restart && forced.route === "relay" &&
            direct.op === "retry" && disabled.op === "retry";
        }""")
        print("PASS: browser retries start a fresh route search with the saved policy", flush=True)
        # A hanging optional stats API must not stall an authenticated RTC heartbeat.
        assert tab.evaluate("""() => {
          window.readStats = RTCPeerConnection.prototype.getStats;
          RTCPeerConnection.prototype.getStats = () => new Promise(() => {});
          const route = {pc:{}, failed:reason => route.failure = reason};
          return DirectRoute.prototype.checkPair.call(route) &&
            !DirectRoute.prototype.checkPair.call(route, {candidateType:'relay'}, {candidateType:'host'}) &&
            route.failure === 'pair' && !DirectRoute.prototype.checkPair.call(route, {}, {address:'198.18.0.1'});
        }""")
        start.click()
        sid = receive(ws, "invite")["sid"]
        assert tab.get_by_role("dialog").is_visible()
        send(ws, "answer", sid=sid, accept=True, control=True, nonce=secrets.token_hex(16))
        channel = Channel(identity, host_id, receive(ws, "start"))
        channel.connect(tab, ws)
        assert channel.hello["pointerShapes"] is True and channel.hello["edgePadding"] is True
        assert (channel.hello["fps"], channel.hello["mbps"]) == (60, 14)
        tab.evaluate("() => { RTCPeerConnection.prototype.getStats = window.readStats; }")
        def displays(screen, first, revision=2):
            return dict(kind="display", count=2, screen=screen, first=first, revision=revision,
                        monitors=[dict(name="DELL SE2417HG", width=1920, height=1080, scale=125),
                                  dict(name="Studio", width=2560, height=1440, scale=150)],
                        modes=[dict(width=1920, height=1080), dict(width=1280, height=720)],
                        scales=[100, 125, 150, 175])

        def waiting_for_logon(first):
            channel.send(dict(kind="rights", control=True, locked=True, desktop="locked",
                              lockState="waiting", grant="", first=first))
            tab.locator("#cover").filter(has_text="正在打开 Windows 登录界面").wait_for()
            assert tab.evaluate("locked && !firstFrame && !inputGrant")
            assert tab.locator("#transfer").is_disabled() and tab.locator("#monitor").is_hidden()
            assert tab.locator("#video-quality").is_disabled() and tab.locator("#frame-rate").is_disabled()
            tab.keyboard.press("Space")
            assert tab.evaluate("inputSequence") == 0

        waiting_for_logon(1)
        assert not tab.locator("#cover button").count()
        channel.send(displays(1, 1, 1))
        expect(tab.locator("#monitor")).to_have_text("显示屏 2（Studio）")
        assert tab.evaluate("locked && !inputGrant && !firstFrame")
        # A later return to the clock has a Space retry, no approval button.
        ticket = secrets.token_hex(16)
        channel.send(dict(kind="curtain", ticket=ticket))
        tab.locator("#cover").filter(has_text="按空格键").wait_for()
        assert not tab.locator("#cover button").count()
        channel.send(dict(kind="curtain", ticket=""))
        tab.locator("#cover").filter(has_text="正在打开 Windows 登录界面").wait_for()
        ticket = secrets.token_hex(16)
        channel.send(dict(kind="curtain", ticket=ticket))
        tab.locator("#cover").filter(has_text="按空格键").wait_for()
        tab.keyboard.press("Space")
        assert channel.event("showLogin") == {"kind": "showLogin", "ticket": ticket}
        assert tab.evaluate("inputSequence") == 0
        # Held keys must not cross from the protected cover to sign-in.
        expect(tab.locator("#screen")).to_be_focused()
        tab.keyboard.down("Enter")
        tab.keyboard.down("a")
        initial_grant = secrets.token_hex(8)
        channel.send(dict(kind="rights", control=True, locked=False, desktop="console", grant=initial_grant))
        # Synthetic 640x360 HEVC Main IDR from the Windows encoder. No browser encoder required.
        image = bytes.fromhex(
            "000000014601100000000140010c01ffff016000000300b0000003000003003f2c0900000001420101016000"
            "000300b0000003000003003fa005020171f2f2e490a564b8ffc00040005a8000810200000300020000030079"
            "88000000014401e0f3c04c90000000012801af0bc02b1b77ffffa58a0b0657e5dc202be4d937744803671996"
            "c25cfb9ad6bda2940bcea4bd0f56f9ae00000300000300000300000300000300000778000003000003000003"
            "0000030000030000030000030000030000030000030000030000030001eb095405ffd117850fa00000030000"
            "03000003000003005940"
        )

        def video(serial, screen, cursor=False):
            return b"V" + struct.pack(">IBBHH", serial, screen, 5 | (8 if cursor else 0), 640, 360) + image

        assert tab.evaluate("""data => {
          const bytes = new Uint8Array(data);
          return hevcUnit(bytes, true) === "hvc1.1.6.L63.B0" && !hevcUnit(bytes, false) &&
            !hevcUnit(bytes.subarray(0, 20), true) && !hevcUnit(bytes.subarray(94), true) &&
            !hevcUnit(Uint8Array.of(0,0,1,38,1), true) && !hevcUnit(Uint8Array.of(0,0,1,2,0), false);
        }""", list(image))
        # Simulate an already-locked, authorized host, then a Windows-verified unlock.
        channel.send(video(1, 0))
        tab.locator("#access").filter(has_text="Windows 登录").wait_for()
        assert channel.event("seen")["frame"] == 1
        assert tab.locator("#transfer").is_disabled() and tab.locator("#monitor").is_hidden()
        assert tab.evaluate("inputGrant") == initial_grant
        # The first down was on the clock. A repeat must never type into sign-in.
        for name in ("Enter", "a"):
            tab.keyboard.down(name)
            tab.keyboard.up(name)
        assert tab.evaluate("inputSequence") == 0, "repeat crossed into sign-in"
        tab.keyboard.down("b")
        tab.keyboard.down("b")
        tab.keyboard.up("b")
        for down in (True, True, False):
            key = channel.event("key")
            assert key["grant"] == initial_grant and key["key"] == 66 and key["down"] == down

        tab.keyboard.down("c")
        assert channel.event("key")["key"] == 67
        tab.locator("#screen").evaluate("c => { c.blur(); c.focus({preventScroll: true}); }")
        channel.event("reset")
        before = tab.evaluate("inputSequence")
        tab.keyboard.down("c")
        tab.keyboard.up("c")
        assert tab.evaluate("inputSequence") == before, "repeat crossed a focus change"

        tab.keyboard.down("d")
        assert channel.event("key")["key"] == 68
        next_grant = secrets.token_hex(8)
        channel.send(dict(kind="rights", control=True, locked=False, desktop="console", grant=next_grant))
        for _ in range(100):
            if tab.evaluate("inputGrant") == next_grant:
                break
            tab.wait_for_timeout(40)
        assert tab.evaluate("inputGrant") == next_grant
        tab.keyboard.down("d")
        tab.keyboard.up("d")
        assert tab.evaluate("inputSequence") == 0, "repeat crossed sign-in grants"
        tab.keyboard.press("e")
        for down in (True, False):
            key = channel.event("key")
            assert key["grant"] == next_grant and key["key"] == 69 and key["down"] == down
        print("PASS: clock action, focus, current grant and first-frame keyboard isolation", flush=True)
        assert tab.locator("#video-quality").is_disabled() and tab.locator("#frame-rate").is_disabled()
        send(ws, "allow", enabled=True, locked=False, desktop="", lockState="ready")
        # Source changes can arrive before the UI thread announces unlock.
        waiting_for_logon(2)
        channel.send(displays(0, 2))
        expect(tab.locator("#monitor")).to_have_text("显示屏 1（DELL SE2417HG）")
        assert tab.locator("#monitor").is_hidden() and tab.locator("#cover").is_visible()
        grant = secrets.token_hex(8)
        channel.send(dict(kind="rights", control=True, locked=False, grant=grant, first=2, peerIp="203.0.113.71"))
        tab.locator("#monitor").wait_for()
        channel.send(video(2, 0))
        tab.get_by_text("640 × 360").wait_for()
        assert channel.event("seen")["frame"] == 2
        assert tab.locator("#screen").evaluate("c => getComputedStyle(c).cursor") == "default"
        options = dict(kind="settingsState", allowed=True, driver=True, shade=False, mute=False,
                       lock=False, super=False, busy=False, modified=False, error="")
        channel.send(options)
        tab.locator("#shield").click()
        expect(tab.locator("#protection")).to_have_text("需关注")

        def check_command(n, option, **fields):
            assert channel.event("settings") == dict(kind="settings", screen=0, revision=2, grant=grant,
                                                     sequence=n, option=option, **fields)
            expect(tab.locator("#protection")).to_have_text("正在应用")

        tab.locator("#shade").select_option("on")
        check_command(1, "shade", value=True)
        assert tab.locator("#shade").input_value() == "off" and tab.locator("#mute").is_disabled()
        options.update(shade=True)
        channel.send(options)
        tab.locator("#mute").click()
        check_command(2, "mute", value=True)
        options.update(mute=True)
        channel.send(options)
        expect(tab.locator("#mute")).to_have_attribute("aria-checked", "true")
        expect(tab.locator("#lock")).to_have_attribute("aria-checked", "false")
        expect(tab.locator("#safety-note")).to_contain_text("桌面将直接可见")
        for w, h in [(320, 680), (376, 710), (844, 390), (1152, 704)]:
            tab.set_viewport_size(dict(width=w, height=h))
            tab.wait_for_function("""() => {
              const p = document.getElementById("safety-panel"), r = p.getBoundingClientRect();
              return r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && p.scrollWidth <= p.clientWidth;
            }""")
            if os.getenv("NESTLINK_PREVIEW"):
                tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-safety-{w}.png", animations="disabled")
        tab.locator("#lock").click()
        check_command(3, "lock", value=True)
        options.update(lock=True)
        channel.send(options)
        expect(tab.locator("#protection")).to_have_text("已保护")
        tab.keyboard.press("Escape")
        expect(tab.locator("#screen")).to_be_focused()
        tab.locator("#monitor").click()
        tab.locator("#mode").select_option(label="1280 × 720")
        check_command(4, "mode", width=1280, height=720)
        options.update(modified=True)
        channel.send(options)
        tab.locator("#scale").select_option(label="150%")
        check_command(5, "scale", scale=150)
        channel.send(options)
        tab.locator("#super").click()
        check_command(6, "super", value=True)
        channel.send(dict(options, error="super"))
        expect(tab.locator("#display-note")).to_contain_text("虚拟屏无法独占")
        expect(tab.locator("#super")).to_have_attribute("aria-checked", "false")
        expect(tab.locator("#shield")).to_have_attribute("data-state", "已保护")
        tab.locator("#restore").click()
        check_command(7, "restore")
        options.update(modified=False, driver=False)
        channel.send(options)
        expect(tab.locator("#super")).to_be_disabled()
        expect(tab.locator("#super-state")).to_contain_text("安装虚拟屏驱动")
        expect(tab.locator("#outputs option").nth(1)).to_contain_text("Studio）  2560 × 1440 · 150%", use_inner_text=False)
        if os.getenv("NESTLINK_PREVIEW"):
            tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-display.png", animations="disabled")
        tab.locator("#display-panel .panel-close").click()
        print("PASS: host-confirmed independent safety switches, display modes, scale, driver and restore", flush=True)
        quality = tab.locator("#video-quality")
        fps = tab.locator("#frame-rate")
        assert quality.input_value() == "14" and fps.input_value() == "60"
        assert quality.locator("option").all_text_contents() == ["高清（8M）", "超清（14M）", "原画（30M）"]
        for mbps in [8, 14, 30]:
            quality.select_option(str(mbps))
            assert channel.event("video") == {"kind": "video", "fps": 60, "mbps": mbps}
        for rate in [30, 60, 90, 120, 144]:
            fps.select_option(str(rate))
            assert channel.event("video") == {"kind": "video", "fps": rate, "mbps": 30}
        tab.locator("#quality").click()
        assert tab.evaluate("""() => {
            const route = channel.active;
            const saved = route.remoteIp;
            route.remoteIp = displayIp("2001:0db8::73");
            drawQuality();
            const panel = document.querySelector('#quality-addresses').textContent;
            // Intercept the copy action itself. Never touch the local system clipboard.
            let report = "";
            const original = copy;
            try {
              copy = message => { report = message; };
              document.getElementById('quality-copy').click();
            } finally {
              route.remoteIp = saved;
              copy = original;
            }
            return panel.includes("控制端 IP203.0.113.71") && panel.includes("被控端 IP2001:db8::73") &&
                report.includes("144 FPS") && report.includes("原画 30M") && report.includes("H.265") &&
                !report.includes("203.0.113.71") && !report.includes("2001:db8::73") &&
                ["", "host.local", "198.18.0.1", "1.2.3.4:99", "127.0.0.1%2", "::", "::ffff:10.0.0.1",
                 "ff02::1", "01.1.1.1", "0.0.0.0"].every(value => !displayIp(value));
        }""")
        for w, h in [(320, 680), (376, 710), (844, 390), (1152, 704)]:
            tab.set_viewport_size(dict(width=w, height=h))
            assert tab.locator(".viewer-bar").evaluate("""bar => bar.scrollWidth <= innerWidth &&
                [...bar.querySelectorAll("select,button")].every(el =>
                    el.getBoundingClientRect().right <= innerWidth && el.getBoundingClientRect().left >= 0)""")
            assert tab.locator("#quality-panel").evaluate("panel => panel.scrollWidth <= panel.clientWidth")
            if os.getenv("NESTLINK_PREVIEW"):
                tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-quality-{w}.png", animations="disabled")
        tab.locator("#quality-close").click()
        assert not tab.locator("#quality-addresses").text_content()
        # During a direct session all media bypasses the gateway. Keep the
        # synthetic host signed in across the longer UI checks on slow runners.
        send(ws, "ping")
        tab.locator('[data-action="full"]').click()
        tab.locator("#viewer:fullscreen").wait_for()
        tab.locator(".viewer-bar").wait_for(state="hidden")
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        ball = tab.locator("#ball")
        ball.wait_for()
        tab.mouse.move(80, 2)
        tab.touchscreen.tap(100, 2)
        assert tab.locator(".viewer-bar").is_hidden()
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        tab.wait_for_function("() => ball.classList.contains('tucked')")
        tab.mouse.move(0, 352)
        tab.wait_for_function("() => !ball.classList.contains('tucked')")
        tab.wait_for_function("() => ball.getBoundingClientRect().left >= 7.9")
        assert tab.evaluate("document.elementFromPoint(0, 352) === ball"), "click at the revealed left edge leaked"
        tab.mouse.click(0, 352)
        tab.locator(".viewer-bar").wait_for()
        if os.getenv("NESTLINK_PREVIEW"):
            tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-center.png", animations="disabled")
        tab.set_viewport_size(dict(width=320, height=680))
        expect(tab.locator(".viewer-bar")).to_be_visible()
        layout = """bar => {
            const bounds = bar.getBoundingClientRect();
            const issues = [], checked = [];
            if (bar.scrollWidth > bar.clientWidth) issues.push([bar.scrollWidth, bar.clientWidth]);
            for (const el of bar.querySelectorAll("select,button")) {
              const r = el.getBoundingClientRect();
              if (!r.width) continue;
              checked.push(el.id || el.dataset.action);
              const hit = document.elementFromPoint(r.left + 5, r.top + r.height / 2);
              if (r.right > innerWidth || r.left < 0 || r.top < 0 || r.bottom > innerHeight ||
                  !hit || !el.contains(hit))
                issues.push([el.id || el.dataset.action, r.left, r.top, r.right, r.bottom,
                             hit?.id || hit?.tagName]);
            }
            const v = bar.parentElement;
            return {x:bounds.x, y:bounds.y, w:bounds.width, h:bounds.height, issues, checked,
                    view:[innerWidth, innerHeight], open:document.fullscreenElement === v &&
                    v.classList.contains("immersive") && v.classList.contains("center-open")};
        }"""
        # A synchronous layout read can see the new CSS width with the old
        # inline position. Wait for resize and ResizeObserver before testing.
        early = tab.locator(".viewer-bar").evaluate(layout)
        tab.wait_for_function("() => innerWidth === 320 && innerHeight === 680")
        tab.evaluate("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        settled = tab.locator(".viewer-bar").evaluate(layout)
        assert settled["open"] and settled["view"] == [320, 680], (early, settled)
        assert {"shield", "monitor", "video-quality", "frame-rate", "quality", "transfer", "full",
                "end"} <= set(settled["checked"]), settled
        assert not settled["issues"], ("fullscreen controls at phone width", early, settled)
        tab.set_viewport_size(dict(width=1152, height=704))
        tab.locator("#shield").click()
        expect(tab.locator("#safety-panel")).to_be_visible()
        expect(tab.locator(".viewer-bar")).to_be_hidden()
        tab.mouse.click(850, 530)
        expect(tab.locator("#safety-panel")).to_be_hidden()
        rect = ball.bounding_box()
        tab.mouse.move(rect["x"] + 22, rect["y"] + 22)
        tab.mouse.down()
        tab.mouse.move(1032, 190, steps=8)
        tab.mouse.up()
        assert ball.bounding_box()["x"] > 1070 and tab.locator(".viewer-bar").is_hidden()
        assert tab.evaluate("heldButtons.size === 0 && !gesture")
        expect(tab.locator("#screen")).to_be_focused(timeout=1500)
        for char, code in [("a", 65), ("Space", 32)]:
            tab.keyboard.press(char)
            for down in (True, False):
                key = channel.event("key")
                assert key["grant"] == grant and key["key"] == code and key["down"] == down
        assert tab.locator(".viewer-bar").is_hidden()
        tab.mouse.move(1151, 190)
        assert tab.evaluate("document.elementFromPoint(1151, 190) === ball"), "revealed right edge leaked"
        tab.touchscreen.tap(1122, 190)
        tab.locator(".viewer-bar").wait_for()
        tab.touchscreen.tap(250, 360)
        tab.locator(".viewer-bar").wait_for(state="hidden")
        assert tab.locator(".stage").evaluate("c => c.clientHeight === innerHeight")
        tab.keyboard.press("Control+Alt+Shift+Home")
        expect(tab.locator("#shield")).to_be_focused()
        tab.keyboard.press("Escape")
        expect(tab.locator("#screen")).to_be_focused()
        assert tab.evaluate("!heldButtons.size && !forwardedKeys.size && !screenCanvas.inert")
        channel.send(dict(options, error="unmuted", mute=False))
        expect(tab.locator("#toast")).to_contain_text("静音已停止")
        expect(tab.locator("#mute")).to_have_attribute("aria-checked", "false")
        channel.send(dict(options, error="shade", shade=False))
        expect(tab.locator("#toast")).to_be_visible()
        expect(tab.locator("#toast")).to_contain_text("防窥未生效")
        channel.send(dict(options, cover="unverified"))
        expect(tab.locator("#cover-alert")).to_contain_text("旁人可能看到桌面")
        expect(tab.locator("#cover-alert")).to_be_visible()
        ball.click()
        tab.locator("#shield").click()
        expect(tab.locator("#shade")).to_have_value("uncertain")
        expect(tab.locator("#safety-note")).to_contain_text("防窥效果待验证")
        tab.locator("#shade").select_option("on")
        check_command(8, "shade", value=True)
        expect(tab.locator("#safety-note")).to_contain_text("防窥效果待验证")
        expect(tab.locator("#cover-alert")).to_be_visible()
        channel.send(dict(options, cover="exposed"))
        expect(tab.locator("#safety-note")).to_contain_text("部分屏幕未遮挡")
        tab.keyboard.press("Escape")
        expect(tab.locator("#cover-alert")).to_be_visible()
        channel.send(options)
        expect(tab.locator("#cover-alert")).to_be_hidden()
        print("PASS: full screen uses a tucked draggable ball, touch, click-away and no top-edge toolbar", flush=True)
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
        send(ws, "ping")
        tab.locator("#monitor").click()
        tab.locator("#outputs").select_option("1")
        assert channel.event("select") == {"kind": "select", "screen": 1, "revision": 2}
        # The host can send its IDR before the deferred display list.
        # Delay only the decoder callback. A static desktop has no second picture.
        tab.evaluate("""() => {
          window.realDecoder = window.VideoDecoder;
          window.VideoDecoder = class extends window.realDecoder {
            constructor(init) {
              super({...init, output: frame => { window.finishFrame = () => init.output(frame); }});
            }
          };
        }""")
        channel.send(video(3, 1))
        tab.wait_for_function("() => typeof window.finishFrame === 'function'")
        channel.send(displays(1, 3))
        tab.wait_for_function("() => displayInfo?.screen === 1")
        expect(tab.locator("#outputs")).to_have_value("1")
        expect(tab.locator("#cover")).to_be_visible()
        tab.locator("#display-panel .panel-close").click()
        channel.send(displays(0, 3, 1))  # delayed, obsolete topology
        assert tab.evaluate("channel.video.pending.has(3) && !shownFrame && lastFrame === 2"), "in-flight IDR discarded"
        tab.evaluate("""() => {
          window.VideoDecoder = window.realDecoder;
          window.finishFrame();
          delete window.finishFrame;
        }""")
        assert channel.event("seen")["frame"] == 3
        expect(tab.locator("#cover")).to_be_hidden()
        print("PASS: deferred monitor metadata preserves an in-flight IDR on a static desktop", flush=True)
        tab.locator("#screen").click(position=dict(x=130, y=70))
        event = channel.event()
        for _ in range(5):
            if event["kind"] == "button" and event["down"]:
                break
            event = channel.event()
        assert event["kind"] == "button" and event["down"] and 0 < event["x"] < 65535
        tab.keyboard.press("a")
        for _ in range(5):
            key = channel.event()
            if key["kind"] == "key":
                break
        assert key["kind"] == "key" and key["key"] == 65
        assert key["frame"] == event["frame"] == 3
        assert key["revision"] == event["revision"] == 2 and key["screen"] == event["screen"] == 1
        assert key["grant"] == event["grant"] == grant and key["sequence"] > event["sequence"]
        tab.locator("#transfer").click()
        # Office-style clipboard entries may expose an image preview of
        # the same cells as both plain text and HTML. Let the textarea
        # handle the text, without replacing the dialog or offering a file.
        assert tab.locator("textarea").evaluate("""field => {
          const data = new DataTransfer();
          data.setData("text/plain", "A1\\tB1");
          data.setData("text/html", "<table><tr><td>A1</td><td>B1</td></tr></table>");
          data.items.add(new File([new Uint8Array([1, 2])], "preview.png", {type:"image/png"}));
          const event = new ClipboardEvent("paste", {clipboardData: data, cancelable: true});
          return field.dispatchEvent(event) && field.isConnected && !exchange;
        }"""), "rich text paste replaced with an image"
        tab.locator("textarea").fill("传递测试 123")
        tab.get_by_role("button", name="发送文字").click()
        offer = channel.event("offer")
        assert offer["type"]=="text"
        channel.send(dict(kind="accept",id=offer["id"]))
        while True:
            clear = channel.read()
            if clear.startswith(b"B"):
                break
        assert clear[1:17]==offer["id"].encode() and clear[17:21]==bytes(4) and clear[21:].decode()=="传递测试 123"
        channel.send(dict(kind="receipt",id=offer["id"],offset=offer["size"]))
        tab.get_by_role("button", name="传递", exact=True).click()
        tab.locator("textarea").evaluate("""field => {
          const data = new DataTransfer();
          data.items.add(new File([new Uint8Array([9, 0, 7, 255])], "粘贴测试.bin"));
          field.dispatchEvent(new ClipboardEvent("paste", {clipboardData: data, cancelable: true}));
        }""")
        assert tab.evaluate("!exchange")
        tab.get_by_role("button", name="发送文件", exact=True).click()
        offered = channel.event("offer")
        assert offered["type"] == "file" and offered["size"] == 4 and offered["name"] == "粘贴测试.bin"
        channel.send(dict(kind="accept", id=offered["id"]))
        while True:
            payload = channel.read()
            if payload.startswith(b"B"):
                break
        assert payload[1:17] == offered["id"].encode() and payload[17:] == bytes([0, 0, 0, 0, 9, 0, 7, 255])
        channel.send(dict(kind="receipt", id=offered["id"], offset=4))
        expect(tab.locator("#transfer")).to_have_text("传递")
        denied = secrets.token_hex(8)
        channel.send(dict(kind="offer", id=denied, type="file", size=1, name="NUL.txt"))
        assert channel.event("cancel")["id"] == denied
        data=os.urandom(70400)
        file_id=secrets.token_hex(8)
        channel.send(dict(kind="offer",id=file_id,name="fixture.bin",size=len(data),type="file"))
        tab.get_by_role("button", name="待接收", exact=True).click()
        tab.get_by_role("button", name="接收",exact=True).click()
        assert channel.event("accept")["id"]==file_id
        for offset,confirmed in [(32768,0),(32768,0),(0,65536),(65536,len(data))]:
            channel.send(b"B"+file_id.encode()+offset.to_bytes(4,"big")+data[offset:offset+32768])
            assert channel.event("receipt")["offset"]==confirmed
        with tab.expect_download() as download:
            tab.get_by_role("link",name="保存文件").click()
        assert download.value.path().read_bytes()==data
        tab.get_by_role("button",name="关闭",exact=True).click()
        channel.send(dict(kind="offer",id=file_id,name="demo.txt",size=6,type="file"))
        tab.get_by_role("button", name="待接收", exact=True).click()
        tab.get_by_role("button", name="拒绝").click()
        assert channel.event("cancel")["id"]==file_id
        tab.set_viewport_size(dict(width=376, height=710))
        bounds = tab.locator("#screen").bounding_box()
        tab.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
        for _ in range(10):
            event = channel.event()
            if event["kind"] == "button" and event["down"]:
                break
        assert event["kind"] == "button" and event["down"]
        assert abs(event["x"] - 32768) < 400 and abs(event["y"] - 32768) < 400
        send(ws, "ping")
        channel.send(dict(kind="rights", control=True, locked=True, desktop="secure"))
        tab.get_by_text("请在对方电脑完成系统确认", exact=False).wait_for()
        assert tab.locator("#transfer").is_disabled() and quality.is_disabled() and fps.is_disabled()
        waiting_for_logon(4)
        login_grant = secrets.token_hex(8)
        channel.send(dict(kind="rights", control=True, locked=False,
                                  desktop="console", grant=login_grant, first=4))
        channel.send(video(4, 0))
        tab.locator("#access").filter(has_text="Windows 登录").wait_for()
        tab.locator("#cover").wait_for(state="hidden")
        channel.event("seen")
        assert tab.locator("#transfer").is_disabled()
        assert tab.locator("#monitor").is_hidden()
        tab.locator("#screen").press("q")
        key = channel.event("key")
        assert key["grant"] == login_grant and key["screen"] == 0 and key["down"] and key["key"] == 81
        assert channel.event("key")["down"] is False
        before = tab.evaluate("({id:session, round:channel.generation})")
        channel.send(dict(kind="rights",control=False,locked=False))
        tab.get_by_text("仅查看 · 直连").wait_for()
        assert tab.evaluate("""!firstFrame && !shownFrame && !inputGrant && !$('cover').hidden &&
            !!switchingDesktop && !$('cover').textContent &&
            !context.getImageData(1, 1, 1, 1).data.slice(0, 3).some(Boolean)""")
        tab.locator("#cover").filter(has_text="正在返回桌面").wait_for()
        assert tab.evaluate("({id:session, round:channel.generation})") == before
        tab.keyboard.press("q")
        channel.send(dict(kind="rights",control=False,locked=True))
        tab.locator("#cover").wait_for()
        channel.send(dict(kind="rights",control=False,locked=False))
        channel.send(displays(1, 5, 5))
        channel.send(video(5, 1, cursor=True))
        for _ in range(20):
            response=channel.event()
            assert not (response["kind"]=="key" and response["key"]==81)
            if response["kind"]=="seen" and response["frame"]==5:
                break
        else:
            raise AssertionError("unlock resume")
        assert tab.evaluate("({id:session, round:channel.generation})") == before
        assert tab.evaluate("!switchingDesktop && $('cover').hidden && firstFrame")
        print("PASS: sign-in and desktop use one ICE round, clear pixels before presenting new frames", flush=True)
        channel.send(dict(options, allowed=True))  # cannot elevate view-only rights
        tab.locator("#monitor").click()
        assert tab.locator("#outputs").is_enabled() and tab.locator("#mode").is_disabled()
        tab.locator("#shield").click()
        assert tab.locator("#shade").is_disabled() and tab.locator("#lock").is_disabled()
        tab.keyboard.press("Escape")
        # Only the picture, never its letterbox, should hide the local pointer.
        canvas = tab.locator("#screen")
        bounds = canvas.bounding_box()
        x, y = bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2
        tab.mouse.move(x, y)
        expect(canvas).to_have_css("cursor", "none")
        tab.mouse.move(x, bounds["y"] + 6)
        expect(canvas).to_have_css("cursor", "default")
        tab.mouse.move(x, y)
        expect(canvas).to_have_css("cursor", "none")
        channel.send(dict(kind="rights", control=True, locked=False, grant=secrets.token_hex(8), first=6))
        tab.get_by_text("可操作 · 直连", exact=False).wait_for()
        expect(canvas).to_have_css("cursor", "none")
        channel.send(video(6, 1))
        assert channel.event("seen")["frame"] == 6
        expect(canvas).to_have_css("cursor", "default")
        # No movement or new video is needed to replace an application cursor.
        channel.send(dict(kind="pointer", screen=1, shape=7))
        expect(canvas).to_have_css("cursor", "ew-resize")
        pixels = bytes([142, 0x90, 0x22, 0x55, 255])
        custom = dict(kind="pointer", screen=1, shape=-2, w=4, h=4, x=1, y=2,
                      scale=1, dpi=96, span=640, data=base64.b64encode(pixels).decode())
        channel.send(custom)
        tab.wait_for_function("() => getComputedStyle(screenCanvas).cursor.includes('blob:')")
        assert tab.evaluate("() => getComputedStyle(screenCanvas).cursor.includes('1 2')")
        assert tab.evaluate("""async () => {
            const image = new Image();
            image.src = cursorBlob;
            await image.decode();
            return image.naturalWidth === 4 && image.naturalHeight === 4;
        }""")
        # Resending the same application cursor must keep the decoded image.
        assert tab.evaluate("""async message => {
            const previous = cursorBlob;
            receivePointer(message);
            await new Promise(resolve => document.createElement('canvas').toBlob(resolve));
            return previous === cursorBlob;
        }""", custom)
        assert tab.evaluate("p => !pointerPixels({...p,w:900}) && !pointerPixels({...p,y:4}) && !pointerPixels({...p,data:'///'})",custom)
        channel.send(dict(kind="pointer",screen=0,shape=1))
        channel.send(dict(kind="rights", control=False, locked=False, first=7))
        channel.send(video(7, 1, cursor=True))
        assert channel.event("seen")["frame"] == 7
        assert tab.evaluate("() => !cursorBlob && !cursorStyle")
        expect(canvas).to_have_css("cursor", "none")
        # Cut the viewer's control link, keep its tab and host running, then require a fresh
        # encrypted proof and another picture on the original session.
        tab.locator("#quality").click()
        tab.evaluate("socket.close()")
        expect(tab.locator("#quality-addresses")).to_be_empty()
        interrupted = receive(ws, "suspended")
        assert interrupted["sid"] == sid
        send(ws, "resume", sid=sid, nonce=secrets.token_hex(16), control=False)
        restarted = receive(ws, "start")
        assert restarted["sid"] == sid
        old = channel
        channel = Channel(identity, host_id, restarted)
        channel.connect(tab, ws)
        assert (channel.hello["fps"], channel.hello["mbps"]) == (144, 30)
        old.send(dict(kind="rights", control=True, locked=False, grant=grant))
        channel.send(dict(kind="rights", control=False, locked=False))
        channel.send(video(1, 0))
        assert channel.event("seen")["frame"] == 1
        tab.get_by_text("仅查看 · 直连").wait_for()
        assert tab.locator("#screen").evaluate("c => getComputedStyle(c).cursor") == "default"
        # Exercise a silent decoder and a legacy marker on an otherwise healthy channel.
        tab.evaluate("() => { VideoDecoder.prototype.decode = () => {}; }")
        channel.send(video(2, 0))
        channel.event("keyframe")
        assert tab.evaluate("channel.direct && firstFrame && lastFrame === 1")
        for n in (3, 4):
            packet = bytearray(video(n, 0))
            packet[6] = 1
            channel.send(bytes(packet))
            if n == 3:
                channel.event("keyframe")
        assert receive(ws, "ended")["reason"] == "hevc_decoder"
        tab.locator("#toast").filter(has_text="无法解码 H.265").wait_for()
        if supported:
            print("PASS: real HEVC Main IDR, cursor transitions, missing stats and unsupported errors", flush=True)
        tab.get_by_role("button", name="访问记录").click()
        tab.locator(".audit").first.wait_for()
        tab.keyboard.press("Escape")
        tab.get_by_role("button", name="账号设置").click()
        assert tab.get_by_role("dialog").get_by_text("仅中继", exact=False).count() == 0
        tab.get_by_role("button", name="修改密码").click()
        tab.locator("input[name=newPassword]").wait_for()
        tab.keyboard.press("Escape")
        tab.get_by_role("button", name="退出登录").click()
        tab.locator("#login").wait_for()
        assert not failures, failures
        engine.close()


if __name__ == "__main__":
    with connect(f"ws://127.0.0.1:{PORT}/api/v1/link", proxy=None, close_timeout=2) as ws:
        network = host(ws)
        try:
            browser(ws)
        finally:
            # Preserve the original assertion if the server already closed
            # the test connection. This gateway and its database are disposable.
            if ws.close_code is None:
                send(ws, "delete_network", network=network)
                send(ws, "logout")
                try:
                    while True:
                        ws.recv(timeout=3)
                except Exception:
                    pass
    print("PASS: desktop and mobile layouts, sign in, web remote, input, recovery, account and sign out")
