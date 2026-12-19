"""Use a separate browser profile and the disposable gateway in tests/gateway.py."""
import http.client
import io
import json
import os
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright
from websockets.sync.client import connect

HOST = "console.example.test"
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
    httpc = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    body = dict(version=VERSION, name="Studio-PC", user="admin", password=PASSWORD)
    httpc.request("POST", "/api/login", json.dumps(body), {"Content-Type": "application/json"})
    res = httpc.getresponse()
    assert res.status == 200
    send(ws, "auth", token=json.load(res)["token"], version=VERSION)
    httpc.close()
    receive(ws, "welcome")
    send(ws, "allow", enabled=True)
    send(ws, "create", name="工作室")
    info = receive(ws, "assigned")
    send(ws, "ready", network=info["network"], ip=info["ip"])
    send(ws, "publish", label="preview", port=8080)
    route = receive(ws, "published")
    route.pop("op")
    send(ws, "enable", **route)
    send(ws, "ping")
    receive(ws, "pong")
    return info["network"]


def browser(ws):
    with sync_playwright() as p:
        engine = p.chromium.launch(channel=os.environ.get("NESTLINK_TEST_BROWSER", "msedge"),
            args=["--host-resolver-rules=MAP " + HOST + " 127.0.0.1:" + str(TLS_PORT), "--no-proxy-server"])
        tab = engine.new_page(ignore_https_errors=True, viewport=dict(width=1152, height=704))
        failures = []
        tab.on("pageerror", lambda e: failures.append(str(e)))
        tab.set_default_timeout(8000)
        assert tab.goto("https://" + HOST + "/").status == 200
        if os.getenv("NESTLINK_PREVIEW"):
            tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-login.png")
        tab.locator("[name=user]").fill("admin")
        tab.locator("[name=password]").fill(PASSWORD)
        tab.get_by_role("button", name="登录", exact=True).click()
        tab.locator("#workspace").wait_for()
        tab.get_by_text("Studio-PC", exact=True).wait_for()
        for section in ["tunnels", "networks", "devices"]:
            tab.locator(f'button[data-page="{section}"]').click()
            for w, h in [(320, 680), (376, 710), (1152, 704)]:
                tab.set_viewport_size(dict(width=w, height=h))
                assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth")
                if os.getenv("NESTLINK_PREVIEW"):
                    tab.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/web-{section}-{w}.png", animations="disabled")
        tab.get_by_role("button", name="连接", exact=True).first.click()
        sid = receive(ws, "invite")["sid"]
        assert tab.get_by_role("dialog").is_visible()
        send(ws, "answer", sid=sid, accept=True)
        receive(ws, "start")
        image = io.BytesIO()
        Image.new("RGB", (640, 360), (39, 37, 73)).save(image, "JPEG")
        ws.send(b"F" + sid.encode() + image.getvalue())
        tab.get_by_text("640 × 360").wait_for()
        receive(ws, "seen")
        tab.locator("#screen").click(position=dict(x=130, y=70))
        event = receive(ws, "input")
        for _ in range(5):
            if event["kind"] == "button" and event["down"]:
                break
            event = receive(ws, "input")
        assert event["kind"] == "button" and event["down"] and 0 < event["x"] < 65535
        tab.keyboard.press("a")
        for _ in range(5):
            key = receive(ws, "input")
            if key["kind"] == "key":
                break
        assert key["kind"] == "key" and key["key"] == 65
        tab.set_viewport_size(dict(width=376, height=710))
        bounds = tab.locator("#screen").bounding_box()
        tab.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
        for _ in range(10):
            event = receive(ws, "input")
            if event["kind"] == "button" and event["down"]:
                break
        assert event["kind"] == "button" and event["down"]
        assert abs(event["x"] - 32768) < 400 and abs(event["y"] - 32768) < 400
        tab.get_by_role("button", name="结束远控").click()
        receive(ws, "ended")
        tab.get_by_role("button", name="账号设置").click()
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
    print("PASS: desktop and mobile layouts, sign in, web remote, input, account and sign out")
