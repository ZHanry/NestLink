"""Two disposable servers, a native synthetic Windows desktop and isolated Edge profiles.

Uses test-only loopback sockets and a temporary TLS leaf, never installs a trust root.
No OS capture, input injection, public NAT, real accounts or desktop files.
"""
import argparse
import contextlib
import datetime
import ipaddress
import os
from pathlib import Path
import queue
import secrets
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from playwright.sync_api import sync_playwright

from overlap_lab import gateway

ENTRY = r"""function auditEntry(fits) {
  const bad = [], at = id => document.getElementById(id);
  const box = node => node.getBoundingClientRect();
  const check = (ok, text) => { if (!ok) bad.push(text); };
  const page = document.documentElement;
  const contained = name => check(page.scrollWidth <= page.clientWidth, name + " overflows sideways");
  const tabTop = () => box(at("tab-assist")).top + scrollY;

  at("tab-login").click();
  contained("login");
  const before = tabTop();
  at("tab-assist").click();
  contained("guest");
  if (innerWidth <= 800 || innerHeight >= 760)
    check(Math.abs(tabTop() - before) <= 1, "tabs move when switching");

  const guest = at("guest"), code = guest.querySelector("[name=code]"), form = code.form;
  const route = form.elements.route, details = guest.querySelector("details");
  check(details.querySelector("summary").textContent.includes(location.host), "server is not named");
  check(Boolean(details.compareDocumentPosition(code) & Node.DOCUMENT_POSITION_FOLLOWING), "server follows the code");
  check(route.matches("select") && route.options.length === 3 && route.value === "auto", "route options changed");
  check(box(route).height >= 44, "route is too small");
  check(Math.abs(box(route).right - box(code).right) <= 1, "route is misaligned");

  scrollTo(0, 0);
  if (fits) check(box(form.querySelector("button.primary")).bottom <= innerHeight, "connect is below the fold");
  details.open = true;
  contained("open server form");
  if (fits) check(box(details.querySelector("form button")).bottom <= innerHeight, "server form opens offscreen");
  details.open = false;

  form.requestSubmit(); // An empty code must stop locally.
  check(code.getAttribute("aria-invalid") === "true" && document.activeElement === code, "empty code is not reported");
  code.value = "482615930";
  code.focus();
  code.blur();
  check(code.value === "482 615 930", "code is not grouped");
  check(!/482/.test(location.href), "code is in the URL");
  at("tab-login").click();
  return bad;
}"""

DEVICES = r"""function auditDevices() {
  const bad = [], page = document.documentElement;
  if (page.scrollWidth > page.clientWidth) bad.push("page overflows sideways");
  for (const row of document.querySelectorAll(".device")) {
    const edge = row.getBoundingClientRect(), buttons = [...row.querySelectorAll(".actions button")];
    const tops = buttons.map(b => b.getBoundingClientRect().top);
    if (Math.max(...tops) - Math.min(...tops) > 1) bad.push("actions split across lines");
    if (buttons.some(b => b.getBoundingClientRect().right > edge.right || b.scrollWidth > b.clientWidth))
      bad.push("action is clipped");
    if (row.querySelector(".detail").getBoundingClientRect().width < 115) bad.push("device name is squeezed");
  }
  return bad;
}"""

RETRY = r"""panel => {
  const bad = [], box = node => node.getBoundingClientRect();
  const items = [...panel.querySelectorAll("summary, input, button, select, small, .error")]
    .filter(node => node.checkVisibility() && node.getClientRects().length);
  const field = panel.querySelector("[name=secret]");
  const eye = panel.querySelector(".secret button");
  const edges = box(panel);
  for (const [i, node] of items.entries()) {
    const rect = box(node);
    if (rect.left < edges.left - 1 || rect.right > edges.right + 1 ||
        node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1)
      bad.push(node.tagName + " clipped");
    for (const other of items.slice(i + 1)) {
      if (node === field && other === eye) continue;
      const peer = box(other);
      if (Math.min(rect.right, peer.right) - Math.max(rect.left, peer.left) > 1 &&
          Math.min(rect.bottom, peer.bottom) - Math.max(rect.top, peer.top) > 1)
        bad.push(node.tagName + " overlaps " + other.tagName);
    }
  }
  const style = getComputedStyle(field);
  const context = document.createElement("canvas").getContext("2d");
  context.font = style.font;
  if (box(field).left + parseFloat(style.paddingLeft) + context.measureText(field.placeholder).width >
      box(eye).left) bad.push("placeholder under show-password button");
  return bad;
}"""


@contextlib.contextmanager
def tls(url):
    parsed = urlsplit(url)
    assert parsed.hostname == "127.0.0.1"
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "console.localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("console.localhost"),
                           x509.DNSName("help.localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False).sign(key, hashes.SHA256()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as temp:
        pem = Path(temp) / "leaf.pem"
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ctx.load_cert_chain(str(pem))

    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with ctx.wrap_socket(self.request, server_side=True) as client, \
                        socket.create_connection(("127.0.0.1", parsed.port), 10) as target:
                    def pump(src, dst):
                        try:
                            while data := src.recv(65536):
                                dst.sendall(data)
                        except OSError:
                            pass
                        with contextlib.suppress(OSError):
                            dst.shutdown(socket.SHUT_RDWR)

                    thread = threading.Thread(target=pump, args=(target, client), daemon=True)
                    thread.start()
                    pump(client, target)
                    thread.join(timeout=3)
            except OSError:
                pass

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as listener:
        listener.daemon_threads = True
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            yield listener.server_address[1]
        finally:
            listener.shutdown()
            thread.join(timeout=3)


def wait(page, test, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if page.evaluate(test):
            return
        page.wait_for_timeout(75)
    status = page.evaluate("""() => ({title: document.title, online: typeof ready === 'boolean' && ready,
        waiting: typeof waiting === 'boolean' && waiting, modal: document.querySelector('#dialog-title')?.textContent,
        phase: typeof channel !== 'undefined' && channel?.stage, message:
        document.querySelector('.error:not(:empty)')?.textContent || document.querySelector('#toast')?.textContent,
        cover: document.querySelector('#cover')?.textContent})""")
    raise AssertionError((test, status))


def exercise(root, args):
    with contextlib.ExitStack() as stack:
        a, _ = stack.enter_context(gateway(root, args))
        b, _ = stack.enter_context(gateway(root, args, "help.localhost"))
        ca = stack.enter_context(tls(a["NESTLINK_TEST_URL"]))
        cb = stack.enter_context(tls(b["NESTLINK_TEST_URL"]))
        engine = stack.enter_context(sync_playwright())
        rules = f"MAP console.localhost 127.0.0.1:{ca}, MAP help.localhost 127.0.0.1:{cb}"
        browser = engine.chromium.launch(channel="msedge", args=["--host-resolver-rules=" + rules, "--no-proxy-server"])
        stack.callback(browser.close)
        errors = []
        context = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800},
                                      locale="zh-CN")
        context.on("page", lambda p: p.on("pageerror", lambda e: errors.append(str(e))))
        args.out.mkdir(parents=True, exist_ok=True)

        def snap(page, name):
            page.screenshot(path=args.out / (name + ".png"))
            assert not page.evaluate("document.documentElement.scrollWidth > innerWidth + 1"), name
            assert not errors, errors

        def retry_layout(page, selector, kind):
            panel = page.locator(selector + " .assist")
            manual = panel.get_by_role("button", name="改为请求确认", exact=True)
            assert manual.is_visible() and manual.get_attribute("type") == "button"
            for width, height in [(320, 568), (390, 844), (768, 1024), (900, 540), (1280, 800)]:
                page.set_viewport_size({"width": width, "height": height})
                page.evaluate("() => { scrollTo(0, 0); $('modal').scrollTop = 0; }")
                issues = panel.evaluate(RETRY)
                assert not issues, (kind, width, height, issues)
                manual.scroll_into_view_if_needed()
                rect = manual.bounding_box()
                assert rect["height"] >= 44 and 0 <= rect["y"] <= height - rect["height"] + 1
                snap(page, f"retry-{kind}-{width}")

        def check_retry(page, selector, expected):
            panel = page.locator(selector + " .assist")
            field = panel.locator("[name=secret]")
            code_input = panel.locator("[name=code]")
            assert code_input.input_value().replace(" ", "") == expected
            assert panel.locator("select").input_value() == "relay"
            assert field.input_value() == "" and field.get_attribute("type") == "password"
            assert field.evaluate("node => node.required")
            assert panel.locator("button.primary").inner_text() == "用密码重新连接"
            assert panel.get_by_role("button", name="改为请求确认", exact=True).is_visible()
            for trigger in (lambda: field.press("Enter"), lambda: code_input.press("Enter"),
                            panel.locator("button.primary").click):
                trigger()
                assert page.evaluate("!waiting && !visiting && !checkingVideo && !assistAttempt")
                assert field.get_attribute("aria-invalid") == "true"
                assert field.evaluate("node => document.activeElement === node")
            assert expected not in page.url

        def login(domain, env):
            page = context.new_page()
            page.set_default_timeout(18000)
            page.goto("https://" + domain + "/")
            assert not errors, errors
            if domain == "console.localhost":
                for width, height in [(320, 568), (390, 844), (768, 1024), (900, 540), (1280, 800)]:
                    page.set_viewport_size({"width": width, "height": height})
                    issues = page.evaluate(ENTRY, height >= 760)
                    assert not issues, (width, height, issues)
                snap(page, "login")
                page.locator("#tab-assist").click()
                snap(page, "assist")
                page.set_viewport_size({"width": 390, "height": 844})
                snap(page, "assist-phone")
                page.set_viewport_size({"width": 1280, "height": 800})
                page.locator("#guest summary").click()
                snap(page, "visitor")
                page.set_viewport_size({"width": 390, "height": 844})
                snap(page, "visitor-phone")
                page.set_viewport_size({"width": 1280, "height": 800})
                page.locator("#tab-login").click()
            page.locator("#credentials [name=user]").fill("admin")
            page.locator("#credentials [name=password]").fill(env["NESTLINK_TEST_PASSWORD"])
            page.locator("#credentials button").click()
            wait(page, "ready && !$('workspace').hidden")
            return page

        origin = login("console.localhost", a)
        admin = login("help.localhost", b)
        admin.locator('[data-action="settings"]').click()
        snap(admin, "settings")
        admin.locator("#relay-switch").click()
        snap(admin, "policy")
        admin.locator("#relay-commit").click()
        wait(admin, "relayAllowed && $('relay-switch')?.getAttribute('aria-checked') === 'true'")
        admin.locator("#modal").get_by_role("button", name="关闭", exact=True).click()
        admin.locator("#route-button").click()
        admin.locator('input[name="route"][value="relay"]').check()
        snap(admin, "modes")
        admin.locator("#modal").get_by_role("button", name="关闭", exact=True).click()
        assert not origin.evaluate("relayAllowed")
        origin.locator('[data-action="assist"]').click()
        # A local policy failure never sends a request or changes the selected route.
        origin.locator("#modal [name=code]").fill("482615930")
        origin.locator("#modal [name=route]").select_option("relay")
        origin.locator("#modal [name=secret]").fill("Example9")
        origin.locator("#modal .secret button").click()
        origin.locator("#modal button.primary").click()
        wait(origin, "!!document.querySelector('#modal .error:not(:empty)')")
        retry_layout(origin, "#modal", "account")
        check_retry(origin, "#modal", "482615930")
        # The account connection drops the dialog. Only this login's code and route should return.
        origin.evaluate("socket.close()")
        wait(origin, "!ready && !$('modal').open")
        wait(origin, "ready")
        origin.locator('[data-action="assist"]').click()
        check_retry(origin, "#modal", "482615930")
        origin.locator("#modal summary").click()
        origin.locator("#modal [name=server]").fill("https://help.localhost")
        with context.expect_page() as popup:
            origin.locator("#modal details button").click()
        visitor = popup.value
        visitor.wait_for_load_state()
        assert visitor.url == "https://help.localhost/#assist"
        assert visitor.evaluate("!window.opener && !token && !ready && !state")
        assert origin.evaluate("ready && !!token && !relayAllowed")
        assert visitor.evaluate("canDecodeVideo()"), "an HEVC-capable Edge test machine is required"
        print("PASS browser admin policy and cross-server tab isolation", flush=True)

        # Interrupt discovery before creating the disposable host. No live code is shown in screenshots.
        visitor.route("**/health", lambda route: route.abort(), times=1)
        visitor.locator("#guest [name=code]").fill("482615930")
        visitor.locator("#guest [name=secret]").fill("Example9")
        visitor.locator("#guest [name=route]").select_option("relay")
        visitor.locator("#guest [name=secret]").press("Enter")
        wait(visitor, "!waiting && !visiting && !!document.querySelector('#guest .error:not(:empty)')")
        retry_layout(visitor, "#guest", "guest")
        check_retry(visitor, "#guest", "482615930")
        print("PASS protected password retries on policy failure and interrupted guest connection", flush=True)

        secret = secrets.token_hex(10) + "X6"
        b.update(NESTLINK_FIXTURE_MODE="browser-station", NESTLINK_FIXTURE_PRIMARY="45710",
                 NESTLINK_TEST_CONTROL=secret)
        executable = args.bin / "native_pair_test.exe"
        child = subprocess.Popen([str(executable)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace", env=b)
        try:
            lines = queue.Queue()
            results = []

            def read():
                for line in child.stdout:
                    if line.startswith("STATION "):
                        lines.put(line.split()[1])
                    else:
                        results.append(line.rstrip())
                lines.put(None)

            thread = threading.Thread(target=read, daemon=True)
            thread.start()
            code = lines.get(timeout=30)
            assert code and len(code) == 9 and code.isdigit(), results[-8:]
            wait(admin, "state.devices.some(d => d.name === 'Test Host' && d.online)")
            for width in [320, 375, 441, 620, 800, 801, 960, 1280]:
                admin.set_viewport_size({"width": width, "height": 800})
                issues = admin.evaluate(DEVICES)
                assert not issues, (width, issues)
            snap(admin, "devices")
            admin.set_viewport_size({"width": 375, "height": 812})
            snap(admin, "devices-phone")
            admin.set_viewport_size({"width": 1280, "height": 800})
            card = admin.locator("#content .row").filter(has_text="Test Host").first
            if not card.count():
                card = admin.locator("#content").get_by_text("Test Host", exact=True).locator("../..")
            card.get_by_role("button", name="备注", exact=True).click()
            admin.get_by_role("textbox", name="设备备注", exact=True).fill("工作站")
            snap(admin, "notes")
            admin.get_by_role("textbox", name="设备备注", exact=True).press("Enter")
            wait(admin, "state.devices.some(d => d.name === 'Test Host' && d.note === '工作站')")
            print("PASS browser notes and desktop + phone layouts", flush=True)

            def join(password, page=visitor, panel="#guest"):
                page.locator(f"{panel} [name=code]").fill(code)
                page.locator(f"{panel} [name=secret]").fill(password)
                page.locator(f"{panel} [name=route]").select_option("relay")
                page.locator(f"{panel} button.primary").click()

            admin.locator('[data-action="assist"]').click()
            join("WrongPass3", admin, "#modal")
            wait(admin, "!waiting && !!document.querySelector('#modal .assist .error:not(:empty)')")
            check_retry(admin, "#modal", code)
            admin.locator("#modal").get_by_role("button", name="关闭", exact=True).click()
            assert admin.evaluate("ready && !!token")
            # Count only the type of request, never the WebSocket contents.
            manual = []
            visitor.on("websocket", lambda ws: ws.on("framesent", lambda frame:
                       manual.append(True) if isinstance(frame, str) and '"access":"consent"' in frame else None))
            join("WrongPass3")
            wait(visitor, """!waiting && !visiting && !!document.querySelector('#guest .error:not(:empty)')""")
            check_retry(visitor, "#guest", code)
            assert secret not in visitor.url and code not in visitor.url
            join(secret)
            wait(visitor, "channel?.relay?.active && control && firstFrame")
            assert visitor.evaluate("!channel.direct && !token && channel.routes.size === 0")
            assert visitor.evaluate("""() => {
                const canvas = document.getElementById('screen');
                if (canvas.width !== 1366 || canvas.height !== 768) return false;
                const bounds = canvas.getBoundingClientRect();
                const factor = Math.min(bounds.width / 1366, bounds.height / 768);
                for (const x of [0, 1357, 1365]) {
                    const hit = point({clientX: bounds.left + (bounds.width - 1366 * factor) / 2 + (x + .5) * factor,
                                       clientY: bounds.top + bounds.height / 2}, true);
                    if (!hit || Math.floor(hit.x * 1366 / 65535) !== x) return false;
                }
                const edge = canvas.getContext('2d').getImageData(1356, 0, 10, 768).data;
                for (let y = 0; y < 768; ++y)
                  for (let x = 0; x < 10; ++x)
                    for (let c = 0; c < 3; ++c) {
                      const v = edge[(y * 10 + x) * 4 + c];
                      if (x === 1 ? v >= 90 : v <= 180) return false;
                    }
                return true;
            }"""), "1366-pixel desktop lost or rescaled its right edge"
            print("PASS browser preserved the 1366-pixel desktop and right edge", flush=True)
            visitor.evaluate("() => {channel.info.weak=true; drawSignal()}")
            assert visitor.locator("#quality").get_attribute("data-signal") == "poor"
            snap(visitor, "weak-signal")
            visitor.evaluate("() => {channel.info.weak=false}")
            visitor.locator("#quality").click()
            snap(visitor, "relay-quality")
            assert "服务器中转" in visitor.locator("#quality-path").inner_text()
            visitor.locator("#quality-close").click()
            visitor.locator("#screen").click()
            wait(visitor, "!control && firstFrame")
            visitor.locator('[data-action="end"]').click()
            wait(visitor, "!session && !socket && !token && !state")
            assert not manual
            visitor.locator("#guest").get_by_role("button", name="改为请求确认", exact=True).click()
            wait(visitor, "!waiting && !visiting && document.querySelector('#guest .error:not(:empty)')?.textContent.includes('拒绝')")
            assert len(manual) == 1
            assert visitor.locator("#guest button.primary").inner_text() == "请求对方确认"
            assert not errors, errors
            print("PASS Windows ↔ web password, encrypted relay, HEVC playback, revoke and manual refusal", flush=True)
            card = admin.locator("#content .row").filter(has_text="工作站").first
            if not card.count():
                card = admin.locator("#content").get_by_text("工作站", exact=True).locator("../..")
            card.get_by_role("button", name="文件传输").click()
            wait(admin, "filesOnly && filesReady && channel?.relay?.active")
            snap(admin, "file-relay")
            admin.locator("#file-close").click()
            wait(admin, "!session")
            assert child.wait(timeout=15) == 0, results[-5:]
            print("PASS native/browser file-only relay", flush=True)
            assert not errors, errors
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=6)
            thread.join(timeout=4)
            if child.returncode:
                print("\n".join(results[-6:]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.signaling_ms = 0
    if os.name != "nt" or not __debug__ or os.getenv("DOCKER_HOST"):
        raise SystemExit("Use local Windows Python without -O and Docker Desktop")
    endpoint = subprocess.check_output(["docker", "context", "inspect", "--format",
                                        "{{.Endpoints.docker.Host}}"], text=True)
    if not endpoint.startswith("npipe://"):
        raise SystemExit("Use local Docker Desktop")
    exercise(Path(__file__).resolve().parents[2], args)
