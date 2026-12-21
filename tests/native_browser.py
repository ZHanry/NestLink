"""Local native/WebCrypto interoperability. No capture or injection of OS input."""
import argparse
import contextlib
import filecmp
import os
import subprocess
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

HOST = "console.localhost"
PORT = os.getenv("NESTLINK_TEST_HTTPS", "19242")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("exe")
parser.add_argument("--full-size", action="store_true", help="transfer 128 MiB in each direction")
parser.add_argument("--fallback", action="store_true", help="close the active WebRTC path before input")
parser.add_argument("--heartbeat", action="store_true", help="drop direct heartbeat echoes on an open path")
parser.add_argument("--slow", action="store_true", help="delay direct heartbeat echoes by 1.3 s")
parser.add_argument("--restore", action="store_true", help="allow UDP after the first failed ICE round")
parser.add_argument("--multipath", action="store_true", help="race local hardware with the system path")
parser.add_argument("--late-offer", action="store_true", help="fail the first path before accepting the next")
parser.add_argument("--pinned", action="store_true", help="use only one explicitly allowed physical interface")
parser.add_argument("--relay", action="store_true", help="disable WebRTC by local browser policy")
parser.add_argument("--blocked", action="store_true", help="force an empty browser UDP candidate set")
parser.add_argument("--late", action="store_true", help="delay trickled candidates past four seconds")
parser.add_argument("--motion", action="store_true", help="drop a delta in a continuous H.264 sequence")
parser.add_argument("--mapped", action="store_true", help="exchange only mapped, translated loopback UDP candidates")
args = parser.parse_args()
assert sum([args.slow, args.heartbeat, args.fallback]) <= 1
args.fallback = args.fallback or args.heartbeat or args.slow
full = args.full_size
no_direct = args.relay or args.blocked
assert not (no_direct and args.fallback)
assert not (args.motion and (no_direct or args.heartbeat or args.slow))
assert not args.late_offer or args.multipath
assert not (args.multipath and args.pinned)
assert not (args.restore and (no_direct or args.late))
assert not (args.mapped and (no_direct or args.multipath or args.pinned))
env = {**os.environ, "NESTLINK_SYNTHETIC_HOST": "1", "NESTLINK_TEST_FULL_FILE": "1" if full else "0",
       "NESTLINK_TEST_MULTIPATH": "1" if args.multipath else "0",
       "NESTLINK_TEST_PINNED": "1" if args.pinned else "0",
       "NESTLINK_TEST_MOTION": "1" if args.motion else "0",
       "NESTLINK_TEST_SWITCHING": "1" if args.motion and args.fallback else "0",
       "NESTLINK_TEST_RELAY": "1" if no_direct else "0"}

def wait_until(page, expression, seconds=15):
    # Poll outside the document. No unsafe-eval or CSP bypass on the test console.
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if page.evaluate(expression):
            return
        page.wait_for_timeout(80)
    raise AssertionError(expression)

with tempfile.TemporaryDirectory(prefix="nestlink-") as folder, sync_playwright() as p, contextlib.ExitStack() as cleanup:
    destination = Path(folder) / "roundtrip.bin"
    # A path avoids Playwright's in-memory upload limit and bounds fixture memory.
    source = Path(folder) / "fixture.bin"
    with source.open("wb") as stream:
        for _ in range(128 if full else 1):
            stream.write(os.urandom(1024 * 1024))
        if not full:
            stream.write(os.urandom(79))
    env["NESTLINK_TEST_DOWNLOAD"] = str(destination)
    browser = p.chromium.launch(channel=os.getenv("NESTLINK_TEST_BROWSER", "msedge"),
        args=["--host-resolver-rules=MAP " + HOST + " 127.0.0.1:" + PORT])
    page = browser.new_page(ignore_https_errors=True)
    # Test the clipboard payload without changing the developer machine's clipboard.
    page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async text => { window.copied = text; }}
    })""")
    if args.relay:
        page.add_init_script("localStorage.setItem('nestlink.relayOnly', '1')")
    if args.blocked or args.restore:
        page.add_init_script("""window.allowedPC = window.RTCPeerConnection;
        window.RTCPeerConnection = class extends RTCPeerConnection {
          constructor() { super({iceTransportPolicy:"relay", iceServers:[]}); }
        }""")
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(14000)
    page.goto("https://" + HOST + "/")
    page.locator("[name=user]").fill("admin")
    page.locator("[name=password]").fill(env["NESTLINK_TEST_PASSWORD"])
    page.get_by_role("button", name="登录", exact=True).click()
    page.locator("#workspace").wait_for()
    if args.mapped:
        from mapped import translated_ports
        mapped = cleanup.enter_context(translated_ports())
        env["NESTLINK_TEST_MAPPING_PORT"] = str(mapped.port)
        page.evaluate(r"""port => {
          stun = 'stun:127.0.0.1:' + port;
          window.inbound = [];
          window.outbound = [];
          const add = DirectRoute.prototype.candidate;
          DirectRoute.prototype.candidate = function(event) {
            inbound.push(event.candidate.match(/ typ (\w+)/)?.[1]);
            if (event.candidate.includes(' typ srflx')) add.call(this, event);
          };
          const send = SecureChannel.prototype.signal;
          SecureChannel.prototype.signal = function(event) {
            if (event.op === 'candidate') {
              outbound.push(event.candidate.match(/ typ (\w+)/)?.[1]);
              if (!event.candidate.includes(' typ srflx')) return;
            }
            send.call(this, event);
          };
        }""", mapped.port)
    if args.late_offer:
        page.evaluate("""() => {
          const receive = SecureChannel.prototype.negotiate;
          SecureChannel.prototype.negotiate = function(event) {
            if (event.g === 1 && ["offer", "candidate"].includes(event.op)) {
              if (event.k !== 0) {
                setTimeout(() => receive.call(this, event), 1100);
                return;
              }
              if (event.op === "offer") {
                receive.call(this, event);
                this.routes.get(0).failed("ice");
                window.firstFailed = !this.routes.size;
              }
              return;
            }
            receive.call(this, event);
          };
        }""")
    if args.late:
        page.evaluate("""() => {
          const add = DirectRoute.prototype.candidate;
          DirectRoute.prototype.candidate = function(event) {
            setTimeout(() => { if (this.current()) add.call(this, event); }, 4700);
          };
          const send = SecureChannel.prototype.signal;
          SecureChannel.prototype.signal = function(event) {
            if (event.op === 'candidate') {
              const g = this.generation;
              setTimeout(() => { if (this.generation === g) send.call(this, event); }, 4700);
            } else send.call(this, event);
          };
        }""")
    child = subprocess.Popen([args.exe], env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "READY"
        row = page.locator(".row:not(.off)").filter(has_text="Native-Synthetic").first
        row.get_by_role("button", name="连接", exact=True).click()
        page.get_by_text("1280 × 720").wait_for()
        if no_direct:
            wait_until(page, "channel?.stage === " + ("'disabled'" if args.relay else "'retry'"), 22)
            assert page.evaluate("lastFrame === 1 && !channel.direct && !channel.routes.size")
            print("PASS: relay frame without a direct route", flush=True)
        else:
            if args.restore:
                wait_until(page, "channel?.stage === 'retry' && channel.info.stage === 'retry'", 20)
                assert page.evaluate("lastFrame === 1 && !channel.direct && !!channel.info.reason")
                page.evaluate("() => { window.RTCPeerConnection = window.allowedPC; }")
                current = page.evaluate("session")
                page.locator("#quality").click()
                page.locator("#quality-retry").click()
                page.locator("#quality-close").click()
                wait_until(page, "channel.direct && channel.generation >= 2")
                assert page.evaluate("session") == current
                print("PASS: UDP restored, manual ICE restart without a new session", flush=True)
            if args.late:
                page.wait_for_timeout(4100)
                assert page.evaluate("lastFrame === 1 && !channel.direct")
            wait_until(page, "lastFrame === 2 && channel?.direct && channel.info.direct")
            assert page.evaluate("channel.active.received > 0 && channel.active.generated > 0")
            if args.mapped:
                assert page.evaluate("'srflx' === channel.info.pairRemote && channel.info.stun === 'mapped' && !channel.info.lan")
                assert mapped.forwarded > 0 and mapped.blocked > 0
                print("PASS: bidirectional ICE checks through translated loopback UDP ports", flush=True)
            if args.late_offer:
                assert page.evaluate("window.firstFailed && channel.generation === 1 && channel.active.k !== 0")
                print("PASS: later offer won after failure of the first path in the same round", flush=True)
            if args.pinned:
                assert page.evaluate("""channel.info.paths.length === 1 && channel.info.paths[0].bound
                  && ['wifi','ethernet'].includes(channel.info.interface) && channel.info.paths[0].selected""")
            if args.multipath:
                assert page.evaluate("""channel.info.paths.length >= 2 && channel.info.paths.some(p => p.bound)
                  && channel.info.paths.some(p => !p.bound) && channel.info.paths.filter(p => p.selected).length === 1""")
            print("Selected path", page.evaluate("channel.info.interface"), "LAN", page.evaluate("channel.info.lan"))
            print("PASS: relay first frame, trickled ICE candidates and direct frame", flush=True)
        page.locator("#quality").click()
        panel = page.locator("#quality-panel")
        panel.wait_for()
        panel.locator("summary").click()
        assert "心跳丢失率" in panel.inner_text() and "STUN 探测" in panel.inner_text()
        assert ("服务器中继" if no_direct else "直连") in panel.locator("#quality-path").inner_text()
        assert "被控端映射耗时" in panel.inner_text()
        assert "候选" in panel.inner_text()
        page.locator("#quality-copy").click()
        summary = page.evaluate("window.copied")
        assert "NestLink " in summary and "H.264" in summary and "WebCodecs" in summary
        for private in [HOST, "Native-Synthetic", "127.0.0.1", "candidate:", "a=ice-", "admin",
                        page.evaluate("session"), page.evaluate("inputGrant"), page.evaluate("host.id")]:
            assert private and private not in summary
        print("PASS: metrics and sanitized export", flush=True)
        for w, h in [(1280, 780), (320, 640), (376, 710)]:
            page.set_viewport_size(dict(width=w, height=h))
            assert panel.evaluate("(p) => p.scrollWidth <= p.clientWidth && p.getBoundingClientRect().right <= innerWidth")
            if os.getenv("NESTLINK_PREVIEW"):
                page.locator("#toast").wait_for(state="hidden")
                page.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/quality-{w}.png")
        page.set_viewport_size(dict(width=1280, height=780))
        page.locator("#quality-close").click()
        if args.fallback and not args.motion:
            # Wait for the rendered H.264 acknowledgement before dropping only the data path.
            expire = args.mapped and not (args.heartbeat or args.slow)
            current = page.evaluate("""async fault => {
                await channel.writer;
                const dc = channel.dc, send = dc.send.bind(dc);
                if (fault === 'expire') return session;
                if (!fault) dc.close();
                else dc.send = data => {
                    if (data[0] !== 97) send(data);
                    else if (fault === 'slow') setTimeout(() => {
                      if (dc.readyState === 'open') send(data);
                    }, 1300);
                };
                return session;
            }""", "slow" if args.slow else "heartbeat" if args.heartbeat else "expire" if expire else None)
            if expire:
                count = mapped.count
                mapped.expire.set()
            wait_until(page, "lastFrame === 3 && !channel.direct")
            if args.slow or args.heartbeat:
                expected = "quality" if args.slow else "heartbeat"
                wait_until(page, f"channel.info.reason === '{expected}'")
                if args.heartbeat:
                    assert page.evaluate("channel.info.loss > 0 && channel.info.lastStage === 'direct'")
                print("PASS: measured fallback reason", expected, flush=True)
            assert current and page.evaluate("session") == current
        if args.motion:
            current = page.evaluate("session")
            page.evaluate("""() => {
              window.drawn = 0;
              window.repair = 0;
              window.blank = 0;
              window.relayFrames = 0;
              window.restoredFrames = 0;
              new MutationObserver(events => {
                if (!$('cover').hidden || events.some(e => e.oldValue === null)) window.blank++;
              }).observe($('cover'), {attributeFilter:['hidden'], attributeOldValue:true});
              const tell = channel.tell.bind(channel);
              channel.tell = (j, relay) => {
                if (j.kind === 'seen') {
                  window.drawn++;
                  if (!channel.direct) window.relayFrames++;
                  else if (window.relayFrames) window.restoredFrames++;
                  if (!$('cover').hidden) window.blank++;
                }
                if (j.kind === 'keyframe') window.repair++;
                return tell(j, relay);
              };
            }""")
        page.locator("#screen").press("a")
        if args.motion:
            if args.fallback:
                wait_until(page, "lastFrame >= 40 && channel.direct")
                page.evaluate("async () => { await channel.writer; channel.dc.close(); }")
                wait_until(page, "relayFrames >= 5")
                wait_until(page, "restoredFrames >= 5 && channel.direct && channel.generation >= 2")
                assert page.evaluate("session") == current
            if os.getenv("NESTLINK_PREVIEW"):
                wait_until(page, "lastFrame >= 54 && channel?.fps > 2")
                page.locator("#quality").click()
                panel.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/quality-motion.png")
                page.locator("#quality-close").click()
            last_picture = 210 if args.fallback else 96
            wait_until(page, f"lastFrame === {last_picture} && channel?.direct", 20)
            assert page.evaluate(f"drawn >= {last_picture - 10} && repair >= 1 && repair < 4 && !blank")
            print("PASS: continuous H.264, dropped reference, IDR request and recovery",
                  page.evaluate("({drawn, repair, blank, relayFrames, restoredFrames})"), flush=True)
        page.locator("#transfer").click()
        if full:
            page.set_default_timeout(180000)
        page.locator('input[type=file]').set_input_files(source)
        page.get_by_role("button", name="待接收", exact=True).click()
        assert filecmp.cmp(source, destination, shallow=False)
        page.get_by_role("button", name="接收", exact=True).click()
        with page.expect_download() as download:
            page.get_by_role("link", name="保存文件").click()
        assert filecmp.cmp(source, download.value.path(), shallow=False)
        print("PASS: byte-for-byte comparison in both directions,", source.stat().st_size, "bytes", flush=True)
        page.get_by_role("button", name="关闭", exact=True).click()
        if args.fallback and not args.motion:
            wait_until(page, "lastFrame === 4 && channel.direct && channel.generation >= 2")
            assert page.evaluate("session") == current
            if expire:
                assert mapped.count >= count + 2
                print("PASS: silent mapping expiry and new UDP ports at both peers", flush=True)
            print("PASS: direct → relay → direct with fresh ICE and the original session", flush=True)
        page.get_by_role("button", name="结束远控").click()
        out = child.communicate(timeout=12)[0]
        print(out, flush=True)
        assert child.returncode == 0 and "PASS:" in out and not errors, errors
        page.get_by_role("button", name="退出登录").click()
    except Exception:
        if args.mapped:
            print("Mappings", mapped.count, "forwarded", mapped.forwarded, "blocked", mapped.blocked,
                  page.evaluate("({incoming:inbound, outgoing:outbound, pair:channel?.info?.pairRemote})"))
        print(page.evaluate("() => ({frame:lastFrame, stage:channel?.stage, direct:channel?.direct,"
                            "reason:channel?.reason, round:channel?.generation})"), errors)
        raise
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        browser.close()
