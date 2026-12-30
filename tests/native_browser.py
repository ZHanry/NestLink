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
parser.add_argument("--slow-idr", action="store_true", help="pace a large HEVC IDR and transfers over mapped UDP")
parser.add_argument("--files-only", action="store_true", help="file session, no video capability or input")
parser.add_argument("--full-size", action="store_true", help="transfer 128 MiB in each direction")
parser.add_argument("--interrupt", action="store_true", help="close the active WebRTC path before input")
parser.add_argument("--heartbeat", action="store_true", help="drop direct heartbeat echoes on an open path")
parser.add_argument("--slow", action="store_true", help="delay direct heartbeat echoes by 4.5 s")
parser.add_argument("--restore", action="store_true", help="allow UDP after the first failed ICE round")
parser.add_argument("--multipath", action="store_true", help="race local hardware with the system path")
parser.add_argument("--late-offer", action="store_true", help="fail the first path before accepting the next")
parser.add_argument("--pinned", action="store_true", help="use only one explicitly allowed physical interface")
parser.add_argument("--blocked", action="store_true", help="force an empty browser UDP candidate set")
parser.add_argument("--late", action="store_true", help="delay trickled candidates past four seconds")
parser.add_argument("--motion", action="store_true", help="drop a delta in a continuous H.265 sequence")
parser.add_argument("--mapped", action="store_true", help="exchange only mapped, translated loopback UDP candidates")
parser.add_argument("--third-round", action="store_true", help="with --mapped, allow UDP only for the final attempt")
parser.add_argument("--missing-go", action="store_true", help="like --third-round, but drop the host's 'go'")
args = parser.parse_args()
if args.slow_idr:
    assert not (args.motion or args.full_size or args.interrupt or args.heartbeat)
    args.mapped = True
assert sum([args.slow, args.heartbeat, args.interrupt]) <= 1
args.interrupt = args.interrupt or args.heartbeat
args.third_round = args.third_round or args.missing_go
full = args.full_size
no_direct = args.blocked
assert not (no_direct and args.interrupt)
assert not (args.motion and (no_direct or args.heartbeat or args.slow))
assert not args.late_offer or args.multipath
assert not (args.multipath and args.pinned)
assert not (args.restore and (no_direct or args.late))
assert not (args.mapped and (args.multipath or args.pinned))
assert not args.third_round or (args.mapped and not (
    no_direct or args.restore or args.interrupt or args.slow or args.late))
env = {**os.environ, "NESTLINK_SYNTHETIC_HOST": "1", "NESTLINK_TEST_FULL_FILE": "1" if full else "0",
       "NESTLINK_TEST_FILES_ONLY": "1" if args.files_only else "0",
       "NESTLINK_TEST_MULTIPATH": "1" if args.multipath else "0",
       "NESTLINK_TEST_PINNED": "1" if args.pinned else "0",
       "NESTLINK_TEST_SLOW_IDR": "1" if args.slow_idr else "0",
       "NESTLINK_TEST_MOTION": "1" if args.motion else "0",
       "NESTLINK_TEST_SWITCHING": "1" if args.motion and args.interrupt else "0",
       "NESTLINK_TEST_BLOCKED": "1" if no_direct else "0"}

def wait_until(page, expression, seconds=15):
    # Poll outside the document. No unsafe-eval or CSP bypass on the test console.
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if page.evaluate(expression):
            return
        page.wait_for_timeout(80)
    raise AssertionError(expression)

def saved_report(page, text):
    page.locator("#failure-export").click()
    box = page.locator("#modal")
    with page.expect_download() as saved:
        box.get_by_role("button", name="保存文件").click()
    report = saved.value.path().read_text(encoding="utf-8-sig")
    assert text in report and " ms  " in report and "协商轮次" in report, report
    assert not any(item in report for item in ("Native-Synthetic", "127.0.0.1", "candidate:",
                                              "roundtrip.bin", "fixture.bin", env["NESTLINK_TEST_PASSWORD"]))
    box.get_by_role("button", name="关闭").click()
    print("PASS: redacted log download after closing session", flush=True)


def send_without_path(page):
    # Must be dropped, not queued. The host also fails on a file block without a transfer.
    page.locator("#screen").press("a")
    assert page.evaluate("""() => {
      const queue = channel.writer;
      channel.tell({kind:'key', key:65});
      channel.send(utf.encode('B' + 'x'.repeat(4096)));
      return !channel.direct && channel.writer === queue;
    }""")

def check_final_go(page, synced):
    # One 'go', only in the final round and after the host's mapped candidate.
    # `aligned` is each side's own scheduling: the host's stays true if 'go' is lost.
    assert page.evaluate("""synced => {
      const [go] = goEvents, [hold] = holdEvents;
      return goEvents.length === 1 && go.g === 3 && go.held > 0 && go.afterStale === go.held &&
        holdEvents.length === 1 && hold.g === 3 && hold.held > 0 && hold.synced === synced &&
        (synced || hold.ms > 2400) && channel.attempt === 3 && channel.info.attempt === 3 &&
        channel.info.paths[0].aligned === true && channel.pathStats()[0].aligned === synced;
    }""", synced), page.evaluate("""({goEvents, holdEvents, attempt:channel.attempt,
        host:channel.info.paths?.map(p => p.aligned), browser:channel.pathStats().map(p => p.aligned)})""")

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
    if (args.blocked or args.restore) and not args.mapped:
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
    page.evaluate("""() => {
        window.signals = window.business = window.checking = 0;
        const receive = SecureChannel.prototype.receive;
        SecureChannel.prototype.receive = function(packet, direct) {
          if (!direct) {
            ++checking;
            const iv = concat(new Uint8Array(4), packet.subarray(0, 8));
            crypto.subtle.decrypt({name:'AES-GCM', iv}, this.rx, packet.subarray(8))
              .then(data => {
                const text = decode.decode(data);
                if (text.startsWith('S') && ['ready','offer','answer','candidate','status','paths',
                  'retry','pause','failed','go'].includes(JSON.parse(text.slice(1)).op))
                  signals += packet.byteLength;
                else business += packet.byteLength;
              }).catch(() => business += packet.byteLength).finally(() => --checking);
          }
          return receive.call(this, packet, direct);
        };
    }""")
    if args.mapped:
        from mapped import translated_ports
        mapped = cleanup.enter_context(translated_ports(bytes_per_second=135000 if args.slow_idr else 0))
        if args.blocked or args.restore or args.third_round:
            mapped.block_peers.set()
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
        page.evaluate("""dropGo => {
          window.goEvents = [];
          window.holdEvents = [];
          const negotiate = SecureChannel.prototype.negotiate;
          SecureChannel.prototype.negotiate = function(event) {
            if (event?.op === 'go') {
              // Replay it first as the previous round's 'go', which must release nothing.
              const count = () => this.routes.get(event.k)?.held?.length || 0;
              const held = count();
              negotiate.call(this, {...event, g: event.g - 1});
              goEvents.push({g: event.g, held, afterStale: count()});
              if (dropGo) return;
            }
            negotiate.call(this, event);
          };
          const release = DirectRoute.prototype.release;
          DirectRoute.prototype.release = function(synced) {
            if (this.held) holdEvents.push({g: this.owner.generation, synced, held: this.held.length,
              ms: Math.round(performance.now() - this.owner.started)});
            release.call(this, synced);
          };
        }""", args.missing_go)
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
        if args.files_only:
            page.evaluate("""() => {
              window.VideoDecoder = undefined;
              canDecodeVideo = () => { throw Error("unexpected video check"); };
            }""")
            row.get_by_role("button", name="文件传输", exact=True).click()
            if no_direct:
                wait_until(page, "channel?.stage === 'failed'", 84)
                assert page.evaluate("""filesOnly && !filesReady && !exchange && !inputGrant &&
                    channel.generation === 3 && !channel.direct && !$('file-report').hidden &&
                    !$('file-retry').hidden && $('file-state').textContent.includes('重试直连') &&
                    !$('file-state').textContent.includes('连接质量')""")
                page.locator("#file-close").click()
                out = child.communicate(timeout=12)[0]
                assert child.returncode == 0 and "application bytes via WSS 0" in out and not errors, (out, errors)
                saved_report(page, "直连失败")
                print("PASS: file-only exposes retry and diagnostic actions on blocked UDP;", out, flush=True)
                raise SystemExit(0)
            wait_until(page, "filesReady && channel?.direct", 45)
            assert page.evaluate("""filesOnly && !firstFrame && !lastFrame && !inputGrant &&
                !control && $('viewer').hidden && !$('file-session').hidden && !exchange &&
                !offerTransfer('text', new Blob(['no']), 'text')""")
            for width in [320, 376, 1152]:
                page.set_viewport_size({"width": width, "height": 640})
                assert page.evaluate("""$('file-session').scrollWidth <= innerWidth &&
                    $('file-pick').getBoundingClientRect().right <= innerWidth""")
                if os.getenv("NESTLINK_PREVIEW"):
                    page.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/file-session-{width}.png")
            if full:
                page.set_default_timeout(180000)  # same transfer budget as the desktop viewer
            with page.expect_file_chooser() as dialog:
                page.locator("#file-pick").click()
            dialog.value.set_files(source)
            page.locator("#file-accept").wait_for()
            assert filecmp.cmp(source, destination, shallow=False)
            assert page.evaluate("exchange.incoming && !exchange.accepted && !exchange.confirmed")
            page.locator("#file-accept").click()
            with page.expect_download() as download:
                page.get_by_role("link", name="保存文件").click()
            assert filecmp.cmp(source, download.value.path(), shallow=False)
            page.get_by_role("button", name="关闭", exact=True).click()
            wait_until(page, "checking === 0 && signals > 0")
            assert page.evaluate("business === 0 && !firstFrame && !inputGrant && !downloadUrl")
            page.locator("#file-close").click()
            out = child.communicate(timeout=12)[0]
            assert child.returncode == 0 and "PASS: file-only" in out and not errors, (out, errors)
            assert page.evaluate("!filesOnly && !filesReady && !exchange && !session && !pickedFor")
            saved_report(page, "文件会话已就绪")
            print("PASS: file round trip without video support, explicit receipt,",
                  source.stat().st_size, "bytes;", out, flush=True)
            raise SystemExit(0)
        row.get_by_role("button", name="连接", exact=True).click()
        if no_direct:
            wait_until(page, "channel?.stage === 'failed'", 84)
            assert page.evaluate("""channel.generation === 3 && lastFrame === 0 && !channel.direct &&
                !channel.routes.size && !inputGrant && !exchange && $('transfer').disabled && !$('cover').hidden""")
            send_without_path(page)
            page.locator("#quality").click()
            assert "直连失败" in page.locator("#quality-path").inner_text()
            if args.mapped:
                wait_until(page, "channel.info.stage === 'failed'")
                if not args.late:  # those candidates arrive after the hold, so no 'go' is due
                    check_final_go(page, True)
                assert page.evaluate("""channel.info.stun === 'mapped' && channel.lastPath.local.has('srflx')
                    && channel.info.paths[0].added && channel.lastPath.added && channel.lastPath.checks > 0
                    && channel.lastPath.responses === 0""")
                assert page.evaluate("""channel.info.paths.every(p => p.checks > 0 && p.responses === 0 &&
                    p.requests === 0 && !p.nominated && !p.open && p.local4 && p.remote4 &&
                    p.toMapped > 0 && p.sent === p.checks && p.datagrams === 0 && p.socketMatch === 1)""")
                assert mapped.count >= 6 and mapped.blocked > 0 and not mapped.forwarded
                assert "已获映射 / 已获映射" in page.locator("#quality-details").text_content()
                assert "未收到 UDP 回应" in page.locator("#cover").text_content()
                page.locator("#quality-copy").click()
                summary = page.evaluate("window.copied")
                assert "检查尝试/收到请求/收到响应" in summary and "被控端上次路径 1" in summary
                assert "系统接受/发往映射" in summary and "本地端口一致" in summary
                assert "127.0.0.1" not in summary and "candidate:" not in summary
                print("PASS: STUN worked on both sides, native checks and browser checks had no peer replies", flush=True)
            page.locator("#quality-close").click()
            wait_until(page, "checking === 0 && signals > 0")
            assert page.evaluate("business === 0 && !firstFrame && !inputGrant")
            page.get_by_role("button", name="结束远控").click()
            out = child.communicate(timeout=12)[0]
            assert child.returncode == 0 and "application bytes via WSS 0" in out and not errors, (out, errors)
            saved_report(page, "直连失败")
            print("PASS: three bounded rounds, no frame, no grant, no transfer;", out, flush=True)
            raise SystemExit(0)
        else:
            if args.restore:
                wait_until(page, "channel?.stage === 'retry' && channel.info.stage === 'retry'", 20)
                assert page.evaluate("lastFrame === 0 && !channel.direct && !!channel.info.reason")
                current = page.evaluate("session")
                if args.mapped:
                    assert mapped.blocked > 0 and not mapped.forwarded
                    assert page.evaluate("channel.info.stun === 'mapped' && channel.lastPath.local.has('srflx')")
                    mapped.block_peers.clear()  # let the scheduled second round recover
                else:
                    page.evaluate("() => { window.RTCPeerConnection = window.allowedPC; }")
                    page.locator("#quality").click()
                    page.locator("#quality-retry").click()
                    page.locator("#quality-close").click()
                wait_until(page, "channel.direct && channel.generation >= 2")
                assert page.evaluate("session") == current
                print("PASS: UDP restored,", "automatic" if args.mapped else "manual",
                      "ICE restart without a new session", flush=True)
            if args.third_round:
                for n in (1, 2):
                    wait_until(page, "channel?.stage === 'retry' && channel.info.stage === 'retry' && "
                               f"channel.info.round === {n}", 30)
                    assert page.evaluate("""lastFrame === 0 && !channel.direct && !firstFrame && !inputGrant &&
                        !goEvents.length && !holdEvents.length""")
                    send_without_path(page)
                assert mapped.blocked > 0 and not mapped.forwarded
                mapped.block_peers.clear()  # within the 5 s pause before the final attempt
                wait_until(page, "channel.generation === 3 && channel.direct && channel.info.direct", 20)
                check_final_go(page, not args.missing_go)
                assert page.evaluate("""async () => {
                  const rows = [...(await channel.pc.getStats()).values()];
                  const transport = rows.find(s => s.type === 'transport' && s.selectedCandidatePairId);
                  const pair = rows.find(s => s.id === transport?.selectedCandidatePairId);
                  return pair?.nominated === true && pair.state === 'succeeded' &&
                    channel.info.paths.some(p => p.selected && p.nominated && p.open);
                }""")
                print("PASS: final attempt nominated a pair,", "hold expired without 'go'" if args.missing_go
                      else "released by its own 'go'", flush=True)
            if args.late:
                page.wait_for_timeout(4100)
                assert page.evaluate("lastFrame === 0 && !channel.direct")
            wait_until(page, "lastFrame === 2 && channel?.direct && channel.info.direct", 28 if args.slow_idr else 15)
            if args.slow_idr:
                assert page.evaluate("channel.generation === 1 && channel.active.receipts > 0")
                print("PASS: slow HEVC IDR preserved the initial browser connection", flush=True)
            assert page.evaluate("""channel.active.received > 0 && channel.active.generated > 0 &&
                !!channel.active.pairLocal && !!channel.active.pairRemote &&
                !!channel.info.pairLocal && !!channel.info.pairRemote && firstFrame && !!inputGrant""")
            if args.mapped:
                assert page.evaluate("'srflx' === channel.info.pairRemote && channel.info.stun === 'mapped' && !channel.info.lan")
                assert page.evaluate("""channel.info.family === 4 && channel.info.paths.some(p =>
                    p.selected && p.checks > 0 && p.requests > 0 && p.responses > 0 && p.succeeded > 0)""")
                assert mapped.forwarded > 0 and mapped.blocked > 0
                print("PASS: bidirectional ICE checks through translated loopback UDP ports", flush=True)
            if args.late_offer:
                assert page.evaluate("window.firstFailed && channel.generation === 1 && channel.active.k !== 0")
                print("PASS: later offer won after failure of the first path in the same round", flush=True)
            if args.pinned:
                assert page.evaluate("""channel.info.paths.length >= 1 && channel.info.paths.length <= 2 &&
                  channel.info.paths.every(p => ['wifi','ethernet'].includes(p.interface) && [4,6].includes(p.family)) &&
                  channel.info.paths.some(p => p.selected && p.bound)""")
            if args.multipath:
                assert page.evaluate("""channel.info.paths.length >= 2 && channel.info.paths.some(p => p.bound)
                  && channel.info.paths.some(p => !p.bound) && channel.info.paths.filter(p => p.selected).length === 1""")
            print("Selected path", page.evaluate("channel.info.interface"), "LAN", page.evaluate("channel.info.lan"))
            print("PASS: trickled ICE, two selected pairs and direct-only H.265", flush=True)
        page.locator("#quality").click()
        panel = page.locator("#quality-panel")
        panel.wait_for()
        panel.locator("summary").click()
        assert "心跳丢失率" in panel.inner_text() and "STUN 探测" in panel.inner_text()
        assert "直连" in panel.locator("#quality-path").inner_text()
        assert "被控端映射耗时" in panel.inner_text()
        assert "候选" in panel.inner_text()
        page.locator("#quality-copy").click()
        summary = page.evaluate("window.copied")
        assert "NestLink " in summary and "H.265" in summary and "WebCodecs" in summary
        assert "检查尝试/收到请求/收到响应" in summary and "被控端路径 " in summary and "控制端路径 " in summary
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
        if (args.interrupt or args.slow) and not args.motion:
            old_grant = page.evaluate("inputGrant")
            # Wait for the rendered H.265 acknowledgement before dropping only the data path.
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
                    }, 4500);
                };
                return session;
            }""", "slow" if args.slow else "heartbeat" if args.heartbeat else "expire" if expire else None)
            if expire:
                count = mapped.count
                mapped.expire.set()
            if args.slow:
                wait_until(page, "channel.info.rtt >= 4400", 10)
                assert page.evaluate("channel.direct && channel.generation === 1")
                print("PASS: high RTT alone does not discard a healthy path", flush=True)
            else:
                wait_until(page, "lastFrame === 0 && !channel.direct && !inputGrant && !firstFrame")
                assert page.locator("#transfer").is_disabled()
                assert page.evaluate("""() => {
                  const {metrics, details, extra} = connectionQuality(channel);
                  return metrics.every(([, value]) => value === '—') &&
                    details.some(([k, v]) => k === '选中候选对' && v === '未选中') &&
                    details.some(([k, v]) => k === '屏幕采集' && v === '—') &&
                    extra.some(([k, v]) => k.startsWith('控制端上次路径') && v.includes('曾选用')) &&
                    !extra.some(([, v]) => v.includes('已选用'));
                }""")
                if args.heartbeat:
                    wait_until(page, "channel.info.reason === 'heartbeat'")
                    assert page.evaluate("channel.info.loss > 0 && channel.info.lastStage === 'direct'")
                wait_until(page, "lastFrame === 4 && channel.direct && channel.generation >= 2 && !!inputGrant", 25)
                assert page.evaluate("inputGrant") != old_grant
                if args.heartbeat:
                    assert page.evaluate("""() => {
                      const {details} = connectionQuality(channel);
                      return details.some(([k, v]) => k === '上次直连中断' && v === '心跳超时') &&
                        details.some(([k, v]) => k === '最近失败' && v === '无');
                    }""")
                    print("PASS: direct interruption retained separately after recovery", flush=True)
            assert current and page.evaluate("session") == current
        if args.motion:
            current = page.evaluate("session")
            page.evaluate("""() => {
              window.drawn = 0;
              window.repair = 0;
              window.blank = 0;
              window.strayFrames = 0;
              window.restoredFrames = 0;
              new MutationObserver(events => {
                if (channel?.direct && firstFrame && !$('cover').hidden) window.blank++;
              }).observe($('cover'), {attributeFilter:['hidden'], attributeOldValue:true});
              const tell = channel.tell.bind(channel);
              channel.tell = j => {
                if (j.kind === 'seen') {
                  window.drawn++;
                  if (!channel.direct) window.strayFrames++;
                  else if (channel.generation > 1) window.restoredFrames++;
                  if (!$('cover').hidden) window.blank++;
                }
                if (j.kind === 'keyframe') window.repair++;
                return tell(j);
              };
            }""")
        if args.slow_idr:
            # A burst of messages just below the fragment size queues a ping
            # or its reply for over six seconds in each direction in turn.
            page.evaluate("""async () => {
              const consume = channel.consume;
              window.burst = 0;
              channel.consume = data => {
                if (data.length === 15000 && data[0] === 84) { burst++; return; }
                return consume(data);
              };
              for (let i = 0; i < 64; ++i) channel.send(new Uint8Array(15000).fill(84));
              await channel.writer;
            }""")
            wait_until(page, "burst === 64 || !channel?.direct || channel.generation !== 1", 28)
            assert page.evaluate("burst === 64 && channel.direct && channel.generation === 1")
            print("PASS: short messages queued ahead of heartbeats in both directions", flush=True)
            page.evaluate("""async () => {
              for (let i = 0; i < 64; ++i) channel.send(new Uint8Array(15000).fill(84));
              await channel.writer;
            }""")
            wait_until(page, "burst === 192 || !channel?.direct || channel.generation !== 1", 32)
            assert page.evaluate("burst === 192 && channel.direct && channel.generation === 1")
            print("PASS: shorter upload finished while a slow download kept draining", flush=True)
        page.locator("#screen").press("a")
        if args.motion:
            if args.interrupt:
                wait_until(page, "lastFrame >= 40 && channel.direct")
                page.evaluate("async () => { await channel.writer; channel.dc.close(); }")
                wait_until(page, "!channel.direct && !firstFrame && !inputGrant")
                wait_until(page, "restoredFrames >= 5 && channel.direct && channel.generation >= 2")
                assert page.evaluate("session") == current
            if os.getenv("NESTLINK_PREVIEW"):
                wait_until(page, "lastFrame >= 54 && channel?.fps > 2")
                page.locator("#quality").click()
                page.set_viewport_size(dict(width=1340, height=1024))
                assert panel.evaluate("(p) => p.scrollHeight <= p.clientHeight")
                panel.screenshot(path=f"{os.environ['NESTLINK_PREVIEW']}/quality-motion.png")
                page.locator("#quality-close").click()
            last_picture = 210 if args.interrupt else 96
            wait_until(page, f"lastFrame === {last_picture} && channel?.direct", 20)
            assert page.evaluate(f"drawn >= {last_picture - 10} && repair >= 1 && repair < 4 && !blank && !strayFrames")
            print("PASS: continuous H.265, dropped reference, IDR request and recovery",
                  page.evaluate("({drawn, repair, blank, strayFrames, restoredFrames})"), flush=True)
        page.locator("#transfer").click()
        if full or args.slow_idr:
            page.set_default_timeout(180000)
        page.locator('#modal input[type=file]').set_input_files(source)
        page.get_by_role("button", name="待接收", exact=True).click()
        assert filecmp.cmp(source, destination, shallow=False)
        page.get_by_role("button", name="接收", exact=True).click()
        with page.expect_download() as download:
            page.get_by_role("link", name="保存文件").click()
        assert filecmp.cmp(source, download.value.path(), shallow=False)
        print("PASS: byte-for-byte comparison in both directions,", source.stat().st_size, "bytes", flush=True)
        page.get_by_role("button", name="关闭", exact=True).click()
        if args.interrupt and not args.motion:
            wait_until(page, "lastFrame === 4 && channel.direct && channel.generation >= 2")
            assert page.evaluate("session") == current
            if expire:
                assert mapped.count >= count + 2
                print("PASS: silent mapping expiry and new UDP ports at both peers", flush=True)
            print("PASS: pause and direct recovery with fresh ICE and input grant", flush=True)
        wait_until(page, "checking === 0 && signals > 0")
        assert page.evaluate("business === 0")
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
