"""Local native/WebCrypto interoperability. No capture or injection of OS input."""
import argparse
import filecmp
import os
import subprocess
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

HOST = "console.example.test"
PORT = os.getenv("NESTLINK_TEST_HTTPS", "19242")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("exe")
parser.add_argument("--full-size", action="store_true", help="transfer 128 MiB in each direction")
parser.add_argument("--fallback", action="store_true", help="close the active WebRTC path before input")
args = parser.parse_args()
full = args.full_size
env = {**os.environ, "NESTLINK_SYNTHETIC_HOST": "1", "NESTLINK_TEST_FULL_FILE": "1" if full else "0"}
with tempfile.TemporaryDirectory(prefix="nestlink-") as folder, sync_playwright() as p:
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
        args=["--host-resolver-rules=MAP " + HOST + " 127.0.0.1:" + PORT, "--no-proxy-server"])
    page = browser.new_page(ignore_https_errors=True)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(14000)
    page.goto("https://" + HOST + "/")
    page.locator("[name=user]").fill("admin")
    page.locator("[name=password]").fill(env["NESTLINK_TEST_PASSWORD"])
    page.get_by_role("button", name="登录", exact=True).click()
    page.locator("#workspace").wait_for()
    child = subprocess.Popen([args.exe], env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "READY"
        row = page.locator(".row:not(.off)").filter(has_text="Native-Synthetic").first
        row.get_by_role("button", name="连接", exact=True).click()
        page.get_by_text("1280 × 720").wait_for()
        page.get_by_text("可操作 · 直连").wait_for()
        page.wait_for_function("lastFrame === 2 && channel?.direct")
        if args.fallback:
            # Wait for the JPEG acknowledgement before dropping only the data path.
            current = page.evaluate("async () => { await channel.writer; channel.dc.close(); return session; }")
            page.get_by_text("可操作 · 中继").wait_for()
            assert current and page.evaluate("session") == current
        page.locator("#screen").press("a")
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
        if args.fallback:
            assert page.evaluate("session") == current and page.evaluate("!channel.direct")
            print("PASS: direct path closed, same session kept input and transfer via relay", flush=True)
        page.get_by_role("button", name="结束远控").click()
        out = child.communicate(timeout=12)[0]
        print(out, flush=True)
        assert child.returncode == 0 and "PASS:" in out and not errors, errors
        page.get_by_role("button", name="退出登录").click()
    except Exception:
        print(page.locator("body").inner_text(), errors)
        raise
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        browser.close()
