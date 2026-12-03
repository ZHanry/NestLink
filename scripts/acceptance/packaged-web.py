"""Exercise the installed server and production Web files together on a hosted Linux runner."""
import argparse
import contextlib
import hashlib
import json
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4


def run(*command):
    subprocess.run(command, check=True, timeout=45)


@contextlib.contextmanager
def local_server(binary, init):
    with tempfile.TemporaryDirectory(prefix="nestlink-web-service-") as parent:
        directory = Path(parent) / "deployment"
        run(binary, "init", "--directory", directory, *init)
        process = subprocess.Popen([binary, "control", "--config", directory / "server.toml"])
        try:
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@contextlib.contextmanager
def image_server(image, init):
    # A named volume survives the explicit initialization and a fresh default-CMD launch.
    name = "nestlink-web-" + uuid4().hex
    docker = ["sudo", "docker"]
    run(*docker, "volume", "create", name)
    mount = ["--mount", f"type=volume,source={name},target=/data,volume-nocopy"]
    try:
        run(*docker, "run", "--rm", *mount, "--user", "0", "--entrypoint", "/bin/sh",
            image, "-ec", "chown 65532:65532 /data && chmod 0700 /data")
        run(*docker, "run", "--rm", *mount, image, "init", "--directory", "/data/deployment", *init)
        run(*docker, "run", "--detach", "--name", name, "--network", "host", *mount, image)
        try:
            yield
        except BaseException:
            run(*docker, "logs", name)
            raise
        finally:
            run(*docker, "rm", "--force", name)
    finally:
        run(*docker, "volume", "rm", name)


def verify(origin, site):
    deadline = time.monotonic() + 20
    while True:
        try:
            with urllib.request.urlopen(origin + "/api/v3/health", timeout=2) as response:
                health = json.load(response)
            break
        except (OSError, urllib.error.URLError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)
    if not health.get("deployment_id"):
        raise ValueError("Missing control health identity on the Web origin")
    files = {}
    media = {".wasm": {"application/wasm"}, ".js": {"text/javascript", "application/javascript"},
             ".css": {"text/css"}, ".html": {"text/html"}}
    for path in sorted(site.rglob("*")):
        if not path.is_file():
            continue
        name = path.relative_to(site).as_posix()
        with urllib.request.urlopen(origin + ("/" if name == "index.html" else "/" + name), timeout=10) as response:
            contents = response.read()
            if contents != path.read_bytes():
                raise ValueError("Packaged server returned different Web bytes for " + name)
            if path.suffix in media and response.headers.get_content_type() not in media[path.suffix]:
                raise ValueError("Incorrect Web content type for " + name)
            if name == "index.html" and "'wasm-unsafe-eval'" not in response.headers.get("Content-Security-Policy", ""):
                raise ValueError("Missing Web entry content security policy")
            files[name] = hashlib.sha256(contents).hexdigest()
    if not {"index.html", "bootstrap.js"} <= files.keys() or not all(
            any(name.endswith(suffix) for name in files) for suffix in (".wasm", ".js", ".css")):
        raise ValueError("Incomplete production Web distribution")
    return files


def main():
    parser = argparse.ArgumentParser()
    product = parser.add_mutually_exclusive_group(required=True)
    product.add_argument("--server", type=Path)
    product.add_argument("--image")
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        listen = "127.0.0.1:" + str(port.getsockname()[1])
    origin = "http://" + listen
    init = ["--management-origin", origin, "--listen", listen, "--allow-loopback-http"]
    server = local_server(args.server, init) if args.server else image_server(args.image, init)
    with server:
        files = verify(origin, args.site)
    result = json.dumps({"status": "passed", "health": True, "files_sha256": files}, sort_keys=True)
    if args.output:
        args.output.write_text(result + "\n", encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
