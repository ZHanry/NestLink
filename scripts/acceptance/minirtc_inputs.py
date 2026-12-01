"""Bind the hosted SDK/browser test to the exact Web and MiniRTC producer checkouts."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def binding(site):
    files = sorted(p for p in site.rglob("*") if p.is_file())
    if not (site / "index.html").is_file() or not any(p.suffix == ".wasm" for p in files):
        raise ValueError("Production Web site is incomplete")
    return {p.relative_to(site).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def api(resource):
    repository = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repository}/actions/{resource}"], timeout=60))


def producer(workflow, requested, job, names):
    lookup = os.environ["LOOKUP_SHA"]
    if not re.fullmatch("[a-f0-9]{40}", lookup) or (requested and not requested.isdecimal()):
        raise ValueError("Invalid producer revision or run ID")
    deadline = time.monotonic() + 55 * 60
    while time.monotonic() < deadline:
        runs = [api("runs/" + requested)] if requested else api(
            f"workflows/{workflow}/runs?head_sha={lookup}&per_page=50")["workflow_runs"]
        eligible = [r for r in runs if r["path"].split("@")[0] == ".github/workflows/" + workflow
                    and r["head_sha"] == lookup and r["head_repository"]["full_name"] == os.environ["LOOKUP_REPOSITORY"]
                    and (os.environ["GITHUB_EVENT_NAME"] != "pull_request" or r["event"] == "pull_request")]
        if requested and not eligible:
            raise ValueError(f"{workflow} producer belongs to a different repository, checkout or workflow")
        for run in eligible:
            run_id = str(run["id"])
            steps = [j for j in api(f"runs/{run_id}/attempts/{run['run_attempt']}/jobs?per_page=100")["jobs"] if j["name"] == job]
            if not steps or steps[0].get("conclusion") != "success":
                continue
            artifacts = {a["name"] for a in api(f"runs/{run_id}/artifacts?per_page=100")["artifacts"] if not a["expired"]}
            if set(names) <= artifacts:
                return run_id
        if eligible and all(r["status"] == "completed" for r in eligible):
            raise RuntimeError(f"{workflow} has no successful {job} with the required artifacts at {lookup}")
        time.sleep(20)
    raise TimeoutError(f"Timed out waiting for {workflow} at {lookup}")


command, *args = sys.argv[1:]
source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
if command == "record":
    Path(args[1]).write_text(json.dumps({"source_revision": source, "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "files": binding(Path(args[0]))}) + "\n", encoding="utf-8")
elif command == "select":
    dll = producer("minirtc-windows.yml", os.environ.get("DLL_RUN") or os.environ["GITHUB_RUN_ID"],
                   "build", ["nestlink-minirtc-windows-x64"])
    web = producer("web-build.yml", os.environ.get("WEB_RUN"), "release-site",
                   ["nestlink-web-dist", "nestlink-web-dist-binding"])
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"dll_run={dll}\nweb_run={web}\n")
elif command == "verify":
    site, receipt = Path(args[0]), json.loads(Path(args[1]).read_bytes())
    if receipt["source_revision"] != source or receipt["run_id"] != os.environ["WEB_RUN"] or receipt["files"] != binding(site):
        raise ValueError("Production Web bytes do not match the exact checkout and producer")
    dll = json.loads(Path(args[2]).read_bytes())
    if dll["source_revision"] != source or dll["run_id"] != os.environ["DLL_RUN"]:
        raise ValueError("MiniRTC DLL producer does not match the exact checkout")
else:
    raise ValueError("Unknown product input operation")
