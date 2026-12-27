#!/usr/bin/env python3
"""Prepare Caddy fragments and validate the running configuration before a change."""
import http.client
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path


def domain_ok(name):
    parts = name.split(".")
    return (len(name) <= 210 and len(parts) >= 2 and not parts[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in parts))


def fragments(name, key):
    if not domain_ok(name) or not re.fullmatch("[a-f0-9]{64}", key):
        raise ValueError("Invalid domain or gateway key")
    global_options = """on_demand_tls {
    ask http://127.0.0.1:28747/allow
}
"""
    upstream = """    reverse_proxy 127.0.0.1:28747 {
        header_up X-NestLink-Gateway %s
        header_up X-NestLink-IP {remote_host}
        transport http {
            versions 1.1
            keepalive off
        }
    }
""" % key
    sites = name + """ {
    header Strict-Transport-Security "max-age=31536000"
""" + upstream + "}\n\n*." + "tunnel." + name + """ {
    tls {
        on_demand
    }
""" + upstream + "}\n"
    return global_options, sites


def certificate_bridge(socket_path):
    """An optional loopback-only Caddy JSON server for a separate network namespace."""
    if (not re.fullmatch(r"/[a-zA-Z0-9_./-]{1,100}", socket_path)
            or set(socket_path.split("/")[1:]) & {"", ".", ".."}):
        raise ValueError("Use an absolute Unix socket path.")
    # Caddy otherwise preserves the original 28992 Host. The Unix socket
    # forwards bytes unchanged to NestLink's private listener on 28747.
    upstream = {"handler": "reverse_proxy", "upstreams": [{"dial": "unix/" + socket_path}],
                "headers": {"request": {"set": {"Host": ["127.0.0.1:28747"]}}}}
    return {"listen": ["127.0.0.1:28992"], "routes": [
        {"match": [{"method": ["GET"], "path": ["/allow"]}], "handle": [upstream], "terminal": True},
        {"handle": [{"handler": "static_response", "status_code": 403}]},
    ]}


def generate(where, name):
    key = secrets.token_hex(32)
    config = dict(database="/var/lib/nestlink/nestlink.db", web="/usr/lib/nestlink/web",
                  gateway=key, domain=name, port=28747, stunPort=28748, stunServer="")
    options, sites = fragments(name, key)
    (where / "server.json").write_text(json.dumps(config) + "\n")
    (where / "global.caddy").write_text(options)
    (where / "sites.caddy").write_text(sites)


def merge(original):
    if "/etc/nestlink/" in original or re.search(r"(?m)^\s*on_demand_tls\b", original):
        raise ValueError("Caddy already has a certificate policy. Use --external.")
    lines = original.splitlines(keepends=True)
    for i, line in enumerate(lines):
        first = line.partition("#")[0].strip()
        if first:
            if first == "{":
                lines.insert(i + 1, "    import /etc/nestlink/global.caddy\n")
            else:
                lines.insert(0, "{\n    import /etc/nestlink/global.caddy\n}\n\n")
            break
    else:
        lines.insert(0, "{\n    import /etc/nestlink/global.caddy\n}\n")
    return "".join(lines).rstrip() + "\n\nimport /etc/nestlink/sites.caddy\n"


def verify_caddy(file, name):
    result = subprocess.run(["runuser", "-u", "caddy", "--", "caddy", "adapt",
                             "--adapter", "caddyfile", "--config", str(file)],
                            capture_output=True, cwd="/etc/caddy", check=True)
    configured = json.loads(result.stdout)
    connection = http.client.HTTPConnection("127.0.0.1", 2019, timeout=5)
    connection.request("GET", "/config/")
    current = connection.getresponse()
    if current.status != 200 or json.loads(current.read()) != configured:
        raise ValueError("Caddyfile differs from the running configuration.")
    connection.close()
    if name:
        tls = configured.get("apps", {}).get("tls", {}).get("automation", {})
        if tls.get("on_demand") or '"' + name + '"' in result.stdout.decode() or ".tunnel." + name in result.stdout.decode():
            raise ValueError("Caddy already manages the domain or uses an on-demand certificate policy.")


def check_health(path):
    settings = json.loads(path.read_text())
    for _ in range(30):
        try:
            conn = http.client.HTTPConnection("127.0.0.1", settings["port"], timeout=2)
            headers = {"Host": settings["domain"], "X-NestLink-Gateway": settings["gateway"]}
            conn.request("GET", "/health", headers=headers)
            reply = conn.getresponse()
            data = json.loads(reply.read())
            if reply.status == 200 and data.get("ok") and data["version"] == Path("/usr/lib/nestlink/VERSION").read_text().strip():
                return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
        time.sleep(.25)
    raise ValueError("NestLink did not pass its health check.")


def main():
    op, *args = sys.argv[1:]
    if op == "generate":
        generate(Path(args[0]), args[1])
    elif op == "permit" and len(args) == 1:
        print(json.dumps(certificate_bridge(args[0]), indent=2))
    elif op == "check-live":
        verify_caddy(Path(args[0]), args[1] if len(args) > 1 else "")
    elif op == "merge":
        Path(args[1]).write_text(merge(Path(args[0]).read_text()))
    elif op == "health":
        check_health(Path(args[0]))
    else:
        raise ValueError("Unknown operation")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, http.client.HTTPException) as e:
        sys.exit("NestLink: " + str(e))
