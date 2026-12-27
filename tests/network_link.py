"""Populate a disposable loopback gateway for the two-user native mesh test."""
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.parse import urlsplit

url = urlsplit(os.environ["NESTLINK_TEST_URL"])
assert url.scheme == "http" and url.hostname == "127.0.0.1"
version = (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()


def request(path, data, token=""):
    client = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    client.request("POST", path, json.dumps(data), headers)
    response = client.getresponse()
    body = json.load(response)
    client.close()
    assert response.status == 200, body.get("error")
    return body


if __name__ == "__main__":
    password = os.environ["NESTLINK_TEST_PASSWORD"]
    guest = "guest-" + secrets.token_hex(6)
    credential = secrets.token_hex(24)
    session = request("/api/v1/login", dict(user="admin", password=password, name="Fixture", version=version, web=True, publicKey="04" + secrets.token_hex(64)))
    request("/api/v1/users", dict(password=password, user=guest, newPassword=credential), session["token"])
    subprocess.run([sys.argv[1]], env={**os.environ, "NESTLINK_GUEST": guest,
                   "NESTLINK_GUEST_PASSWORD": credential}, timeout=55, check=True)
