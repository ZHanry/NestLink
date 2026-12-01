"""Exercise the exported DLL with two native endpoints and a browser host offer."""
import ctypes as c
import hashlib
import json
from pathlib import Path
import secrets
import sys
import time

dll = c.CDLL(str(Path(sys.argv[1]).resolve(strict=True)))


class Meta(c.Structure):
    _fields_ = [
        ("kind", c.c_uint32), ("width", c.c_uint32), ("height", c.c_uint32),
        ("bytes", c.c_uint32), ("source", c.c_char * 64),
    ]


def export(name, result, *args):
    fn = getattr(dll, "nl_rtc_" + name)
    fn.argtypes, fn.restype = list(args), result
    return fn


handle, buf, size = c.c_void_p, c.c_void_p, c.c_size_t
assert export("abi", c.c_uint32)() == 1
create = export("open", handle, buf, size)
start = export("start", c.c_int, handle)
remote = export("remote", c.c_int, handle, buf, size)
poll = export("poll", c.c_int, handle, c.POINTER(Meta), buf, size)
send = export("send", c.c_int, handle, c.c_char_p, buf, size)
close = export("close", None, handle)


def make(local, other, endpoint, offerer, *, video=None, prefer_av1=False):
    config = dict(local_id=local, remote_id=other, session_id="12345678",
                  endpoint=endpoint, offerer=offerer, fps=30, turn_mode=0, prefer_av1=prefer_av1,
                  send_video=(endpoint == "browser") if video is None else video, send_audio=False,
                  receive_video=False, receive_audio=False,
                  channels=["nestlink-control-v1", "nestlink-file-read-v1"],
                  ice=dict(version=1, id="1234", expires_at=int(time.time()) + 600, servers=[]))
    blob = json.dumps(config).encode()
    result = create(blob, len(blob))
    assert result and start(result) == 0, "could not open the native engine"
    return result


def take(peer):
    event = Meta()
    status = poll(peer, c.byref(event), None, 0)
    if not status:
        return None
    assert status == 2 and event.bytes <= 32 * 1024 * 1024
    output = c.create_string_buffer(event.bytes)
    assert poll(peer, c.byref(event), output, event.bytes) == 1
    return event.kind, event.source, output.raw


def signal(to, raw):
    item = json.loads(raw)
    typ = item["type"]
    if typ in ("offer", "answer"):
        field = "a=fingerprint:sha-256 "
        fps = {s[len(field):] for s in item["sdp"].splitlines() if s.startswith(field)}
        assert len(fps) == 1
        value = dict(type=typ, sdp=item["sdp"], fingerprint=fps.pop())
    elif typ in ("new_candidate", "new_candidate_mid"):
        value = dict(type="candidate", candidate=item.get("candidate", item.get("sdp", "")),
                     mid=item.get("mid", ""), ufrag=item.get("ufrag", ""))
    else:
        return
    encoded = json.dumps(value).encode()
    assert remote(to, encoded, len(encoded)) == 0


def lock_pair(peer, observation):
    if observation.get("relay") is not False:
        raise ValueError("Expected an owned direct ICE pair")
    encoded = json.dumps({"type": "authorize_pair", "local": observation["local"],
                          "remote": observation["remote"]}).encode()
    if remote(peer, encoded, len(encoded)) != 0:
        raise ValueError("DLL could not bind the selected ICE pair")


def exercise():
    peers = []
    try:
        browser = make("host", "controller", "browser", True)
        peers.append(browser)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            event = take(browser)
            if event and event[0] == 1:
                offer = json.loads(event[2])
                if offer["type"] == "offer":
                    assert "H264/90000" in offer["sdp"] and "m=application " in offer["sdp"]
                    break
            time.sleep(.01)
        else:
            raise TimeoutError("no real browser offer")
        close(peers.pop())
        answerer = make("controller", "host", "native", False)
        peers.append(answerer)
        offerer = make("host", "controller", "native", True)
        peers.append(offerer)
        content = secrets.token_bytes(8192)
        sent = False
        ready = set()
        locked = set()
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            for peer, other in ((offerer, answerer), (answerer, offerer)):
                event = take(peer)
                if not event:
                    continue
                kind, label, payload = event
                if kind == 1:
                    observation = json.loads(payload)
                    if observation["type"] == "native_pair":
                        if peer not in locked:
                            lock_pair(peer, observation)
                            locked.add(peer)
                    else:
                        signal(other, payload)
                elif kind == 2 and payload == b"\x01":
                    ready.add(peer)
                elif kind == 3 and peer == answerer and label == b"nestlink-file-read-v1":
                    assert hashlib.sha256(payload).digest() == hashlib.sha256(content).digest()
                    print("MiniRTC native encrypted file data and browser host offer passed")
                    return
            if len(ready) == len(locked) == 2 and not sent:
                sent = send(offerer, b"nestlink-file-read-v1", content, len(content)) == 0
            time.sleep(.005)
        raise TimeoutError("native two-peer data delivery did not complete")
    finally:
        for peer in reversed(peers):
            close(peer)


if __name__ == "__main__":
    exercise()
