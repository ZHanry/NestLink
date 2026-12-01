"""Run the produced Windows DLL against a real WebRTC answerer on the same runner."""
import base64
import ctypes
import json
import secrets
import sys
import time

from playwright.sync_api import sync_playwright
from smoke import buf, close, export, handle, make, send, signal, size, take


def exercise(browser, video):
    page = browser.new_page()
    peer = make("host", "web-controller", "browser", True, video=video)
    content = secrets.token_bytes(256)
    push_video = export("video", ctypes.c_int, handle, ctypes.c_uint32, ctypes.c_uint32, buf, size)
    width, height = 320, 180
    picture = bytes([128]) * (width * height * 3 // 2)
    try:
        page.evaluate("""() => {
          const pc = new RTCPeerConnection({iceServers: []});
          const signals = [];
          const control = pc.createDataChannel("nestlink-control-v1", {negotiated:true, id:0, ordered:true});
          const file = pc.createDataChannel("nestlink-file-read-v1", {negotiated:true, id:2, ordered:true});
          file.binaryType = "arraybuffer";
          const view = document.createElement("video");
          view.autoplay = true;
          view.muted = true;
          document.body.append(view);
          const state = {pc, signals, control, file, frames:0, tracks:0, received:null, errors:[]};
          window.interop = state;
          pc.onicecandidate = ({candidate}) => {
            if (candidate) signals.push({type:"new_candidate_mid", candidate:candidate.candidate,
              mid:candidate.sdpMid, ufrag:candidate.usernameFragment || ""});
          };
          pc.ontrack = ({track}) => {
            ++state.tracks;
            if (track.kind === "video") {
              view.srcObject = new MediaStream([track]);
              view.requestVideoFrameCallback(() => ++state.frames);
              view.play().catch(e => state.errors.push(e.name));
            }
          };
          file.onmessage = ({data}) => {
            state.received = btoa(String.fromCharCode(...new Uint8Array(data)));
            file.send(data);
          };
        }""")
        pending_candidates = []
        have_answer = sent = echoed = False
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            for _ in range(64):
                event = take(peer)
                if event is None:
                    break
                kind, channel, payload = event
                if kind == 3 and channel == b"nestlink-file-read-v1":
                    if payload != content:
                        raise ValueError("File data changed in transit")
                    echoed = True
                if kind != 1:
                    continue
                message = json.loads(payload)
                if message["type"] == "offer":
                    if ("m=video " in message["sdp"]) != video or "m=audio " in message["sdp"]:
                        raise ValueError("Unexpected media track in MiniRTC offer")
                    answer = page.evaluate("""async sdp => {
                      const pc = window.interop.pc;
                      await pc.setRemoteDescription({type:"offer", sdp});
                      await pc.setLocalDescription(await pc.createAnswer());
                      return pc.localDescription.sdp;
                    }""", message["sdp"])
                    signal(peer, json.dumps({"type": "answer", "sdp": answer}))
                    have_answer = True
                elif message["type"] in ("new_candidate_mid", "new_candidate"):
                    pending_candidates.append({"candidate": message.get("candidate") or message["sdp"],
                                               "sdpMid": message.get("mid") or "0"})
            if have_answer:
                while pending_candidates:
                    page.evaluate("c => window.interop.pc.addIceCandidate(c)", pending_candidates.pop(0))
                for message in page.evaluate("() => window.interop.signals.splice(0)"):
                    signal(peer, json.dumps(message))
            state = page.evaluate("""() => {
              const {file,control,frames,tracks,received,errors} = window.interop;
              return {file:file.readyState, control:control.readyState, frames, tracks, received, errors};
            }""")
            if state["errors"]:
                raise RuntimeError(state["errors"])
            if state["file"] == "open" and state["control"] == "open":
                if not sent:
                    sent = send(peer, b"nestlink-file-read-v1", content, len(content)) == 0
                if video:
                    if push_video(peer, width, height, picture, len(picture)) < 0:
                        raise RuntimeError("MiniRTC rejected the owned NV12 frame")
                if echoed and state["received"] == base64.b64encode(content).decode():
                    if state["tracks"] == int(video) and (not video or state["frames"] > 0):
                        return
            time.sleep(.025)
        raise TimeoutError(f"Browser interop timed out (video={video}, state={state})")
    finally:
        page.close()
        close(peer)


if __name__ == "__main__":
    with sync_playwright() as playwright:
        for channel in sys.argv[2:] or ["msedge"]:
            browser = playwright.chromium.launch(channel=channel, headless=True)
            try:
                for video in (False, True):
                    exercise(browser, video)
                    print(f"{channel} MiniRTC media={video}: data round trip and track count verified")
            finally:
                browser.close()
