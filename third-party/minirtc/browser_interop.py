"""Exercise the actual Windows DLL with fresh Chrome and Edge WebRTC peers."""
import base64
import ctypes
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import sys
import time

from playwright.sync_api import sync_playwright
from smoke import buf, close, export, handle, lock_pair, make, send, signal, size, take


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exercise(browser, video, *, prefer_av1=False, accepted_codec=None):
    page = browser.new_page()
    peer = make("host", "web-controller", "browser", True, video=video, prefer_av1=prefer_av1)
    content = secrets.token_bytes(8192)
    push_video = export("video", ctypes.c_int, handle, ctypes.c_uint32, ctypes.c_uint32, buf, size)
    set_quality = export("video_settings", ctypes.c_int, handle, ctypes.c_int, ctypes.c_int, ctypes.c_int)
    width, height = 320, 180
    # Distinct luma halves and neutral chroma survive H.264 quantization and adaptive scaling.
    picture = (bytes([32]) * (width // 2) + bytes([208]) * (width // 2)) * height
    picture += bytes([128]) * (width * height // 2)
    native_ready = pair_locked = have_answer = sent = echoed = False
    expected_codec = accepted_codec or ("H264" if video else None)
    offered = set()
    payload_echo = b""
    selection = None
    profile = "initial"
    low_times = []
    low_rendered = 0
    last_push = 0
    browser_candidates = native_candidates = submitted = 0
    state = {}
    try:
        page.evaluate("""() => {
          const pc = new RTCPeerConnection({iceServers: []});
          const signals = [];
          const control = pc.createDataChannel("nestlink-control-v1", {negotiated:true, id:0, ordered:true});
          const file = pc.createDataChannel("nestlink-file-read-v1", {negotiated:true, id:2, ordered:true});
          file.binaryType = "arraybuffer";
          const view = document.createElement("video");
          view.autoplay = view.muted = view.playsInline = true;
          document.body.append(view);
          const state = {pc, signals, control, file, tracks:0, rendered:0, left:0, right:0,
            width:0, height:0, received:null, errors:[]};
          window.interop = state;
          pc.onicecandidate = ({candidate}) => {
            if (candidate) signals.push({type:"new_candidate_mid", candidate:candidate.candidate,
              mid:candidate.sdpMid, ufrag:candidate.usernameFragment || ""});
          };
          pc.ontrack = ({track}) => {
            ++state.tracks;
            if (track.kind !== "video") return;
            view.srcObject = new MediaStream([track]);
            const canvas = document.createElement("canvas");
            canvas.width = 4;
            canvas.height = 1;
            const ctx = canvas.getContext("2d", {willReadFrequently:true});
            const sample = () => {
              if (view.videoWidth && view.videoHeight) {
                ctx.drawImage(view, 0, 0, 4, 1);
                const pixels = ctx.getImageData(0, 0, 4, 1).data;
                state.left = pixels[0];
                state.right = pixels[12];
                state.width = view.videoWidth;
                state.height = view.videoHeight;
                ++state.rendered;
              }
              view.requestVideoFrameCallback(sample);
            };
            view.requestVideoFrameCallback(sample);
            view.play().catch(e => state.errors.push(e.name));
          };
          file.onmessage = ({data}) => {
            state.received = btoa(String.fromCharCode(...new Uint8Array(data)));
            file.send(data);
          };
        }""")
        candidates = []
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            for _ in range(64):
                event = take(peer)
                if event is None:
                    break
                kind, channel, payload = event
                if kind == 2 and payload == b"\x01":
                    native_ready = True
                if kind == 3 and channel == b"nestlink-file-read-v1":
                    if payload != content:
                        raise ValueError("Browser-to-DLL file content differs")
                    payload_echo = payload
                    echoed = True
                if kind != 1:
                    continue
                message = json.loads(payload)
                if message["type"] == "offer":
                    if ("m=video " in message["sdp"]) != video or "m=audio " in message["sdp"]:
                        raise ValueError("Unexpected media section in MiniRTC offer")
                    offered = set(re.findall(r"(?im)^a=rtpmap:\d+ (AV1|H264)/90000\s*$", message["sdp"].upper(), flags=re.ASCII))
                    if prefer_av1 and offered != {"AV1", "H264"}:
                        raise ValueError("Preferred MiniRTC offer did not include both AV1 and H264")
                    answer = page.evaluate("""async ({sdp, codec}) => {
                      const pc = window.interop.pc;
                      await pc.setRemoteDescription({type:"offer", sdp});
                      if (codec) {
                        const video = pc.getTransceivers().find(t => t.receiver.track.kind === "video");
                        const capabilities = RTCRtpReceiver.getCapabilities("video").codecs;
                        const matches = capabilities.filter(c => c.mimeType.toUpperCase() === "VIDEO/" + codec);
                        if (!video || !matches.length) throw new Error("Requested receiver codec unavailable: " + codec);
                        if (codec === "AV1") {
                          matches.push(...capabilities.filter(c => c.mimeType.toUpperCase() === "VIDEO/H264"));
                        }
                        video.setCodecPreferences(matches);
                      }
                      await pc.setLocalDescription(await pc.createAnswer());
                      return pc.localDescription.sdp;
                    }""", {"sdp": message["sdp"], "codec": accepted_codec})
                    signal(peer, json.dumps({"type": "answer", "sdp": answer}))
                    have_answer = True
                elif message["type"] in ("new_candidate_mid", "new_candidate"):
                    candidates.append({"candidate": message.get("candidate") or message["sdp"],
                                       "sdpMid": message.get("mid") or "0"})
                    native_candidates += 1
                elif message["type"] == "selected_pair":
                    selection = message
            if have_answer:
                for candidate in candidates:
                    page.evaluate("c => window.interop.pc.addIceCandidate(c)", candidate)
                candidates.clear()
                for message in page.evaluate("() => window.interop.signals.splice(0)"):
                    signal(peer, json.dumps(message))
                    browser_candidates += 1
            state = page.evaluate("""async () => {
              const {pc,file,control,tracks,rendered,width,height,left,right,received,errors} = window.interop;
              const stats = await pc.getStats();
              const inbound = [...stats.values()].filter(s => s.type === "inbound-rtp" && s.kind === "video");
              const incoming = inbound.find(s => s.framesDecoded > 0) || inbound[0];
              return {file:file.readyState,control:control.readyState,sctp:pc.sctp?.state,
                connection:pc.connectionState,ice:pc.iceConnectionState,tracks,rendered,width,height,
                left,right,received,errors,transceivers:pc.getTransceivers().length,
                decoded:incoming?.framesDecoded || 0,packets:incoming?.packetsReceived || 0,
                codec:stats.get(incoming?.codecId)?.mimeType || null};
            }""")
            if state["errors"]:
                raise RuntimeError("Browser video playback failed: " + ", ".join(state["errors"]))
            connected = (native_ready and state.get("sctp") == "connected"
                         and state["file"] == state["control"] == "open")
            if connected and selection and not pair_locked:
                lock_pair(peer, selection)
                pair_locked = True
            ready = connected and pair_locked
            if ready and not sent:
                sent = send(peer, b"nestlink-file-read-v1", content, len(content)) == 0
            if ready and profile == "initial":
                low = set_quality(peer, 0, 30, 0)
                if video:
                    if low != 0:
                        raise RuntimeError("DLL rejected the low encoder profile")
                    profile = "low"
                else:
                    if low >= 0 or set_quality(peer, 1, 30, 2) >= 0:
                        raise RuntimeError("File-only peer accepted a video setting")
                    profile = "file-only-rejected"
            pixels = state["left"] < 85 and state["right"] > 155
            if profile == "low" and len(low_times) >= 3 and state["rendered"] >= 2 and pixels:
                if set_quality(peer, 1, 30, 2) != 0:
                    raise RuntimeError("DLL rejected the balanced encoder profile")
                low_rendered = state["rendered"]
                profile = "balanced"
            now = time.monotonic()
            if ready and video and now - last_push >= 1 / (15 if profile == "low" else 30):
                if push_video(peer, width, height, picture, len(picture)) < 0:
                    raise RuntimeError("Connected DLL rejected a test NV12 frame")
                if profile == "low":
                    low_times.append(now)
                last_push = now
                submitted += 1
            if echoed and state["received"] is not None:
                actual = base64.b64decode(state["received"], validate=True)
                if actual != content:
                    raise ValueError("DLL-to-browser file content differs")
                media_ok = ((state["codec"] or "").upper() == "VIDEO/" + (expected_codec or "") and state["decoded"] >= 2
                            and profile == "balanced" and state["rendered"] >= low_rendered + 2 and state["packets"] > 0
                            and state["width"] > 0 and state["height"] > 0
                            and state["left"] < 85 and state["right"] > 155)
                if state["transceivers"] == state["tracks"] == int(video) and (media_ok if video else not state["decoded"]):
                    return {"video": video, "prefer_av1": prefer_av1, "receiver_codec": accepted_codec,
                            "offered_codecs": sorted(offered), "selected_pair_locked": pair_locked, "sctp": state["sctp"],
                            "file_bytes": len(actual), "sent_sha256": digest(content),
                            "browser_sha256": digest(actual), "native_echo_sha256": digest(payload_echo),
                            "profile": profile, "low_rendered": low_rendered,
                            "low_min_input_interval_ms": min((round((b - a) * 1000, 2)
                                for a, b in zip(low_times, low_times[1:])), default=0),
                            "tracks": state["tracks"], "transceivers": state["transceivers"],
                            "codec": state["codec"], "frames_decoded": state["decoded"],
                            "frames_rendered": state["rendered"], "packets_received": state["packets"],
                            "width": state["width"], "height": state["height"],
                            "left_luma": state["left"], "right_luma": state["right"]}
            time.sleep(.025)
        raise TimeoutError("Browser interop timed out")
    except Exception:
        diagnostic = {key: value for key, value in state.items() if key != "received"}
        diagnostic.update(video=video, prefer_av1=prefer_av1, receiver_codec=accepted_codec, answered=have_answer, native_ready=native_ready,
                          pair_locked=pair_locked, browser_candidates=browser_candidates,
                          native_candidates=native_candidates, file_sent=sent, file_echoed=echoed,
                          frames_submitted=submitted, profile=profile, low_rendered=low_rendered)
        print("MiniRTC browser observation " + json.dumps(diagnostic), flush=True)
        raise
    finally:
        page.close()
        close(peer)


def main():
    dll = Path(sys.argv[1]).resolve(strict=True)
    receipt_path = Path(os.environ["RUNNER_TEMP"]) / "minirtc-browser-interop.json"
    receipt = {"schema_version": 1, "source_revision": os.environ["GITHUB_SHA"],
               "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
               "dll_sha256": digest(dll.read_bytes()), "browsers": {}, "passed": False}
    try:
        with sync_playwright() as playwright:
            for channel in ("chrome", "msedge"):
                browser = playwright.chromium.launch(channel=channel, headless=True)
                try:
                    product = {"version": browser.version, "cases": []}
                    receipt["browsers"][channel] = product
                    for video, prefer_av1, codec in ((False, False, None), (True, False, None),
                                                     (True, True, "AV1"), (True, True, "H264")):
                        result = exercise(browser, video, prefer_av1=prefer_av1, accepted_codec=codec)
                        product["cases"].append(result)
                        print(channel, json.dumps(result), flush=True)
                finally:
                    browser.close()
        receipt["passed"] = True
    finally:
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
