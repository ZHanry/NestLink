
"""Independent WebCrypto/CNG interoperability fixture. Generates only disposable keys."""
import json
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Identity:
    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


class Channel:
    def __init__(self, identity, me, j):
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(j["publicKey"]))
        shared = identity.private.exchange(ec.ECDH(), key)
        context = "call/files/" if j.get("filesOnly") else "call/"
        salt = (context + j["sid"] + "/" + j["viewerNonce"] + "/" + j["hostNonce"]).encode()

        def derive(sender, recipient):
            info = ("NestLink/1/" + sender + "/" + recipient).encode()
            return AESGCM(HKDF(hashes.SHA256(), 32, salt, info).derive(shared))

        self.tx, self.rx = derive(me, j["id"]), derive(j["id"], me)
        self.prefix = b"R" + j["sid"].encode() + b"S2"
        self.serial = 0

    def seal(self, message):
        if isinstance(message, dict):
            message = b"J" + json.dumps(message).encode()
        self.serial += 1
        iv = self.serial.to_bytes(12, "big")
        return iv[4:] + self.tx.encrypt(iv, message, None)

    def open(self, data):
        iv = bytes(4) + data[:8]
        return self.rx.decrypt(iv, data[8:], None)

    def connect(self, tab, ws):
        """Use a real second RTC peer with a synthetic image, never relay a test frame."""
        self.tab = tab

        def signal(**event):
            ws.send(self.prefix + self.seal(b"S" + json.dumps(event).encode()))

        def incoming():
            while True:
                data = ws.recv(timeout=10)
                if isinstance(data, str):
                    assert json.loads(data)["op"] not in ("error", "ended"), data
                    continue
                assert data.startswith(self.prefix)
                plain = self.open(data[len(self.prefix):])
                assert plain.startswith(b"S")
                return json.loads(plain[1:])

        assert incoming()["op"] == "ready"
        signal(op="ready", g=0)
        description = tab.evaluate("""async () => {
          if (window.testPeer) {
            clearInterval(testPeer.timer);
            testPeer.pc.close();
          }
          const pc = new RTCPeerConnection({iceServers: []});
          const dc = pc.createDataChannel("nestlink", {negotiated:true, id:0});
          const peer = window.testPeer = {pc, dc, queue:[], parts:[]};
          dc.binaryType = 'arraybuffer';
          dc.onopen = () => {
            const ping = () => { if (dc.readyState === 'open') dc.send(utf.encode('h1')); };
            peer.timer = setInterval(ping, 1000);
            ping();
          };
          dc.onmessage = e => {
            const bytes = new Uint8Array(e.data), mark = String.fromCharCode(bytes[0]);
            if (mark === 'p') return;
            if (mark === 'a') {
              if (!peer.chosen) dc.send(utf.encode('u'));
              peer.chosen = true;
              return;
            }
            if (mark === 's' || mark === 'b') peer.parts = [];
            peer.parts.push(bytes.subarray(1));
            if (mark === 's' || mark === 'e') peer.queue.push(Array.from(concat(...peer.parts)));
          };
          const gathering = new Promise(resolve => pc.onicecandidate = e => {if (!e.candidate) resolve();});
          await pc.setLocalDescription(await pc.createOffer());
          await gathering;
          return pc.localDescription.sdp;
        }""")
        signal(op="offer", g=1, k=0, sdp=description, **{"try": 1})
        for _ in range(32):
            event = incoming()
            if event["op"] == "answer":
                tab.evaluate("sdp => testPeer.pc.setRemoteDescription({type:'answer', sdp})", event["sdp"])
            elif event["op"] == "candidate":
                tab.evaluate("""item => testPeer.pc.addIceCandidate({
                    candidate: item.candidate, sdpMid: item.mid, sdpMLineIndex:0})""", event)
                break
            else:
                assert event["op"] == "status", event["op"]
        self.hello = self.event("hello")

    def send(self, message):
        packet = self.seal(message)
        self.tab.evaluate("""data => {
          const bytes = Uint8Array.from(data);
          for (let i=0; i<bytes.length; i+=16383) {
            const last = i+16383 >= bytes.length;
            const mark = i ? (last ? 'e':'c') : (last ? 's':'b');
            testPeer.dc.send(concat(utf.encode(mark), bytes.subarray(i, i+16383)));
          }
        }""", list(packet))

    def read(self):
        packet = self.tab.evaluate("""async () => {
          for (let i = 0; i < 320; i++) {
            if (testPeer.queue.length) return testPeer.queue.shift();
            await new Promise(resolve => setTimeout(resolve, 25));
          }
        }""")
        assert packet, "direct data timeout"
        return self.open(bytes(packet))

    def event(self, kind=None):
        for _ in range(40):
            clear = self.read()
            if clear.startswith(b"J"):
                j = json.loads(clear[1:])
                if kind is None or j["kind"] == kind:
                    return j
        raise AssertionError(kind)
