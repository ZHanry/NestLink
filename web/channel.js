
"use strict";

const utf = new TextEncoder();
const decode = new TextDecoder();
function hex(bytes) {
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}
const nonce = () => hex(crypto.getRandomValues(new Uint8Array(16)));
function concat(...parts) {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let offset = 0;
  for (const data of parts) {
    result.set(data instanceof Uint8Array ? data : new Uint8Array(data), offset);
    offset += data.byteLength;
  }
  return result;
}

async function webIdentity() {
  if (!crypto.subtle) throw new Error("identity");
  const pair = await crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, false, ["deriveBits"]);
  return {privateKey: pair.privateKey, publicKey: hex(await crypto.subtle.exportKey("raw", pair.publicKey))};
}
async function safetyCode(a, b, sid) {
  const value = [a, b].sort().join("") + sid;
  const digest = hex(await crypto.subtle.digest("SHA-256", utf.encode(value)));
  return digest.slice(0, 12).match(/..../g).join(" ");
}

// The current page holds its own private key. No private key or content key is sent
// to the server. The transcript includes fresh challenges on every reconnection.
class SecureChannel {
  constructor(sid, forward, consume, fail, onPath) {
    this.sid = sid;
    this.forward = forward;
    this.consume = consume;
    this.fail = fail;
    this.onPath = onPath;
    this.outgoing = this.highest = this.seen = 0n;
    this.writer = this.reader = Promise.resolve();
    this.last = 0;
    this.bytes = 0;
    this.direct = this.closed = false;
  }

  async start(identity, me, j, stun) {
    if (!/^04[a-f0-9]{128}$/.test(j.publicKey) || !/^[a-f0-9]{32}$/.test(j.hostNonce))
      throw new Error("identity");
    const raw = Uint8Array.from(j.publicKey.match(/../g), value => parseInt(value, 16));
    const peer = await crypto.subtle.importKey("raw", raw, {name: "ECDH", namedCurve: "P-256"}, false, []);
    const secret = await crypto.subtle.deriveBits({name: "ECDH", public: peer}, identity.privateKey, 256);
    const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    const salt = utf.encode("call/" + j.sid + "/" + j.viewerNonce + "/" + j.hostNonce);
    const key = (from, to, operation) => crypto.subtle.deriveKey({
      name: "HKDF", hash: "SHA-256", salt, info: utf.encode("NestLink/1/" + from + "/" + to)
    }, material, {name: "AES-GCM", length: 256}, false, [operation]);
    [this.tx, this.rx] = await Promise.all([key(me, j.id, "encrypt"), key(j.id, me, "decrypt")]);
    if (this.closed) return;
    this.stun = stun;
    this.tell({kind: "hello"}, true);
  }

  tell(event, relay = false) {
    this.send(utf.encode("J" + JSON.stringify(event)), relay);
  }

  send(data, relay = false) {
    if (this.closed || !data.byteLength || data.byteLength > 2097100) return;
    this.writer = this.writer.then(async () => {
      if (this.closed) return;
      const iv = new Uint8Array(12);
      new DataView(iv.buffer).setBigUint64(4, ++this.outgoing);
      const ciphertext = await crypto.subtle.encrypt({name: "AES-GCM", iv}, this.tx, data);
      if (this.closed) return;
      const packet = concat(iv.subarray(4), ciphertext);
      if (!relay && this.direct && this.dc?.readyState === "open" && this.dc.bufferedAmount < 1048576) {
        try {
          for (let pos = 0; pos < packet.length; pos += 16383) {
            const last = pos + 16383 >= packet.length;
            const mark = pos ? (last ? "e" : "c") : (last ? "s" : "b");
            this.dc.send(concat(utf.encode(mark), packet.subarray(pos, pos + 16383)));
          }
          return;
        } catch { this.path(false); }
      }
      this.forward(concat(utf.encode("R" + this.sid), packet));
    }).catch(() => { if (!this.closed) this.fail(); });
  }

  receive(packet, direct = false) {
    if (this.closed || packet.byteLength <= 24 || packet.byteLength > 2097152) return;
    this.bytes += packet.byteLength;
    if (this.bytes > 8388608) { this.fail(); return; }
    this.reader = this.reader.then(async () => {
      if (this.closed) return;
      const iv = concat(new Uint8Array(4), packet.subarray(0, 8));
      const sequence = new DataView(iv.buffer).getBigUint64(4);
      const age = this.highest - sequence;
      if (!sequence || age >= 2048n || (age >= 0n && (this.seen & (1n << age)))) return;
      let clear;
      try {
        clear = new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv}, this.rx, packet.subarray(8)));
      } catch { return; }
      if (this.closed) return;
      if (sequence > this.highest) {
        this.seen = age <= -2048n ? 0n : BigInt.asUintN(2048, this.seen << -age);
        this.highest = sequence;
      }
      this.seen |= 1n << (this.highest - sequence);
      if (clear[0] === 83) {
        if (!direct && !this.pc && clear.byteLength <= 32768)
          this.answer(decode.decode(clear.subarray(1))).catch(() => this.closeDirect());
      } else await this.consume(clear);
    }).catch(() => { if (!this.closed) this.fail(); })
      .finally(() => { this.bytes -= packet.byteLength; });
  }

  path(on) {
    if (this.direct !== on) {
      this.direct = on;
      if (!this.closed) this.onPath(on);
    }
  }

  fragment(data) {
    if (this.closed || !data.byteLength || data.byteLength > 16384) return;
    this.last = Date.now();
    const mark = String.fromCharCode(data[0]);
    if (mark === "h") return;
    if (mark === "s") { this.parts = null; this.receive(data.subarray(1), true); return; }
    if (mark === "b") { this.parts = []; this.total = 0; }
    if (!this.parts || !["b", "c", "e"].includes(mark)) return;
    this.total += data.length - 1;
    if (this.total > 2097152 || this.parts.length > 132) { this.parts = null; return; }
    this.parts.push(data.subarray(1));
    if (mark === "e") {
      this.receive(concat(...this.parts), true);
      this.parts = null;
    }
  }

  async answer(sdp) {
    if (!window.RTCPeerConnection || !sdp.startsWith("v=0")) return;
    const pc = this.pc = new RTCPeerConnection({iceServers: this.stun ? [{urls: this.stun}] : []});
    const dc = this.dc = pc.createDataChannel("nestlink", {negotiated: true, id: 0});
    dc.binaryType = "arraybuffer";
    dc.onmessage = event => this.fragment(new Uint8Array(event.data));
    dc.onclose = () => this.path(false);
    const ping = () => {
      if (dc.readyState === "open") {
        try { dc.send(utf.encode("h")); this.path(Date.now() - this.last < 6000); }
        catch { this.path(false); }
      }
    };
    dc.onopen = () => { ping(); this.timer = setInterval(ping, 2000); };
    await pc.setRemoteDescription({type: "offer", sdp});
    await pc.setLocalDescription(await pc.createAnswer());
    if (pc.iceGatheringState !== "complete") await new Promise(resolve => {
      const deadline = setTimeout(resolve, 4000);
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") { clearTimeout(deadline); resolve(); }
      };
    });
    if (!this.closed && this.pc === pc) this.send(utf.encode("S" + pc.localDescription.sdp), true);
  }

  closeDirect() {
    clearInterval(this.timer);
    this.dc?.close();
    this.pc?.close();
    this.pc = this.dc = this.parts = null;
    this.path(false);
  }

  close() {
    this.closed = true;
    this.closeDirect();
    this.tx = this.rx = null;
  }
}
