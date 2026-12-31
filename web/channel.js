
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

// Only a public IPv4 resolved by this installation can replace the STUN
// hostname. A numeric endpoint selected by the operator stays unchanged.
function stunAddress(value, endpoint) {
  if (typeof value !== "string" || !/^stun:[a-z0-9.-]+:[0-9]+$/.test(endpoint) ||
      /^stun:[0-9.]+:/.test(endpoint)) return "";
  const parts = value.split(".");
  if (parts.length !== 4 || parts.some(x => !/^(0|[1-9][0-9]{0,2})$/.test(x) || +x > 255)) return "";
  const [a,b,c] = parts.map(Number);
  if ([0,10,127].includes(a) || a >= 224 || (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && [0,2].includes(c)))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)) return "";
  return "stun:" + value + endpoint.slice(endpoint.lastIndexOf(":"));
}

// An optional AAAA hint is only an additional target for direct paths.
function stunAddress6(value, endpoint) {
  if (typeof value !== "string" || value.length > 39 || !/^[0-9a-f:]+$/i.test(value) ||
      !/^stun:[a-z0-9.-]+:[1-9]\d{0,4}$/.test(endpoint) || /^stun:[0-9.]+:/.test(endpoint)) return "";
  let ip;
  try { ip = new URL("https://[" + value + "]/").hostname.slice(1, -1); } catch { return ""; }
  if (!/^[23][0-9a-f]{3}:/.test(ip) || /^(2001:(db8|0)?:|2002:|3fff:[0-9a-f]{0,3}:)/.test(ip)) return "";
  return "stun:[" + ip + "]" + endpoint.slice(endpoint.lastIndexOf(":"));
}

function directPeer(primary, extra) {
  if (primary && extra) {
    try { return new RTCPeerConnection({iceServers: [{urls: [primary, extra]}]}); }
    catch { /* Some browsers reject bracketed STUN addresses. Keep the primary. */ }
  }
  return new RTCPeerConnection({iceServers: primary ? [{urls: primary}] : []});
}

// Only literal, selected unicast addresses may appear in the live panel.
// Drop masked mDNS names, ports and proxy-generated addresses. Never use
// these strings to connect, resolve DNS or build a diagnostic report.
function displayIp(value) {
  if (typeof value !== "string" || !value || value.length > 45 || /[^0-9a-fA-F:.]/.test(value)) return "";
  if (value.includes(":")) {
    try {
      const ip = new URL("https://[" + value + "]/").hostname.slice(1, -1);
      return ip === "::" || ip.startsWith("::ffff:") || ip.startsWith("ff") && ip.indexOf(":") === 4 ? "" : ip;
    } catch { return ""; }
  }
  const parts = value.split(".");
  if (parts.length !== 4 || parts.some(x => !/^(0|[1-9][0-9]{0,2})$/.test(x) || +x > 255)) return "";
  const [a,b] = parts.map(Number);
  return !a || a >= 224 || a === 198 && (b === 18 || b === 19) ? "" : value;
}

const hexBytes = value => Uint8Array.from(value.match(/../g), part => parseInt(part, 16));

async function sessionKeys(identity, local, remote, point, scope) {
  const peer = await crypto.subtle.importKey("raw", hexBytes(point), {name: "ECDH", namedCurve: "P-256"}, false, []);
  const secret = await crypto.subtle.deriveBits({name: "ECDH", public: peer}, identity.privateKey, 256);
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  new Uint8Array(secret).fill(0);
  const key = (from, to, operation) => crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt: utf.encode(scope), info: utf.encode("NestLink/1/" + from + "/" + to)
  }, material, {name: "AES-GCM", length: 256}, false, [operation]);
  return Promise.all([key(local, remote, "encrypt"), key(remote, local, "decrypt")]);
}

async function sealRecord(key, sequence, bytes) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, sequence);
  const encrypted = await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, bytes);
  return concat(iv.subarray(4), encrypted);
}

async function openRecord(key, sequence, packet) {
  if (packet.byteLength <= 24 || new DataView(packet.buffer, packet.byteOffset).getBigUint64(0) !== sequence)
    throw new Error("identity");
  const iv = concat(new Uint8Array(4), packet.subarray(0, 8));
  return new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv}, key, packet.subarray(8)));
}

// One dedicated WebSocket per attempt. Only the owning session may consume
// a decrypted record. The UI's main socket never carries desktop traffic.
class RelayRoute {
  constructor(owner, tag) {
    this.owner = owner;
    this.tag = tag;
    this.outgoing = this.incoming = 0n;
    this.writer = this.reader = Promise.resolve();
    this.queued = this.receiving = 0;
    this.created = performance.now();
    this.next = 0;
  }
  current() { return !this.owner.closed && this.owner.relay === this; }

  async connect(ticket, version) {
    if (this.connecting || !this.current()) return;
    this.connecting = true;
    if (!/^[a-f0-9]{32}$/.test(ticket)) return this.fail();
    try {
      [this.tx, this.rx] = await this.owner.relayKeys(this.tag);
      if (!this.current()) return;
      const ws = this.ws = new WebSocket("wss://" + location.host + "/api/v1/stream");
      ws.binaryType = "arraybuffer";
      ws.onopen = () => {
        if (!this.current()) return;
        ws.send(JSON.stringify({op: "relay", ticket, version}));
        this.ping();
      };
      ws.onmessage = ({data}) => {
        if (!this.current()) return;
        if (!(data instanceof ArrayBuffer) || data.byteLength <= 24 || data.byteLength > 2097152 ||
            (this.receiving += data.byteLength) > 8388608) return this.fail();
        this.reader = this.reader.then(async () => {
          if (!this.current()) return;
          const bytes = await openRecord(this.rx, ++this.incoming, new Uint8Array(data));
          if (!this.current()) return;
          this.last = performance.now();
          if (bytes[0] === 104 || bytes[0] === 97) {
            const value = decode.decode(bytes.subarray(1));
            if (bytes.length !== 17 || !/^[0-9a-f]{16}$/.test(value)) return this.fail();
            if (bytes[0] === 104) return this.send(utf.encode("a" + value));
            if (value !== this.challenge) return this.fail();
            this.challenge = null;
            if (!this.active) {
              this.active = true;
              this.owner.reason = "";
              this.owner.update("relay");
              this.owner.helloAttempts = 0;
              this.owner.sendHello();
            }
          } else if (this.active) {
            this.owner.traffic += data.byteLength;
            await this.owner.consume(bytes);
          } else this.fail();
        }).catch(() => this.fail()).finally(() => { this.receiving -= data.byteLength; });
      };
      ws.onerror = ws.onclose = () => this.fail();
    } catch { this.fail(); }
  }

  send(data) {
    if (!this.current() || !data.byteLength || data.byteLength + 24 > 2097152) return;
    if (this.ws.readyState !== WebSocket.OPEN || (this.queued += data.byteLength + 24) + this.ws.bufferedAmount > 2097152)
      return this.fail();
    this.writer = this.writer.then(async () => {
      if (!this.current()) return;
      const packet = await sealRecord(this.tx, ++this.outgoing, data);
      if (this.current()) this.ws.send(packet);
    }).catch(() => this.fail()).finally(() => { this.queued -= data.byteLength + 24; });
  }

  ping() {
    this.challenge = nonce().slice(0, 16);
    this.sent = performance.now();
    this.send(utf.encode("h" + this.challenge));
  }

  tick(now) {
    if ((!this.active && now - this.created > 16000) || (this.challenge &&
        (now - Math.max(this.sent, this.last || 0) > 30000 || now - this.sent > 60000)))
      return this.fail();
    if (this.active && !this.challenge && now - this.sent >= 900) this.ping();
  }

  fail() {
    if (!this.current()) return;
    this.owner.closeDirect();
    this.owner.signal({op: "relay_lost"});
    this.owner.update("retry");
  }
  close() {
    if (this.ws) {
      this.ws.onmessage = this.ws.onerror = this.ws.onclose = this.ws.onopen = null;
      this.ws.close();
    }
    this.active = false;
    this.tx = this.rx = null;
  }
}

// The current page holds its own private key. No private key or content key is sent
// to the server. The transcript includes fresh challenges on every reconnection.
class SecureChannel {
  constructor(sid, forward, consume, fail, onPath) {
    this.sid = sid;
    this.targetFps = 60;
    this.mbps = 14;
    this.forward = forward;
    this.consume = consume;
    this.fail = fail;
    this.onPath = onPath;
    this.outgoing = this.highest = this.seen = 0n;
    this.writer = this.reader = Promise.resolve();
    this.bytes = this.traffic = this.frames = 0;
    this.sampleStart = performance.now();
    this.generation = 0;
    this.lastRetry = -Infinity;
    this.routes = new Map();
    this.completedPaths = new Map();
    this.stage = "waiting";
    this.reason = this.lastStage = this.interruption = "";
    this.info = {};
    this.direct = this.closed = false;
  }

  get connected() { return this.direct || Boolean(this.relay?.active); }

  async start(identity, me, j, stun, hint = "", hint6 = "", mode = "direct", allowed = false) {
    if (!/^04[a-f0-9]{128}$/.test(j.publicKey) || !/^[a-f0-9]{32}$/.test(j.hostNonce))
      throw new Error("identity");
    const scope = (j.filesOnly ? "call/files/" : "call/") + j.sid + "/" + j.viewerNonce + "/" + j.hostNonce;
    this.mode = mode;
    this.allowed = allowed;
    this.relayKeys = tag => sessionKeys(identity, me, j.id, j.publicKey, scope + "/relay/" + tag + "/" + this.generation);
    [this.tx, this.rx] = await sessionKeys(identity, me, j.id, j.publicKey, scope);
    if (this.closed) return;
    this.filesOnly = j.filesOnly === true;
    this.stun = stun;
    this.stunHint = hint;
    this.stun6 = hint6;
    this.retired = 0;
    this.signal({op: "ready", route: this.mode});
    this.unsupported = !window.RTCPeerConnection;
    if (this.unsupported) {
      this.reason = "unsupported";
      this.stage = "disabled";
      this.signal({op: "paths", count: 0, reason: this.reason});
    }
    this.timer = setInterval(() => this.tick(), 1000);
    this.changed = () => {
      clearTimeout(this.changeTimer);
      this.changeTimer = setTimeout(() => { if (["retry", "failed"].includes(this.stage)) this.retry(); }, 1200);
    };
    window.addEventListener("online", this.changed);
    navigator.connection?.addEventListener("change", this.changed);
  }

  tell(event) {
    this.send(utf.encode("J" + JSON.stringify(event)));
  }

  encrypt(data, deliver) {
    this.writer = this.writer.then(async () => {
      if (this.closed) return;
      const packet = await sealRecord(this.tx, ++this.outgoing, data);
      if (!this.closed) deliver(packet);
    }).catch(() => { if (!this.closed) this.fail(); });
  }

  send(data) {
    if (this.relay?.active) return this.relay.send(data);
    const dc = this.dc;
    if (!dc || this.closed || !this.direct || !data.byteLength || data.byteLength > 2097100) return;
    this.encrypt(data, packet => {
      // Never move queued input or file data to a replacement connection.
      if (dc !== this.dc || !this.direct) return;
      try {
        if (dc.readyState !== "open") return this.interrupt("channel");
        if (dc.bufferedAmount + packet.length > 1048576) return this.interrupt("queue");
        for (let pos = 0; pos < packet.length; pos += 16383) {
          const last = pos + 16383 >= packet.length;
          const mark = pos ? (last ? "e" : "c") : (last ? "s" : "b");
          dc.send(concat(utf.encode(mark), packet.subarray(pos, pos + 16383)));
        }
      } catch { this.interrupt("send"); }
    });
  }

  receive(packet, direct = false) {
    if (this.closed || packet.byteLength <= 24 || packet.byteLength > (direct ? 2097152 : 32792)) return;
    const route = this.active;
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
      if (this.closed || (direct && (!route || route !== this.active))) return;
      if (sequence > this.highest) {
        this.seen = age <= -2048n ? 0n : BigInt.asUintN(2048, this.seen << -age);
        this.highest = sequence;
      }
      this.seen |= 1n << (this.highest - sequence);
      if (clear[0] === 83) {
        if (clear.byteLength <= 32768) {
          let event;
          try { event = JSON.parse(decode.decode(clear.subarray(1))); } catch { return; }
          this.negotiate(event);
        }
      } else if (direct) {
        this.traffic += packet.byteLength;
        await this.consume(clear);
      }
    }).catch(() => { if (!this.closed) this.fail(); })
      .finally(() => { this.bytes -= packet.byteLength; });
  }

  signal(event) {
    const data = utf.encode("S" + JSON.stringify({...event, g: this.generation}));
    if (this.closed || data.length > 32768) return;
    if (event.op === "status" && this.direct) this.send(data);
    else this.encrypt(data, packet => this.forward(concat(utf.encode("R" + this.sid + "S2"), packet)));
  }

  update(stage) {
    this.stage = stage;
    if (!this.closed) this.onPath();
  }

  pathStats() {
    const reports = new Map(this.completedPaths);
    for (const [k, route] of this.routes) reports.set(k, route.counters());
    return [...reports.values()].sort((a, b) => a.slot - b.slot);
  }

  relayPolicy(enabled) {
    this.allowed = enabled;
    if (!enabled && (this.relay || this.mode === "relay")) {
      this.closeDirect();
      this.update(this.mode === "relay" ? "relay_off" : "retry");
    }
    if (enabled && this.stage === "relay_off") this.route("relay");
  }

  route(mode) {
    if (this.closed || !this.authenticated || (mode === "relay" && !this.allowed)) return;
    this.mode = mode;
    this.closeDirect();
    this.signal({op: "route", route: mode, restart: true});
    this.update(mode === "relay" ? "relaying" : "retry");
  }

  relayTicket(j) {
    if (this.allowed && j.sid === this.sid && this.relay && this.relay.tag === j.tag)
      this.relay.connect(j.ticket, version);
  }

  negotiate(event) {
    if (!event || !Number.isSafeInteger(event.g) || event.g < this.generation || event.g > 2147483647) return;
    const {op, k, g} = event;
    if (op === "ready" && !g) {
      this.authenticated = true;
      this.onPath();
      return;
    }
    if (op === "relay") {
      if (g <= this.generation || !this.authenticated || !this.allowed || this.mode === "direct" ||
          typeof event.tag !== "string" || !/^[a-f0-9]{16}$/.test(event.tag)) return;
      this.closeDirect();
      this.generation = g;
      this.info = {};
      this.completedPaths.clear();
      this.lastPath = null;
      this.relay = new RelayRoute(this, event.tag);
      this.update("relaying");
      if (!send("relay", {sid: this.sid, tag: event.tag})) this.relay.fail();
      return;
    }
    if (op === "relay_failed" && g === this.generation) {
      this.closeDirect();
      this.update("relay_failed");
      return;
    }
    if (op === "direct" && this.mode !== "relay") {
      this.closeDirect();
      this.generation = g;
      if (this.unsupported) this.signal({op: "paths", count: 0, reason: "unsupported"});
      this.update("retry");
      return;
    }
    if (op !== "status" && (this.relay || this.mode === "relay")) return;
    if (op === "status" && event.info && typeof event.info === "object") {
      if (g !== this.generation || (g > 0 && g <= this.retired && event.info.stage === "direct")) return;
      this.info = event.info;
      const route = this.active || this.routes.values().next().value || this.lastPath;
      const network = ["wifi", "ethernet", "vpn", "cellular"].includes(route?.network) ? route.network : "browser";
      this.signal({op: "status", info: {
        interface: this.relay ? "relay" : network, hardware: this.video?.hardware,
        fps: Math.round(this.fps || 0), targetFps: this.targetFps, mbps: this.mbps,
        width: this.video?.width, height: this.video?.height,
        kbps: this.kbps || 0, local: [...(route?.local || [])].filter(Boolean),
        paths: this.pathStats(),
        stun: this.relay || !this.stun || this.unsupported || this.stage === "disabled" ? "off"
          : route?.local.has("srflx") ? "mapped" : route?.stunError ? "error"
          : route?.pc?.iceGatheringState === "complete" || !route?.pc ? "none" : "pending"
      }});
      if (!this.connected && !this.unsupported && !this.relay && event.info.stage === "disabled") {
        this.reason = event.info.reason;
        this.update("disabled");
      }
      this.onPath();
      return;
    }
    if (this.unsupported || (g > 0 && g <= this.retired && !["paths", "pause"].includes(op))) return;
    if (op === "paths" && event.count === 0) {
      this.reason = event.reason === "interface" ? "interface" : "policy";
      if (this.direct) this.interruption = this.reason;
      this.closeDirect();
      this.update("disabled");
      return;
    }
    if (op === "pause") {
      this.generation = g;
      this.interrupt(event.reason, false, event.final === true);
      return;
    }
    if (!Number.isInteger(k) || k < 0 || k >= 3 || !g) return;
    if (op === "offer" && typeof event.sdp === "string" && event.sdp.startsWith("v=0") &&
        event.sdp.length <= 24576 && !event.sdp.includes("\0")) {
      if (g > this.generation) {
        this.closeDirect();
        this.generation = g;
        if (this.info.round !== g) this.info = {};
        this.lastPath = null;
        this.completedPaths.clear();
        this.attempt = event.try;
        this.started = this.lastCandidate = performance.now();
        this.update("signaling");
      }
      if (this.direct || this.routes.has(k)) return;
      let route;
      try {
        route = new DirectRoute(this, k);
        this.routes.set(k, route);
        route.answer(event.sdp).catch(() => route.failed("sdp"));
      } catch {
        this.signal({op: "failed", k, reason: "unsupported"});
        this.reason = "unsupported";
        this.update("retry");
      }
    } else if (op === "candidate" && g === this.generation) {
      this.routes.get(k)?.candidate(event);
    } else if (op === "go" && g === this.generation) {
      this.routes.get(k)?.release(true);
    }
  }

  select(route) {
    if (this.direct || !route.current()) return;
    for (const other of this.routes.values()) if (other !== route) other.close();
    this.active = route;
    this.pc = route.pc;
    this.dc = route.dc;
    this.direct = true;
    this.reason = "";
    this.lastStage = "";
    this.update("direct");
    this.helloAttempts = 0;
    this.sendHello();
    route.stats();
  }

  sendHello() {
    this.tell(this.filesOnly ? {kind: "hello", filesOnly: true}
      : {kind: "hello", pointerShapes: true, edgePadding: true, fps: this.targetFps, mbps: this.mbps,
         peerIp: this.active?.remoteIp || ""});
    this.helloAttempts++;
    this.helloDue = performance.now() + (this.helloAttempts === 1 ? 1000 : 3000);
  }

  retry() {
    if (this.closed || this.connected || performance.now() - this.lastRetry < 5000) return;
    if (this.stage === "relay_failed" || (this.stage === "failed" && this.mode === "auto" && this.allowed)) {
      this.lastRetry = performance.now();
      return this.route(this.mode);
    }
    if (this.unsupported) return;
    this.lastRetry = performance.now();
    this.lastStage = "";
    this.reason = "network";
    this.signal({op: "retry", reason: this.reason});
    this.update("retry");
  }

  interrupt(reason, request = true, final = false) {
    if (this.closed) return;
    if (this.relay) return this.relay.fail();
    // Keep the direct interruption distinct from failed recovery attempts.
    if (this.direct || (!request && this.retired === this.generation && this.stage === "retry" &&
        this.lastStage === "direct" && ["channel", "ice"].includes(this.interruption)))
      this.interruption = reason;
    if (this.stage !== "retry" && this.stage !== "failed") this.lastStage = this.stage;
    this.retired = this.generation;
    this.closeDirect();
    this.reason = reason;
    this.update(final ? "failed" : "retry");
    if (request) this.signal({op: "retry", reason});
  }

  tick() {
    if (this.closed) return;
    const now = performance.now();
    if (this.relay) {
      this.relay.tick(now);
      if (this.relay?.active && this.helloAttempts && now >= this.helloDue) {
        if (this.helloAttempts < 4) this.sendHello();
        else this.relay.fail();
      }
    } else if (this.direct) {
      // The native offerer can wait 6 s for an echo before the next tick.
      if (now - this.active.last > 7500) this.interrupt("heartbeat");
      else {
        this.active.stats();
        if (this.helloAttempts && now >= this.helloDue) {
          if (this.helloAttempts < 4) this.sendHello();
          else this.interrupt("heartbeat");
        }
      }
    } else if (this.routes.size && now - this.started > Math.max(15000,
        Math.min(25000, 15000 + (Number(this.info.rtt) || 0) * 4)) &&
        (now - this.lastCandidate > 5000 || now - this.started > 26000)) {
      this.interrupt(this.stage === "heartbeat" ? "heartbeat" : "ice");
    }
    if (!this.direct) for (const route of this.routes.values()) route.stats();
    const elapsed = now - this.sampleStart;
    if (elapsed >= 900) {
      this.fps = Math.round(this.frames * 10000 / elapsed) / 10;
      this.kbps = Math.round(this.traffic * 8 / elapsed);
      this.frames = this.traffic = 0;
      this.sampleStart = now;
      this.onPath();
    }
  }

  fragment(data) {
    if (this.closed || !data.byteLength || data.byteLength > 16384) return;
    const mark = String.fromCharCode(data[0]);
    if (mark === "s") {
      this.parts = null;
      if (this.active.progress(data.length - 1)) this.receive(data.subarray(1), true);
      return;
    }
    if (mark === "b") { this.parts = []; this.total = 0; this.partialSince = performance.now(); }
    if (!this.parts || !["b", "c", "e"].includes(mark)) return;
    this.total += data.length - 1;
    if (this.total > 2097152 || this.parts.length > 132) { this.parts = null; return; }
    this.parts.push(data.subarray(1));
    if (!this.active.progress(data.length - 1, this.partialSince)) return;
    if (mark === "e") {
      this.receive(concat(...this.parts), true);
      this.parts = null;
    }
  }

  closeDirect() {
    this.relay?.close();
    this.relay = null;
    this.direct = false;
    this.observedIp = "";
    this.frames = this.traffic = 0;
    this.fps = this.kbps = undefined;
    this.sampleStart = performance.now();
    this.video?.reset();
    this.video = null;
    for (const route of this.routes.values()) route.close();
    this.routes.clear();
    this.active = this.pc = this.dc = this.parts = null;
  }

  close() {
    this.closed = true;
    clearInterval(this.timer);
    clearTimeout(this.changeTimer);
    window.removeEventListener("online", this.changed);
    navigator.connection?.removeEventListener("change", this.changed);
    this.closeDirect();
    this.tx = this.rx = this.relayKeys = null;
  }
}

// The host is the only offerer. Each new generation negotiates fresh
// ICE credentials and needs a new control grant on the selected channel.
class DirectRoute {
  constructor(owner, k) {
    this.owner = owner;
    this.k = k;
    this.incoming = [];
    this.outgoing = [];
    this.local = new Set();
    this.remote = new Set();
    this.received = this.generated = this.last = this.lastPing = this.added = 0;
    this.lastReport = this.receipts = this.reported = this.unreported = 0;
    this.local4 = this.local6 = this.remote4 = this.remote6 = this.global6 = 0;
    const urls = owner.stunHint || owner.stun;
    this.masked = 0;
    const pc = this.pc = directPeer(urls, owner.stun6);
    const dc = this.dc = pc.createDataChannel("nestlink", {negotiated: true, id: 0});
    dc.binaryType = "arraybuffer";
    dc.onmessage = event => {
      if (!this.current()) return;
      const data = new Uint8Array(event.data);
      if (data[0] === 104 && data.length > 1 && data.length <= 11) {
        // The negotiated channel has already carried this round's heartbeat.
        // Recheck the actual ICE pair synchronously when exposed. Diagnostic
        // getStats() can lag, reject or never complete. Never queue an echo on it.
        if (!this.checkPair()) return;
        if (owner.active !== this) this.stats();
        this.last = this.lastPing = performance.now();
        this.unreported = 0;
        data[0] = 97;
        try { dc.send(data); } catch { this.failed("channel"); }
      } else if (data[0] === 117 && data.length === 1 && this.last) {
        if (this.checkPair()) owner.select(this);
      } else if (owner.active === this && data[0] === 112 && data.length <= 11) {
        const n = Number(decode.decode(data.subarray(1)));
        if (Number.isSafeInteger(n) && n > this.reported && n <= 2147483647) {
          this.reported = n;
          this.last = performance.now();
        }
      } else if (owner.active === this) owner.fragment(data);
    };
    dc.onopen = () => { if (this.current() && !owner.direct) owner.update("heartbeat"); };
    dc.onclose = dc.onerror = () => this.failed("channel");
    pc.oniceconnectionstatechange = () => {
      if (!this.current()) return;
      const state = pc.iceConnectionState;
      // A pair that already works ends the wait for mapped candidates.
      if (state === "connected" || state === "completed") this.release(false);
      // A transient disconnected indication can recover on this pair.
      // A closed channel, terminal ICE failure or heartbeat loss still retires it.
      if (state === "failed" || state === "closed")
        this.failed("ice");
      else if (!owner.direct && dc.readyState !== "open")
        owner.update(["connected", "completed"].includes(state) ? "channel" : "checking");
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed") this.failed("channel");
    };
    pc.onicecandidateerror = () => { this.stunError = true; };
    pc.onicecandidate = ({candidate}) => {
      if (!candidate || !this.current() || this.generated >= 48 || candidate.candidate.length > 1024) return;
      if (candidate.type === "relay" || /^198\.(18|19)\./.test(candidate.address)) return;
      this.generated++;
      this.countFamily(candidate.address || candidate.candidate.split(" ")[4], true);
      this.local.add(candidate.type);
      const event = {op: "candidate", k, candidate: candidate.candidate, mid: candidate.sdpMid || "0"};
      if (this.sent) owner.signal(event);
      else this.outgoing.push(event);
    };
    // On the third and final attempt, the host's mapped IPv4 candidates wait for
    // its "go", so both ends can send a first public check at about the same time.
    this.held = urls && owner.attempt === 3 ? [] : null;
    this.aligned = false;
  }

  // A long message or many small ones may delay a heartbeat. Keep
  // occasional status updates from extending the deadline by themselves.
  progress(bytes, since) {
    const now = performance.now();
    this.unreported = Math.min(16383, this.unreported + bytes);
    const slow = since !== undefined && now - since >= 500;
    if (now - this.lastReport < 500 || this.receipts >= 2147483647 ||
        (!slow && (this.unreported < 16383 || now - this.lastPing < 2000))) return true;
    this.lastReport = now;
    this.unreported = 0;
    try {
      this.dc.send(utf.encode("p" + ++this.receipts));
      this.last = now;
      return true;
    } catch { this.failed("channel"); return false; }
  }

  // Ends staging once, for any reason. Later candidates are no longer held.
  // The flag describes scheduling only, not what either NAT observed.
  release(synced) {
    clearTimeout(this.holdTimer);
    const held = this.held;
    this.held = null;
    if (!held?.length || !this.current()) return;
    this.aligned = synced;
    for (const item of held) {
      if (this.remoteSet) this.add(item);
      else this.incoming.push(item);
    }
  }

  countFamily(address, local) {
    // A browser can replace numeric addresses with mDNS names.
    if (typeof address !== "string") return;
    if (address.includes(":")) {
      if (local && /^[23][0-9a-f]{3}:/i.test(address)) this.global6++;
      if (local) this.local6++;
      else this.remote6++;
    } else if (/^\d+\.\d+\.\d+\.\d+$/.test(address)) {
      if (local) this.local4++;
      else this.remote4++;
    } else if (local && /\.local\.?$/i.test(address)) {
      this.masked++;
    }
  }

  counters() {
    const paired = !!this.pairLocal && !!this.pairRemote;
    return {slot: this.k, family: 0, mapped: this.local.has("srflx"), generated: this.generated, received: this.received, added: this.added,
      masked: this.masked, toMapped: this.toMapped, checks6: this.checks6,
      aligned: this.aligned, local4: this.local4, local6: this.local6, global6: this.global6, remote4: this.remote4,
      remote6: this.remote6, skipped: 0, checks: this.checks, requests: this.requests,
      responses: this.responses, succeeded: this.succeeded, paired, nominated: paired,
      selected: this.owner.active === this && this.owner.direct, open: this.dc.readyState === "open"};
  }

  current() {
    return !this.owner.closed && this.owner.routes.get(this.k) === this;
  }

  async answer(sdp) {
    const began = performance.now();
    // Ignore unusable candidates without losing the other paths in this offer.
    sdp = sdp.split(/\r?\n/).filter(line => !/^a=candidate:/i.test(line) ||
      (/ typ (host|srflx|prflx)\b/.test(line) && !/^198\.(18|19)\./.test(line.split(/\s+/)[4]))).join("\r\n");
    await this.pc.setRemoteDescription({type: "offer", sdp});
    if (!this.current()) return;
    this.remoteSet = true;
    for (const candidate of this.incoming.splice(0)) this.add(candidate);
    const answer = await this.pc.createAnswer();
    if (!this.current()) return;
    await this.pc.setLocalDescription(answer);
    if (!this.current()) return;
    this.owner.signal({op: "answer", k: this.k, sdp: answer.sdp,
      processingMs: Math.min(5000, Math.round(performance.now() - began))});
    this.sent = true;
    for (const event of this.outgoing.splice(0)) this.owner.signal(event);
    if (!this.owner.direct) this.owner.update("checking");
  }

  candidate({candidate, mid}) {
    if (this.received >= 48 || typeof candidate !== "string" || !candidate.startsWith("candidate:") ||
        candidate.length > 1024 || typeof mid !== "string" || mid.length > 32 || /[\r\n\0]/.test(candidate + mid)) return;
    const type = candidate.match(/ typ (host|srflx|prflx)\b/)?.[1];
    const address = candidate.split(" ")[4];
    if (!type || /^198\.(18|19)\./.test(address)) return;
    this.received++;
    this.countFamily(address, false);
    this.remote.add(type);
    const item = {candidate, sdpMid: mid || null, sdpMLineIndex: 0};
    if (this.held && type === "srflx" && /^\d+\.\d+\.\d+\.\d+$/.test(address)) {
      if (!this.held.length) {
        const remaining = this.owner.started + 5000 - performance.now();
        this.holdTimer = setTimeout(() => this.release(false), Math.min(2500, Math.max(0, remaining)));
      }
      this.held.push(item);
    } else if (this.remoteSet) this.add(item);
    else this.incoming.push(item);
  }

  add(item) {
    this.pc.addIceCandidate(item).then(() => {
      if (!this.current()) return;
      this.added++;
      this.owner.lastCandidate = performance.now();
    }).catch(() => { this.candidateError = true; });
  }

  checkPair(from, to) {
    let pair;
    try { pair = this.pc.sctp?.transport?.iceTransport?.getSelectedCandidatePair?.(); }
    catch { /* Optional in some browsers. */ }
    const local = pair?.local?.type || from?.candidateType;
    const remote = pair?.remote?.type || to?.candidateType;
    const a = pair?.local?.address || from?.address, b = pair?.remote?.address || to?.address;
    const invalid = type => type && !["host", "prflx", "srflx"].includes(type);
    if (invalid(local) || invalid(remote) || [a,b].some(ip => /^198\.(18|19)\./.test(ip))) {
      this.failed("pair");
      return false;
    }
    if (local && remote) {
      const same = this.pairLocal === local && this.pairRemote === remote;
      this.pairLocal = local;
      this.pairRemote = remote;
      this.localIp = displayIp(a) || displayIp(from?.address) || (same && this.localIp) || "";
      const address = displayIp(b) || displayIp(to?.address) || (same && this.remoteIp) || "";
      if (address !== this.remoteIp && this.owner.active === this && this.owner.direct)
        this.owner.tell({kind: "peerIp", peerIp: address});
      this.remoteIp = address;
      if (address) this.family = address.includes(":") ? 6 : 4;
    }
    return true;
  }

  stats() {
    return this.reading ??= this.readStats();
  }

  async readStats() {
    try {
      const report = await this.pc.getStats();
      if (!this.current()) return;
      const rows = Array.from(report.values());
      const transport = rows.find(s => s.type === "transport" && s.selectedCandidatePairId);
      const pair = report.get(transport?.selectedCandidatePairId) ||
        rows.find(s => s.type === "candidate-pair" && s.nominated && s.state === "succeeded");
      const from = report.get(pair?.localCandidateId), to = report.get(pair?.remoteCandidateId);
      this.network = from?.networkType;
      if (!this.checkPair(from, to)) return;
      this.protocol = from?.protocol;
      // A candidate pair can be frozen or waiting without any UDP checks.
      // Only report a missing reply when the browser exposes both counters.
      const pairs = rows.filter(s => s.type === "candidate-pair");
      if (pairs.length && pairs.every(s => Number.isSafeInteger(s.requestsSent) &&
                                          Number.isSafeInteger(s.responsesReceived))) {
        this.checks = pairs.reduce((sum, s) => sum + s.requestsSent, 0);
        // Stay unknown when the browser hides the corresponding address.
        const sent = test => pairs.reduce((sum, s) =>
          sum + (test(report.get(s.remoteCandidateId)) ? s.requestsSent : 0), 0);
        const visible = key => pairs.every(s => !s.requestsSent || report.get(s.remoteCandidateId)?.[key]);
        this.toMapped = visible("candidateType") ? sent(r => r?.candidateType === "srflx") : undefined;
        this.checks6 = visible("address") ? sent(r => r?.address?.includes(":")) : undefined;
        this.responses = pairs.reduce((sum, s) => sum + s.responsesReceived, 0);
        if (pairs.every(s => Number.isSafeInteger(s.requestsReceived)))
          this.requests = pairs.reduce((sum, s) => sum + s.requestsReceived, 0);
        this.succeeded = pairs.filter(s => s.state === "succeeded").length;
      }
    } catch { /* Keep unavailable diagnostics unknown. */ }
    finally { this.reading = null; }
  }

  failed(reason) {
    if (!this.current()) return;
    if (this.owner.active === this) {
      this.owner.interrupt(reason);
      return;
    }
    this.owner.signal({op: "failed", k: this.k, reason});
    this.close();
    // An independent offer from the same round may still be in transit.
    // Only the host's pause (or our timeout) retires the entire generation.
    if (!this.owner.routes.size) {
      this.owner.reason = reason;
      this.owner.update("checking");
    }
  }

  close() {
    clearTimeout(this.holdTimer);
    this.held = null;
    // Keep only counters and coarse candidate types after the final attempt.
    const counters = this.counters();
    counters.wasSelected = this.owner.active === this;
    this.owner.completedPaths.set(this.k, counters);
    const snapshot = {...counters, local: this.local, remote: this.remote, network: this.network,
      stunError: this.stunError};
    // A late, unused offer must not overwrite evidence of a working path.
    const progress = path => path.paired ? 4 : path.responses > 0 ? 3 :
      path.checks > 0 ? 2 : path.local.has("srflx") ? 1 : 0;
    const previous = this.owner.lastPath;
    if (!previous || this.owner.active === this || progress(snapshot) > progress(previous))
      this.owner.lastPath = snapshot;
    this.owner.routes.delete(this.k);
    this.dc.close();
    this.pc.close();
  }
}
