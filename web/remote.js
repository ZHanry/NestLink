
"use strict";

let identity, channel, host, challenge, stun = "", recovering = false, resumeDeadline, proofDeadline;
let stunHint = "", stun6 = "", desktopState = "";
const qualityNames = new Map([[8, "高清"], [14, "超清"], [30, "原画"]]);
let preferredFps = 60, preferredMbps = 14;
$("frame-rate").onchange = $("video-quality").onchange = () => {
  const fps = Number($("frame-rate").value), mbps = Number($("video-quality").value);
  if (channel?.connected && !recovering && !locked && !desktopState &&
      [30, 60, 90, 120, 144].includes(fps) && qualityNames.has(mbps)) {
    channel.targetFps = preferredFps = fps;
    channel.mbps = preferredMbps = mbps;
    channel.tell({kind: "video", fps, mbps});
    screenCanvas.focus();
  }
  access();
};
let inputGrant = "", inputSequence = 0;
let shownFrame = 0;
const forwardedKeys = new Set(), heldButtons = new Set();
let firstFrame = false, moveHandle = 0, nextMove, control = false, locked = false, screens = 1, monitor = 0, lastFrame = 0;
const screenCanvas = $("screen");
const context = screenCanvas.getContext("2d", {alpha: false});

function showHistory(entries) {
  if (!Array.isArray(entries) || session) return;
  const box = element("div");
  const reasons = {pending: "等待确认", denied: "已拒绝", timeout: "超时", closed: "已结束",
    hevc_encoder: "被控端无法编码 H.265", hevc_decoder: "控制端无法解码 H.265",
    connected: "已连接", revoked: "已撤销", disabled: "已暂停", restart: "服务重启", disconnect: "断开"};
  const time = n => new Date(n * 1000).toLocaleString();
  if (!entries.length) box.append(element("p", "没有更多访问记录"));
  for (const row of entries) {
    const card = element("div", undefined, "audit");
    const mode = row.files_only ? " · 文件传输" : row.accepted ? (row.control ? " · 可操作" : " · 仅查看") : "";
    const who = (row.viewer_user === "@guest" ? "免登录访客" : row.viewer_user + " · " + row.viewer_name) + " → " + row.host_name;
    card.append(element("b", who), element("small", time(row.requested) + " · " + (reasons[row.reason] || "已结束") + mode),
      element("small", (row.temporary ? "临时协助" : row.web ? "网页" : "Windows") +
        (row.ended ? " · 结束于 " + time(row.ended) : "")));
    box.append(card);
  }
  const actions = [button("关闭", hideModal)];
  if (entries.length === 40) actions.push(button("更早记录", () => send("history", {before: entries.at(-1).cursor})));
  modal("远控访问记录", box, actions);
}

let checkingVideo;
async function canDecodeVideo() {
  if (!window.VideoDecoder?.isConfigSupported || !window.EncodedVideoChunk) return false;
  try {
    const support = await VideoDecoder.isConfigSupported({
      codec: "hvc1.1.6.L93.B0", codedWidth: 1280, codedHeight: 720, optimizeForLatency: true
    });
    return support.supported;
  } catch { return false; }
}

let filesOnly = false, filesReady = false;

async function ask(d, files = false) {
  const guest = !token && d.code && assistAttempt;
  if ((!ready && !guest) || session || waiting || checkingVideo || (files && d.code)) return;
  if (!files) {
    const request = checkingVideo = {socket};
    modal("正在连接", "正在检查 H.265 解码支持…", [button("取消请求", end)], end);
    const supported = await canDecodeVideo();
    if (checkingVideo !== request) return;
    checkingVideo = null;
    hideModal();
    if ((!ready && !guest) || request.socket !== socket || session || waiting) return;
    if (!supported) { toast(message("hevc_decoder")); return; }
  }
  challenge = nonce();
  const accessMode = d.code ? assistAttempt?.requested ? "password" : "consent" : undefined;
  if (!guest && !send("ask", {id: d.id, code: d.code, access: accessMode, nonce: challenge, filesOnly: files})) return;
  waiting = true;
  filesOnly = files;
  host = d;
  logEvents = [];
  logBegin = performance.now();
  mark(filesOnly ? "发起文件传输" : "发起远控");
  const note = element("p", d.code ? "请与对方核对安全码。" : "正在与 " + d.name + " 建立安全连接…");
  if (d.code) {
    const code = element("b");
    code.id = "safety";
    note.append(code);
  }
  if (assistAttempt?.requested) note.textContent = "密码正确后会直接连接。";
  modal(assistAttempt?.requested ? "正在验证控制密码" : d.code ? "等待对方确认" : "正在连接",
    note, [button("取消请求", end)], end);
  if (assistAttempt) {
    const current = assistAttempt;
    current.deadline = setTimeout(() => {
      if (current === assistAttempt && waiting) failedAssist("timeout");
    }, 45000);
    if (guest) {
      try { await openGuest(current); }
      catch { if (current === assistAttempt) failedAssist("offline"); }
    }
  }
}

function waitingFor(j) {
  if (!waiting || (j.temporary && j.access !== (assistAttempt?.requested ? "password" : "consent")) ||
      (visiting && (!j.temporary || j.user !== "@remote")) || Boolean(j.filesOnly) !== filesOnly || (filesOnly && j.temporary) || (!j.temporary && j.user !== state.user) || (host.id && host.id !== j.id) || Boolean(host.code) !== j.temporary) {
    send("end", {sid: j.sid});
    if (waiting) closeViewer("identity");
    return;
  }
  session = j.sid;
  host = j;
  if (j.temporary) safetyCode(identity.publicKey, j.publicKey, session).then(code => {
    if (session === j.sid && $("safety")) $("safety").textContent = "请核对安全码  " + code;
  });
}

let clockRetry;
// Discard old pixels and pressed keys at once. Only defer the progress
// label for a live Windows surface change, never an action or a failure.
let switchingDesktop;
function cancelHandoff() {
  clearTimeout(switchingDesktop?.timer);
  switchingDesktop = null;
}
function handoff(current, message) {
  const deadline = switchingDesktop?.deadline ?? performance.now() + 900;
  cover("");
  const pending = switchingDesktop = {deadline};
  pending.timer = setTimeout(() => {
    if (switchingDesktop === pending && current === channel && current.connected && !recovering && !firstFrame)
      $("cover").textContent = message;
  }, Math.max(0, deadline - performance.now()));
}
function cover(message) {
  cancelHandoff();
  clockRetry = null;
  if (forwardedKeys.size || heldButtons.size) releaseInput();
  firstFrame = false;
  revealBall();
  clearPointer();
  showFrameCursor(false);
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  const refocus = $("cover").contains(document.activeElement);
  $("cover").textContent = message;
  $("cover").hidden = false;
  $("frame-status").textContent = "";
  if (refocus) screenCanvas.focus({preventScroll: true});
}

// The clock runs on the user's desktop on some Windows versions. Never
// expose that desktop, or give the browser a general input grant to it.
const waitingForLogin = "正在打开 Windows 登录界面…";
// After an automatic wake, Windows may return to the clock. Only a fresh
// physical Space pair, on this cover, can spend the single-use retry.
function signInPrompt(current, ticket) {
  cover("按空格键继续 Windows 登录");
  clockRetry = {current, ticket, down:false};
  screenCanvas.focus({preventScroll:true});
}

function pathMessage() {
  const path = channel.lastPath;
  const noReply = path?.local.has("srflx") && channel.info.stun === "mapped" &&
    path.checks > 0 && path.responses === 0 && !path.paired;
  const retry = filesOnly ? "可点「重新连接」。" : "可在「连接质量」中重试。";
  return !channel.authenticated ? "正在验证设备密钥…"
    : channel.stage === "relay_off" ? "管理员未开启中转，请改用自动或仅直连。"
    : channel.stage === "relay_failed" ? "中转连接失败，请检查网络。" + retry
    : channel.stage === "relaying" ? "正在连接服务器中转…"
    : channel.stage === "disabled" ? (channel.unsupported ? "当前浏览器不支持直连" : "对方所选网卡不可用")
    : channel.stage === "failed" && noReply ? "直连失败。双方已获得映射，但浏览器未收到 UDP 回应。检查网络后" + retry
    : channel.stage === "failed" ? "直连失败。请检查双方网络是否允许 UDP。" + retry
    : channel.stage === "retry" ? "直连中断，正在重试…"
    : "正在直连 · " + (iceStages[channel.stage] || "协商中");
}

const linkSignal = new LinkSignal();
const signalText = {off: "", waiting: "正在连接", good: "网络正常",
  poor: "网络较弱，画质保持不变，画面可能卡顿"};
let shownSignal = "";
function drawSignal() {
  const live = Boolean(channel?.connected);
  const broken = Boolean(recovering) || ["retry", "failed", "disabled", "relay_failed", "relay_off"].includes(channel?.stage);
  const state = linkSignal.update({key: filesOnly ? null : session || null, live, broken,
    weak: channel?.info?.weak, rtt: channel?.info?.rtt,
    heardAt: channel?.relay?.last || channel?.active?.last}, performance.now());
  const next = state + (broken ? "!" : "");
  if (next === shownSignal) return;
  shownSignal = next;
  $("quality").dataset.signal = state;
  $("quality").title = broken ? "连接中断" : signalText[state];
  $("weak-badge").textContent = state === "poor" && !broken ? signalText.poor : "";
}
setInterval(drawSignal, 500);

function access() {
  drawSignal();
  const state = channel?.relay?.active ? "中转 · 服务器" : channel?.connected ? (channel.info.lan === true ? "直连 · 局域网" : "直连 · UDP P2P")
    : channel?.stage === "relaying" ? "正在中转" : channel?.stage === "relay_failed" ? "中转失败" :
      channel?.stage === "relay_off" ? "中转未开启" : channel?.stage === "disabled" ? "无法直连" : channel?.stage === "failed" ? "直连失败" :
      channel?.stage === "retry" ? "等待重试" : "正在直连";
  if (channel?.authenticated) {
    clearTimeout(proofDeadline);
    if (channel.stage !== channel.lastPhase) {
      channel.lastPhase = channel.stage;
      mark(Object.hasOwn(iceStages, channel.stage) ? iceStages[channel.stage] : "协商",
           channel.generation);
      if (["direct", "relay", "failed", "retry", "disabled"].includes(channel.stage)) {
        const paths = channel.pathStats();
        const sum = key => paths.reduce((total, p) => total + p[key], 0);
        send("path", {sid: session, stage: channel.stage, round: channel.generation,
          reason: Object.hasOwn(iceReasons, channel.reason) ? channel.reason : "",
          family: channel.active?.family, mapped: paths.some(p => p.mapped), generated: sum("generated"),
          received: sum("received"), added: sum("added"), paths,
          paired: paths.some(p => p.paired), open: paths.some(p => p.open)});
      }
    }
  }
  if (filesOnly) {
    if (channel && !channel.connected) {
      filesReady = false;
      pickedFor = null;
      if (exchange || downloadUrl) clearTransfer("连接中断，未完成");
    }
    drawFiles();
    return;
  }
  if (channel && !channel.connected && !recovering) {
    cancelAnimationFrame(moveHandle);
    moveHandle = inputSequence = lastFrame = shownFrame = monitor = 0;
    inputGrant = desktopState = "";
    control = locked = false;
    screens = 1;
    resetOptions(true);
    if (exchange || downloadUrl || activeDialog?.isConnected) clearTransfer();
    $("transfer").disabled = true;
    const text = pathMessage();
    if (firstFrame || $("cover").textContent !== text) cover(text);
  }
  $("access").textContent = recovering ? "正在重连" : !channel?.connected ? state :
    desktopState === "console" ? "Windows 登录 · " + state :
    locked ? (desktopState === "secure" ? "等待系统确认" : desktopState === "display" ? "恢复显示" : "等待解锁") :
    (control ? "可操作" : "仅查看") + " · " + state;
  $("access").classList.toggle("direct", Boolean(channel?.direct));
  $("access").classList.toggle("relay", Boolean(channel?.relay?.active));
  $("frame-rate").value = String(preferredFps);
  $("video-quality").value = String(preferredMbps);
  $("video-quality").disabled = $("frame-rate").disabled = !channel?.connected || recovering || locked || Boolean(desktopState);
  $("quality").disabled = !channel || recovering;
  if (!$("quality-panel").hidden) drawQuality();
  drawControls();
}

function suspendViewer(id) {
  if (visiting || assistAttempt?.requested) {
    closeViewer("disconnect");
    toast(message("disconnect"));
    return;
  }
  if (session !== id || waiting) { send("end", {sid: id}); return; }
  if (filesOnly) { closeViewer("disconnect"); toast("网络中断，文件传输已结束。"); return; }
  desktopState = "";
  recovering = true;
  resetOptions(true);
  showPanel(null);
  toggleQuality(false);
  clearTransfer();
  control = false;
  channel?.close();
  channel = null;
  clearTimeout(proofDeadline);
  clearTimeout(resumeDeadline);
  resumeDeadline = setTimeout(end, 90000);
  cover("网络中断，正在恢复加密会话…");
  access();
  if (ready) {
    challenge = nonce();
    send("resume", {sid: id, nonce: challenge});
  }
}

async function startViewer(j) {
  if (j.role !== "viewer" || Boolean(j.filesOnly) !== filesOnly || (filesOnly && (j.control || j.temporary)) ||
      (!waiting && !recovering) || session !== j.sid || j.id !== host?.id ||
      host.publicKey !== j.publicKey || j.user !== host.user || j.temporary !== host.temporary || j.viewerNonce !== challenge) {
    send("end", {sid: j.sid});
    closeViewer();
    return;
  }
  if (assistAttempt?.requested) {
    const proof = assistAttempt;
    let valid = false;
    try { valid = await proof.verify?.(j); } catch { /* closed or invalid */ }
    if (proof !== assistAttempt || !waiting || session !== j.sid) return;
    if (!valid) {
      send("end", {sid: j.sid});
      failedAssist("identity");
      return;
    }
    proof.verify = null;
  }
  if (assistAttempt) clearTimeout(assistAttempt.deadline);
  if (visiting) $("login").inert = true;
  clearTimeout(resumeDeadline);
  recovering = waiting = locked = control = false;
  desktopState = "";
  monitor = lastFrame = shownFrame = 0;
  screens = 1;
  resetOptions(true);
  hideModal();
  clearTimeout(toastTimer);
  $("toast").hidden = true;
  $("workspace").inert = true;
  if (filesOnly) openFiles(j.name);
  else {
    $("viewer").hidden = false;
    syncFullscreen();
    $("peer").textContent = j.name;
    cover("正在验证设备密钥…");
    $("screen").focus();
  }
  const fail = () => {
    if (channel !== current) return;
    end();
    toast(message("identity"));
  };
  const current = channel = new SecureChannel(session, data => {
    if (ready && channel === current && socket?.readyState === WebSocket.OPEN) socket.send(data);
  }, data => remoteData(current, data), fail, access);
  proofDeadline = setTimeout(fail, 12000);
  current.start(identity, state.me, j, stun, stunHint, stun6, assistAttempt?.route || routePreference(), relayAllowed).catch(fail);
  current.targetFps = preferredFps;
  current.mbps = preferredMbps;
  access();
}

function receiveRemote(buffer) {
  if (buffer.byteLength <= 43 || buffer.byteLength > 32811) return;
  if (decode.decode(new Uint8Array(buffer, 0, 19)) === "R" + session + "S2")
    channel?.receive(new Uint8Array(buffer, 19));
}

async function remoteData(current, data) {
  if (current !== channel || !current.connected || recovering || $(filesOnly ? "file-session" : "viewer").hidden) return;
  if (filesOnly) {
    if (data[0] === 66) { receiveBlock(data); return; }
    if (data[0] !== 74) return; // video is never decoded here
    const j = JSON.parse(decode.decode(data.subarray(1)));
    if (j.kind === "rights") fileRights(current, j);
    else if (["offer", "accept", "cancel", "receipt"].includes(j.kind)) return transferEvent(j);
    return;
  }
  if (data[0] === 66) { receiveBlock(data); return; }
  if (data[0] === 74) {
    const j = JSON.parse(decode.decode(data.subarray(1)));
    if (j.kind === "curtain") {
      if (!locked || !control || desktopState !== "locked" || inputGrant ||
          host?.temporary !== false || host.user !== state.user) return;
      if (j.ticket === "") cover(waitingForLogin);
      else if (typeof j.ticket === "string" && /^[a-f0-9]{32}$/.test(j.ticket))
        signInPrompt(current, j.ticket);
      return;
    }
    if (["offer","accept","cancel","receipt"].includes(j.kind)) return transferEvent(j);
    if (j.kind === "pointer") {
      if (control && !locked && !desktopState && j.screen === monitor) receivePointer(j);
      return;
    }
    if (j.kind === "rights") {
      if (j.filesOnly) throw new Error("identity");
      current.helloAttempts = 0;
      mark(j.locked ? "桌面暂停" : j.desktop === "console" ? "Windows 登录" : "桌面权限已更新");
      clearPointer();
      current.observedIp = displayIp(j.peerIp);
      clearTimeout(proofDeadline);
      const wasLocked = locked;
      control = j.control === true;
      locked = j.locked === true;
      cancelAnimationFrame(moveHandle);
      moveHandle = inputSequence = 0;
      forwardedKeys.clear();
      heldButtons.clear();
      inputGrant = locked || !control ? "" : j.grant || "";
      if (!locked && control && !/^[a-f0-9]{16}$/.test(inputGrant)) throw new Error("identity");
      const next = typeof j.desktop === "string" ? j.desktop : "";
      if (next === "console" && (!control || locked || host?.temporary !== false || host.user !== state.user))
        throw new Error("identity");
      if (locked || desktopState !== next) {
        shownFrame = 0;
        current.video?.reset();
        firstFrame = false;
      }
      const returning = !locked && !next && (desktopState === "console" || desktopState === "locked");
      desktopState = next;
      resetOptions(locked || !!desktopState);
      if (locked || desktopState) showPanel(null);
      if (locked || desktopState) {
        screens = 1;
        monitor = 0;
      }
      if (Number.isSafeInteger(j.first) && j.first > lastFrame && j.first <= 2147483647)
        lastFrame = j.first - 1;
      if (wasLocked && !locked) current.tell({kind: "keyframe"});
      if (locked || desktopState) clearTransfer();
      else updateTransfer();
      if (returning || (!locked && !firstFrame && !next && switchingDesktop))
        handoff(current, "正在返回桌面…");
      else if ((!locked && !firstFrame && next === "console") ||
               (locked && next === "locked" && j.lockState === "waiting"))
        handoff(current, waitingForLogin);
      else if (locked || !firstFrame) cover(!locked ? "等待画面…" :
        desktopState === "secure" ? "请在对方电脑完成系统确认，随后自动继续" :
        desktopState === "display" ? "暂时无法获取显示画面，正在重试" :
        desktopState === "offline" ? "对方已切换用户，等待原会话恢复" :
        j.lockState === "service" ? "锁屏服务暂不可用，正在自动恢复…" :
        j.lockState === "waiting" ? waitingForLogin :
        j.lockState === "system" ? "请在对方电脑完成系统确认，随后自动继续" :
        j.lockState === "off" ? "被控电脑已锁屏，本机解锁后自动继续" :
        j.lockState === "authorization" ? "当前 Windows 会话未授权，需在本机解锁" :
        "对方电脑已锁屏，解锁后自动继续");
      access();
    }
    if (j.kind === "settingsState") receiveOptions(j);
    const changed = j.revision !== displayInfo?.revision || j.screen !== monitor;
    if (j.kind === "display" && receiveDisplays(j)) {
      screens = j.count;
      // A new video path can deliver the IDR ahead of the display message.
      // Never erase that frame or show a late frame from the old screen.
      const first = Number.isInteger(j.first) && j.first > 0 && j.first <= 2147483647 ? j.first : 0;
      if (!first || first > lastFrame) {
        // On unlock the media thread can publish the display before rights.
        // Retain its coordinates without overwriting a live clock prompt.
        if (!locked && !desktopState && changed) {
          // A deferred list can arrive after decode() but before its output
          // callback. Keep the new monitor's pending frame, even on a still
          // desktop. The serial floor below still rejects previous pictures.
          const video = current.video;
          if (!first || video?.screen !== j.screen || video.serial < first || !video.pending.size)
            video?.reset();
          shownFrame = 0;
          if (!switchingDesktop) cover("正在切换屏幕…");
        }
        monitor = j.screen;
        if (first) lastFrame = first - 1;
      }
      access();
    }
    return;
  }
  if (data[0] === 86 && !locked) {
    current.video ??= new RemoteVideo(current);
    current.video.push(data);
  }
}

// The first 13 RBSP bytes of a Main SPS contain profile_tier_level.
// WebCodecs takes the RFC 6381 string and in-band Annex B parameter sets.
function hevcCodec(bytes, start) {
  const sps = [];
  for (let i = start; sps.length < 13 && i < bytes.length; ++i) {
    if (i >= start + 2 && !bytes[i-1] && !bytes[i-2]) {
      if (bytes[i] <= 2) return;
      if (bytes[i] === 3) continue; // emulation prevention
    }
    sps.push(bytes[i]);
  }
  if (sps.length !== 13) return;
  const space = ["", "A", "B", "C"][sps[1] >> 6];
  let compatibility = 0;
  for (let i = 5; i >= 2; --i)
    for (let bit = 0; bit < 8; ++bit)
      compatibility = (compatibility << 1) | ((sps[i] >> bit) & 1);
  const tier = sps[1] & 32 ? "H" : "L";
  const constraints = sps.slice(6, 12);
  while (constraints.at(-1) === 0) constraints.pop();
  return "hvc1." + space + (sps[1] & 31) + "." + (compatibility >>> 0).toString(16).toUpperCase() +
    "." + tier + sps[12] + constraints.map(b => "." + b.toString(16).padStart(2, "0").toUpperCase()).join("");
}

// One HEVC access unit per packet. An IDR must start a new decoder by itself.
function hevcUnit(bytes, key) {
  let vps = false, codec, pps = false, idr = false, delta = false;
  for (let i = 0; i + 2 < bytes.length; ++i) {
    if (bytes[i] || bytes[i+1] || bytes[i+2] !== 1) continue;
    i += 3;
    if (i + 1 >= bytes.length || (bytes[i] & 128) || !(bytes[i+1] & 7)) return;
    const kind = bytes[i] >> 1;
    if (kind === 32) vps = true;
    if (kind === 33) {
      codec = hevcCodec(bytes, i + 2);
      if (!codec) return;
    }
    if (kind === 34) pps = true;
    if (kind === 19 || kind === 20) idr = true;
    if (kind <= 9) delta = true;
  }
  return key ? vps && pps && idr && !delta && codec : delta && !idr && !vps && !pps && !codec;
}

class RemoteVideo {
  constructor(owner) {
    this.owner = owner;
    this.serial = this.failures = this.decodeFailures = this.goodDeltas = 0;
    this.pending = new Map();
    this.requestAfter = 0;
    this.repeat = 500;
  }

  reset() {
    clearTimeout(this.retry);
    clearTimeout(this.watchdog);
    this.pending.clear();
    if (this.decoder?.state !== "closed") this.decoder?.close();
    this.decoder = null;
    this.serial = 0;
  }

  active() {
    return this.owner === channel && this.owner.video === this && this.owner.connected && !locked && !recovering;
  }

  repair(failed = false) {
    this.reset();
    if (!this.active()) return;
    if (failed) {
      this.goodDeltas = 0;
      if (++this.failures >= 3 || ++this.decodeFailures >= 5) {
        end("hevc_decoder");
        toast(message("hevc_decoder"));
        return;
      }
    }
    // A quiet desktop may never send another frame if the request is throttled.
    const now = performance.now();
    if (now >= this.requestAfter) {
      this.requestAfter = now + this.repeat;
      this.repeat = Math.min(this.repeat * 2, 2000);
      this.owner.tell({kind: "keyframe"});
    }
    this.retry = setTimeout(() => this.repair(), this.requestAfter - now);
  }

  waitForOutput(decoder) {
    clearTimeout(this.watchdog);
    this.watchdog = setTimeout(() => {
      if (this.decoder === decoder && this.active() && this.pending.size)
        this.repair(!document.hidden);
    }, 3000);
  }

  push(packet) {
    if (packet.length <= 11) return this.repair(true);
    const header = new DataView(packet.buffer, packet.byteOffset, 11);
    const serial = header.getUint32(1), screen = packet[5], flags = packet[6], key = Boolean(flags & 1);
    const w = header.getUint16(7), h = header.getUint16(9);
    const padded = Boolean(flags & 16), codedWidth = padded ? (w + 7) & ~7 : w;
    if (!serial || serial > 2147483647 || screen >= 16 || (flags & 0xe4) !== 4 || w < 2 || h < 2 ||
        w % 2 || h % 2 || codedWidth > 3840 || h > 3840 || codedWidth * h > 8294400 ||
        (padded && (!(flags & 2) || codedWidth === w))) return this.repair(true);
    if (serial <= lastFrame || serial <= this.serial) return;
    const gap = serial !== this.serial + 1 || this.screen !== screen || this.width !== w ||
      this.codedWidth !== codedWidth || this.height !== h;
    if (!key && (gap || !this.decoder || this.pending.size >= 16)) return this.repair();
    const bytes = packet.subarray(11);
    const codec = hevcUnit(bytes, key);
    if (!codec) return this.repair(true);
    try {
      if (key && (!this.decoder || gap || codec !== this.codec || this.pending.size >= 4)) {
        this.reset();
        this.width = w;
        this.codedWidth = codedWidth;
        this.height = h;
        this.screen = screen;
        this.codec = codec;
        const decoder = this.decoder = new VideoDecoder({
          output: frame => {
            try {
              if (this.decoder !== decoder || !this.active()) return;
              const id = Math.round(frame.timestamp / 33333);
              const shown = this.pending.get(id);
              for (const n of this.pending.keys()) if (n <= id) this.pending.delete(n);
              if (!this.pending.size) clearTimeout(this.watchdog);
              else this.waitForOutput(decoder);
              if (!shown || id <= lastFrame) return;
              if (frame.displayWidth !== codedWidth || frame.displayHeight !== h ||
                  (padded && (frame.visibleRect?.width !== codedWidth || frame.visibleRect.height !== h)))
                return this.repair(true);
              const resized = screenCanvas.width !== w || screenCanvas.height !== h;
              if (resized) {
                screenCanvas.width = w;
                screenCanvas.height = h;
              }
              // Discard only the encoder's replicated columns. Stretching
              // the coded width into w would blur 1:1 text and move clicks.
              context.drawImage(frame, 0, 0, w, h, 0, 0, w, h);
              this.failures = 0;
              this.repeat = 500;
              if (!(shown.flags & 1) && ++this.goodDeltas >= 30) this.decodeFailures = 0;
              this.hardware = Boolean(shown.flags & 2);
              this.owner.frames++;
              const first = !firstFrame;
              if (first) {
                cancelHandoff();
                mark("首帧已显示");
              }
              firstFrame = true;
              const switched = monitor !== screen;
              monitor = screen;
              lastFrame = shownFrame = id;
              $("cover").hidden = true;
              showFrameCursor(Boolean(shown.flags & 8), first || resized);
              $("frame-status").textContent = w + " × " + h;
              this.owner.tell({kind: "seen", frame: id, heldMs: Math.floor(performance.now() - shown.at)});
              if (first || switched) {
                drawControls();
                revealBall();
              }
            } catch { this.repair(true); }
            finally { frame.close(); }
          },
          error: error => {
            // A background tab can lose the decoder to resource pressure.
            if (this.decoder === decoder) this.repair(error.name !== "QuotaExceededError");
          }
        });
        decoder.configure({codec, codedWidth, codedHeight: h, optimizeForLatency: true});
      }
      this.serial = serial;
      if (!this.pending.size) this.waitForOutput(this.decoder);
      this.pending.set(serial, {flags, at: performance.now()});
      if (packet.length >= 96 * 1024) this.owner.tell({kind: "delivered", frame: serial});
      this.decoder.decode(new EncodedVideoChunk({
        type: key ? "key" : "delta", timestamp: serial * 33333, data: bytes
      }));
    } catch { this.repair(true); }
  }
}

function end(reason) {
  if (session) send("end", {sid: session, reason: reason === "hevc_decoder" ? reason : undefined});
  closeViewer();
}
function closeViewer(reason = "") {
  cancelHandoff();
  keepReport(reason);
  if ((session || waiting || checkingVideo) && $("modal").open) hideModal();
  forwardedKeys.clear();
  heldButtons.clear();
  resetOptions(true);
  desktopState = "";
  toggleQuality(false);
  clearTransfer();
  clearTimeout(proofDeadline);
  clearTimeout(resumeDeadline);
  channel?.close();
  channel = host = null;
  closeFiles();
  inputGrant = "";
  checkingVideo = null;
  clearPointer();
  showFrameCursor(false);
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  $("viewer").hidden = true;
  syncFullscreen();
  $("workspace").inert = false;
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  firstFrame = waiting = recovering = control = false;
  session = "";
  finishAssist();
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
}
function input(kind, args = {}, repeat = false) {
  if (!channel?.connected || !control || locked || !session || waiting || !firstFrame || !inputGrant) return;
  if (desktopState !== "console" && displayInfo?.screen !== monitor) return;
  if (kind === "button") {
    if (!args.down && !heldButtons.delete(args.button)) return;
    if (args.down) heldButtons.add(args.button);
  }
  if (kind === "key") {
    // Auto-repeat may outlive the clock, the first video frame or a grant.
    const id = args.key + (args.extended ? 256 : 0);
    if ((!args.down || repeat) && !forwardedKeys.has(id)) return;
    if (args.down) forwardedKeys.add(id);
    else forwardedKeys.delete(id);
  }
  channel.tell({kind, screen: monitor, revision: displayInfo?.revision || 0, frame: shownFrame,
    grant: inputGrant, sequence: ++inputSequence, ...args});
}
// Only hide the local pointer over pixels that contain the remote pointer.
// Changing permissions alone does not change the last picture on screen.
let frameCursor = false, pointerPosition, cursorStyle = "", cursorBlob, cursorImage, cursorGeneration = 0;
const systemCursors = ["default", "text", "pointer", "wait", "progress", "crosshair",
  "ns-resize", "ew-resize", "nwse-resize", "nesw-resize", "move", "not-allowed", "help", "default"];
function updateCursor() {
  const inside = pointerPosition && point(pointerPosition, true);
  const custom = inside || (pointerPosition && screenCanvas.hasPointerCapture(pointerPosition.pointerId));
  screenCanvas.style.cursor = frameCursor && inside ? "none" : custom && control && !locked && firstFrame ? cursorStyle : "";
}
function clearPointer(style = "") {
  ++cursorGeneration;
  cursorStyle = style;
  updateCursor();
  if (cursorBlob) URL.revokeObjectURL(cursorBlob);
  cursorBlob = cursorImage = null;
}
// Decode only the application's bounded BGRA run lengths. Never accept a URL,
// cursor file or CSS from a peer. The resulting PNG is created in this tab.
function pointerPixels({w,h,x,y,scale,dpi,span,data}) {
  if (![w,h,x,y,scale,dpi,span].every(Number.isInteger) || w < 1 || h < 1 || w > 128 || h > 128 ||
      x < 0 || y < 0 || x >= w || y >= h || scale < 1 || scale > 64 || (scale & (scale-1)) ||
      dpi < 96 || dpi > 960 || span < 1 || span > 32768 || typeof data !== "string" ||
      data.length > 15020) return;
  let bytes;
  try { bytes = atob(data); } catch { return; }
  if (bytes.length > 11264) return;
  const image = new ImageData(w,h);
  let transparent = true, at = 0;
  for (let i = 0; i < bytes.length;) {
    const token = bytes.charCodeAt(i++), repeat = token >= 128;
    const n = repeat ? token - 126 : token + 1;
    const length = repeat ? 4 : n * 4;
    if (i + length > bytes.length || at + n * 4 > image.data.length) return;
    for (let pixel = 0; pixel < n; ++pixel) {
      const offset = repeat ? i : i + pixel * 4;
      for (const component of [2,1,0,3]) image.data[at++] = bytes.charCodeAt(offset + component);
      if (image.data[at-1]) transparent = false;
    }
    i += length;
  }
  if (at === image.data.length && !transparent) return image;
}
function receivePointer(message) {
  const {shape,w,h,x,y,dpi,scale} = message;
  if (!Number.isInteger(shape)) return;
  if (shape >= 0 && shape < systemCursors.length) return clearPointer(systemCursors[shape]);
  if (shape === -1) return clearPointer("crosshair");
  if (shape !== -2) return;
  // A repeat can cross an asynchronous encode of another shape. Keep the
  // decoded image and invalidate any newer, unfinished canvas callback.
  if (cursorImage && cursorImage.w === w && cursorImage.h === h &&
      cursorImage.x === x && cursorImage.y === y && cursorImage.dpi === dpi &&
      cursorImage.scale === scale && cursorImage.data === message.data) {
    ++cursorGeneration;
    return;
  }
  const image = pointerPixels(message);
  if (!image) return;
  const source = document.createElement("canvas");
  source.width = w;
  source.height = h;
  source.getContext("2d").putImageData(image,0,0);
  const edge = Math.max(w,h);
  const ratio = Math.min(128 / edge, Math.max(scale * 96 / dpi, Math.min(scale, 32 / edge)));
  const out = document.createElement("canvas");
  out.width = Math.max(1, Math.round(w * ratio));
  out.height = Math.max(1, Math.round(h * ratio));
  out.getContext("2d").drawImage(source,0,0,out.width,out.height);
  const revision = ++cursorGeneration;
  out.toBlob(blob => {
    if (!blob || revision !== cursorGeneration || !control || locked || desktopState || recovering) return;
    const hot = (pos, n, length) => Math.min(length-1, Math.floor((pos+.5)*length/n));
    const url = URL.createObjectURL(blob);
    clearPointer(`url("${url}") ${hot(x,w,out.width)} ${hot(y,h,out.height)}, default`);
    cursorBlob = url;
    cursorImage = {w,h,x,y,dpi,scale,data:message.data};
  });
}
function showFrameCursor(embedded, refresh = false) {
  if (embedded === frameCursor && !refresh) return;
  frameCursor = embedded;
  updateCursor();
}
function trackPointer(event) {
  if (!event.isPrimary || event.pointerType === "touch") return;
  pointerPosition = event.type === "pointerleave" ? null : event;
  if (frameCursor || cursorStyle) updateCursor();
}
for (const type of ["pointerenter", "pointermove", "pointerleave"])
  screenCanvas.addEventListener(type, trackPointer);
new ResizeObserver(updateCursor).observe(screenCanvas);

function point(event, strict = false) {
  const r = screenCanvas.getBoundingClientRect();
  const fit = Math.min(r.width / screenCanvas.width, r.height / screenCanvas.height);
  const w = screenCanvas.width * fit, h = screenCanvas.height * fit;
  const x = event.clientX - r.left - (r.width - w) / 2;
  const y = event.clientY - r.top - (r.height - h) / 2;
  if ((!w || !h) || ((strict || !screenCanvas.hasPointerCapture(event.pointerId)) &&
      (x < 0 || y < 0 || x >= w || y >= h))) return;
  const scale = (v) => Math.round(Math.max(0, Math.min(1, v)) * 65535);
  return { x: scale(x / w), y: scale(y / h) };
}
screenCanvas.addEventListener("pointermove", (event) => {
  if (!event.isPrimary) return;
  const position = point(event);
  if (!position) return;
  nextMove = position;
  if (!moveHandle) moveHandle = requestAnimationFrame(() => {
    moveHandle = 0;
    input("move", nextMove);
  });
});
for (const type of ["pointerdown", "pointerup"]) screenCanvas.addEventListener(type, (event) => {
  if (!event.isPrimary || event.button < 0 || event.button > 2) return;
  event.preventDefault();
  const position = point(event);
  if (!position) return;
  const down = type === "pointerdown";
  if (down) {
    screenCanvas.focus();
    screenCanvas.setPointerCapture(event.pointerId);
  }
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
  input("button", { ...position, button: event.button, down });
});
screenCanvas.addEventListener("contextmenu", (event) => event.preventDefault());
screenCanvas.addEventListener("wheel", (event) => {
  event.preventDefault();
  if (event.deltaY) input("wheel", { delta: event.deltaY < 0 ? 120 : -120 });
}, { passive: false });
for (const type of ["keydown", "keyup"]) screenCanvas.addEventListener(type, (event) => {
  if (event.key === "F11" || (event.key === "Escape" && document.fullscreenElement)) return;
  event.preventDefault();
  if (event.key === " " && clockRetry && locked) {
    if (event.isTrusted && !event.repeat && type === "keydown") clockRetry.down = true;
    if (type === "keyup" && event.isTrusted && clockRetry.down && clockRetry.current === channel &&
        channel.connected && control && !recovering && desktopState === "locked" && !inputGrant &&
        host?.temporary === false && host.user === state.user && session) {
      channel.tell({kind:"showLogin", ticket:clockRetry.ticket});
      cover(waitingForLogin);
    }
    return;
  }
  if (event.keyCode >= 8 && event.keyCode <= 254)
    input("key", { key: event.keyCode, down: type === "keydown", extended: event.location === 2 }, event.repeat);
});
function releaseInput() {
  if (clockRetry) clockRetry.down = false;
  forwardedKeys.clear();
  heldButtons.clear();
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
  input("reset");
}
for (const type of ["blur", "pointercancel"]) screenCanvas.addEventListener(type, releaseInput);
window.addEventListener("blur", releaseInput);
window.addEventListener("pagehide", () => { if (session) end(); });

// The visible panel and clipboard share a whitelist. Never serialize a raw
// RTCStatsReport, SDP, candidate, account, browser error or peer-supplied text.
const iceStages = {
  waiting: "等待对端", signaling: "交换连接描述", gathering: "收集候选",
  checking: "ICE 连通性检查", channel: "建立数据通道", heartbeat: "验证双向心跳",
  relay: "服务器中转已连接", relaying: "正在连接中转", relay_failed: "中转失败", relay_off: "中转未开启",
  direct: "双向心跳正常", retry: "等待重试", failed: "直连失败，已停止重试", disabled: "直连不可用"
};
const iceReasons = {
  ice: "ICE 未找到可用路径", sdp: "连接描述无效", candidate: "候选不可用", channel: "数据通道中断",
  heartbeat: "心跳超时", quality: "持续高延时", stalled: "直连数据传输中断",
  queue: "直连发送队列已满", send: "直连数据发送失败", ack: "视频帧回执超时",
  network: "网络或策略变更", policy: "对端未启用直连", unsupported: "浏览器不支持直连", pair: "选中候选对不可用",
  interface: "所选网卡不可用", family: "两端没有共用的地址类型", timeout: "协商超时", signaling: "等待应答超时"
};
const networkTypes = {relay: "服务器中转", wifi: "WLAN", ethernet: "有线", virtual: "虚拟网卡", tun: "TUN",
  vpn: "VPN", system: "系统路由", cellular: "蜂窝网络"};
const stunResults = {off: "未探测", pending: "探测中", mapped: "已获映射", none: "未见映射"};
const dnsResults = {off: "未探测", pending: "解析中", fake: "疑似 Fake-IP", resolved: "未发现常见 Fake-IP",
  literal: "指定 IPv4", failed: "域名解析失败"};

function connectionQuality(link) {
  const number = (n, unit = "", max = 1000000) =>
    Number.isFinite(n) && n >= 0 && n <= max ? Math.round(n * 10) / 10 + unit : "—";
  const label = (labels, key, fallback = "—") =>
    typeof key === "string" && Object.hasOwn(labels, key) ? labels[key] : fallback;
  const types = values => ["host", "srflx", "prflx"].filter(k =>
    Array.isArray(values) && values.includes(k)).join(" / ") || "—";
  const route = link.active || link.routes.values().next().value || link.lastPath;
  const info = link.info, direct = link.direct, live = link.connected;
  const path = link.relay?.active ? "服务器中转" : link.stage === "relaying" ? "正在连接中转" :
    link.stage === "relay_failed" ? "中转失败" : link.stage === "relay_off" ? "中转未开启" :
    direct ? (info.lan === true ? "局域网直连" : "UDP P2P 直连") : link.stage === "failed" ? "直连失败" : "尚未直连";
  const network = link.relay ? "服务器中转" : label(networkTypes, route?.network, "浏览器未提供");
  const hostNetwork = label(networkTypes, info.interface);
  const selectedFamily = route?.family || info.family;
  const family = [4, 6].includes(selectedFamily) ? " · IPv" + selectedFamily : "";
  const pair = direct ? types([route?.pairLocal || info.pairRemote]) + " ↔ " +
    types([route?.pairRemote || info.pairLocal]) + family : "未选中";
  const local = route ? [...route.local] : Array.isArray(info.remote) ? info.remote : [];
  const host = info.local || (route ? [...route.remote] : []);
  const browserStun = link.relay || !link.stun || link.unsupported || link.stage === "disabled" ? "未探测" : local?.includes("srflx") ? "已获映射"
    : route?.stunError ? "探测异常" : route?.pc?.iceGatheringState === "complete" || !route?.pc ? "未见映射" : "探测中";
  const hostStun = label(stunResults, info.stun);
  const mapping = (Array.isArray(info.paths) ? info.paths.slice(0, 3) : []).map(p => {
    const name = label(networkTypes, p?.interface);
    if (p?.family === 6) return name + " IPv6";
    const time = p?.stun !== true ? "未探测" : Number.isInteger(p.mapping) && p.mapping >= 0
      ? number(p.mapping, " ms", 60000) : p.gathered === true ? "未映射"
      : direct || ["retry", "failed"].includes(link.stage) ? "未完成" : "探测中";
    return name + " " + time;
  }).join(" / ") || "—";
  const last = label(iceStages, link.lastStage, "");
  const cause = label(iceReasons, link.reason, "无");
  const interruption = label(iceReasons, link.interruption, "");
  const failure = last && link.stage !== "disabled" && cause !== "无" ? last + " → " + cause : cause;
  const metrics = [
    ["网络往返", live ? number(info.rtt, " ms") : "—"], ["帧往返", live ? number(info.frameMs, " ms") : "—"],
    ["帧率", live ? number(link.fps, " FPS") : "—"], ["接收带宽", !live ? "—" : link.kbps >= 1000 ?
      number(link.kbps / 1000, " Mbps") : number(link.kbps, " Kbps")],
    ["心跳丢失率", direct && info.loss >= 0 ? number(info.loss / 10, "%", 100) : "—"],
    ["抖动", live ? number(info.jitter, " ms") : "—"]
  ];
  const details = [
    ["协商进度", label(iceStages, link.stage)],
    ["控制端 / 被控端", network + " / " + hostNetwork],
    ["STUN 探测", browserStun + " / " + hostStun],
    ["被控端 DNS", label(dnsResults, info.dns)],
    ["被控端映射耗时", mapping],
    ["被控端候选添加", (Array.isArray(info.paths) ? info.paths.slice(0,3) : []).map(p =>
      label(networkTypes, p?.interface) + " " + number(p?.added, "", 48) + "/" +
      number(p?.received, "", 48)).join(" · ") || "—"],
    ["控制端候选添加", route ? number(route.added, "", 48) + "/" + number(route.received, "", 48) : "—"],
    ["控制端 ICE 请求 / 响应", number(route?.checks, "", 4096) + " / " + number(route?.responses, "", 4096)],
    [direct ? "被控端路径" : "被控端路径记录", (Array.isArray(info.paths) ? info.paths.slice(0, 3) : []).map(p =>
      label(networkTypes, p?.interface) + (p?.bound === true ? " 已绑定" : "") +
      (p?.numeric === true ? " 数字 STUN" : "") + " " +
      (p?.open === true && p?.nominated === true ? "已提名并打开" :
       p?.ice === 4 ? "失败" : p?.ice === 1 ? "检查中" : p?.ice === 2 || p?.ice === 3 ? "已连通" : "待确认")
    ).join(" · ") || "—"],
    ["控制端候选", types(local)], ["被控端候选", types(host)],
    ["选中候选对", pair], ["最近失败", failure],
    ["传输画面", (link.video?.width ? link.video.width + " × " + link.video.height + " · " : "") +
      (qualityNames.has(link.mbps) ? qualityNames.get(link.mbps) + " " + link.mbps + "M · " : "") +
      "上限 " + number(link.targetFps, " FPS", 144)],
    ["视频编码", link.video?.hardware === undefined ? "—" : (link.video.hardware ? "H.265 · 硬件" : "H.265 · 软件")],
    ["视频解码", link.video?.decoder ? "H.265 · WebCodecs" : "—"],
    ["屏幕采集", !live ? "—" : info.capture === "duplication" ? "DXGI 桌面复制" :
      info.capture === "dxgi" ? "GDI · DXGI 变化检测" : info.capture === "gdi" ? "GDI" : "—"]
  ];
  if (interruption) details.push(["上次直连中断", interruption]);
  const extra = [];
  const describe = (paths, side) => {
    if (!Array.isArray(paths)) return;
    for (const p of paths.slice(0, 3)) {
      if (!Number.isInteger(p?.slot) || p.slot < 0 || p.slot > 2) continue;
      const bind = p.family === 4 ? "IPv4" : p.family === 6 ? "IPv6" : "自动";
      const n = (key, max = 48) => Number.isInteger(p[key]) ? number(p[key], "", max) : "—";
      const socket = Number.isInteger(p.sent) && p.sent >= 0 ?
        (p.pinned === true ? " · 已指定出口" : "") +
        (p.socketMatch === 1 ? " · 本地端口一致" : p.socketMatch === 0 ? " · 本地端口不符" : "") +
        " · 系统接受/发往映射 " + n("sent",4096) + "/" + n("toMapped",4096) +
        " · 不可达/拒绝 " + n("unreachable",4096) + "/" + n("denied",4096) +
        " · 收包/异端口/未知来源/校验失败 " + n("datagrams",4096) + "/" + n("otherPort",4096) + "/" +
        n("unknown",4096) + "/" + n("rejected",4096) +
        (Number.isInteger(p.checks) && p.checks > 0 ? " · 首末检查 " + n("firstMs",60000) + "–" + n("lastMs",60000) + " ms" : "") +
        (p.checkFromStun === true ? " · 对端检查收到来自 STUN 服务地址的回复，已忽略" : "") +
        (p.afterPeer === 1 ? " · 获悉对端检查映射后仍向映射发送" : "") +
        (p.sameExit === 1 ? " · 映射地址相同" : "") + (p.nearby === true ? " · 存在相同网段，未确认局域网互通" : "") : "";
      extra.push([side + (!direct && ["retry", "failed"].includes(link.stage) ? "上次路径 " : "路径 ") + (p.slot + 1),
        bind + " · 本端 IPv4/IPv6 " + n("local4") + "/" + n("local6") + " · 公网 IPv6 " +
        (p.masked && !p.global6 ? "未知（浏览器隐藏地址）" : n("global6")) +
        " · 对端 " + n("remote4") + "/" + n("remote6") + " · 跳过 " + n("skipped") +
        " · 检查尝试/收到请求/收到响应 " + n("checks", 4096) + "/" + n("requests", 4096) + "/" +
        n("responses", 4096) + " · 通过 " + n("succeeded", 4096) + socket +
        (side === "控制端" && Number.isInteger(p.checks)
          ? " · 发往映射/IPv6 " + n("toMapped", 4096) + "/" + n("checks6", 4096) : "") +
        (p.aligned === true ? " · 已协调发起检查" : "") +
        (p.nominated === true ? " · 已提名" : " · 未提名") + (p.open === true ? " · 已打开" : " · 未打开") + (direct && p.selected === true ? " · 已选用" : p.wasSelected || p.selected ? " · 曾选用" : "")]);
    }
  };
  describe(link.pathStats(), "控制端");
  describe(info.paths, "被控端");
  return {path, round: number(link.generation), metrics, details, extra};
}

function drawQuality() {
  if (!channel) return;
  const data = connectionQuality(channel);
  $("quality-path").textContent = data.path + (channel.generation ? "  ·  第 " + data.round + " 轮协商" : "");
  $("quality-metrics").replaceChildren(...data.metrics.map(([label, value]) => {
    const item = element("div");
    item.append(element("small", label), element("b", value));
    return item;
  }));
  const route = channel.direct && channel.active;
  const mine = route && (channel.observedIp || (route.localIp && route.localIp + "（本地候选）"));
  const rows = entries => entries.map(([label, value]) => {
    const row = element("div");
    row.append(element("dt", label), element("dd", value));
    return row;
  });
  $("quality-addresses").replaceChildren(...rows([["控制端 IP", mine || "—"], ["被控端 IP", route?.remoteIp || "—"]]));
  $("quality-details").replaceChildren(...rows(data.details));
  $("quality-retry").hidden = channel.connected || channel.stage === "disabled" || channel.stage === "relay_off" ||
    (channel.unsupported && channel.stage !== "relay_failed");
  $("quality-route").hidden = !channel.authenticated || !relayAllowed ||
    (!channel.connected && !["failed", "disabled", "relay_failed"].includes(channel.stage));
  $("quality-route").textContent = channel.relay || channel.stage === "relay_failed" ? "尝试直连" : "改用中转";
  $("quality-retry").disabled = performance.now() - channel.lastRetry < 5000;
}

$("quality-route").onclick = () => {
  if (channel && channel.authenticated && relayAllowed)
    channel.route(channel.relay || channel.stage === "relay_failed" ? "auto" : "relay");
};

function toggleQuality(show) {
  $("quality-panel").hidden = !show;
  if (!show) $("quality-addresses").replaceChildren();
  $("quality").setAttribute("aria-expanded", String(show));
  if (show) {
    drawQuality();
    $("quality-close").focus();
  } else if (channel && !recovering && !$("viewer").hidden) {
    screenCanvas.focus();
  }
}
$("quality").onclick = () => toggleQuality($("quality-panel").hidden);
$("quality-close").onclick = () => toggleQuality(false);
$("quality-panel").addEventListener("keydown", event => {
  if (event.key === "Escape") toggleQuality(false);
});
let logBegin = performance.now(), logEvents = [];
function mark(label, round = 0) {
  const when = Math.round(performance.now() - logBegin);
  const prefix = Number.isInteger(round) && round > 0 ? "第 " + round + " 轮  " : "";
  logEvents.push("+" + when + " ms  " + prefix + label);
  if (logEvents.length > 96) logEvents.shift();
}
let lastReport = "";

function reportText(link, reason = "") {
  const snapshot = connectionQuality(link);
  const release = /^\d+\.\d+\.\d+$/.test(version) ? version : "";
  const rows = [["用途", filesOnly ? "文件传输" : "远程控制"]];
  if (Object.hasOwn(errors, reason)) rows.push(["结束原因", errors[reason]]);
  const video = new Set(["帧往返", "帧率", "接收带宽", "传输画面", "视频编码", "视频解码", "屏幕采集"]);
  const stats = [...snapshot.metrics, ...snapshot.details];
  rows.push(["连接方式", snapshot.path], ["协商轮次", snapshot.round],
    ...stats.filter(([key]) => !filesOnly || !video.has(key)), ...snapshot.extra);
  const stamp = new Date(Date.now() - (performance.now() - logBegin)).toISOString();
  return ["NestLink " + release, "网页 · 发起时间 " + stamp, ...logEvents,
    ...rows.map(pair => pair.join("  "))].join("\n");
}
function keepReport(reason = "") {
  if (!channel) return;
  try { lastReport = reportText(channel, reason); } catch { return; } // never block cleanup
  $("failure-export").hidden = false;
}
function dropReport() {
  lastReport = "";
  $("failure-export").hidden = true;
}
function showReport(text) {
  const box = element("div"), field = element("textarea");
  Object.assign(field, {readOnly: true, rows: 10, value: text});
  field.setAttribute("aria-label", "脱敏诊断内容");
  box.append(element("p", "只含连接状态和事件时间，不含账号、设备名、IP 地址或文件名。"), field);
  modal("脱敏诊断", box, [button("关闭", hideModal), button("复制", () => copy(text, "脱敏诊断")),
    button("保存文件", () => {
      const link = element("a");
      link.href = URL.createObjectURL(new Blob(["\ufeff" + text], {type: "text/plain;charset=utf-8"}));
      link.download = "NestLink-diagnostic.txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }, "primary")]);
}
$("failure-export").onclick = () => { if (lastReport) showReport(lastReport); };
$("quality-copy").onclick = () => { if (channel) copy(reportText(channel), "脱敏诊断"); };
$("quality-export").onclick = () => { if (channel) showReport(reportText(channel)); };
$("quality-retry").onclick = () => channel?.retry();
