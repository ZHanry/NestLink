
"use strict";

let identity, channel, host, challenge, stun = "", recovering = false, resumeDeadline, proofDeadline;
let inputGrant = "", inputSequence = 0;
let firstFrame = false, moveHandle = 0, nextMove, control = false, locked = false, screens = 1, monitor = 0, lastFrame = 0;
const screenCanvas = $("screen");
const context = screenCanvas.getContext("2d", {alpha: false});

function assistForm() {
  const form = element("form");
  const label = element("label", "输入对方提供的 12 位一次性协助码");
  const code = element("input");
  Object.assign(code, {minLength: 12, maxLength: 12, pattern: "[a-fA-F0-9]{12}", required: true, autocomplete: "off"});
  label.append(code);
  form.append(label, element("p", "邀请方仍需现场确认。无需向对方提供账号密码。"),
    element("button", "发起协助", "primary wide"));
  form.onsubmit = e => {
    e.preventDefault();
    ask({id: "", code: code.value.toLowerCase(), name: "邀请方"});
  };
  modal("临时协助", form, [button("取消", hideModal)]);
}

function showHistory(entries) {
  if (!Array.isArray(entries) || session) return;
  const box = element("div");
  const reasons = {pending: "等待确认", denied: "已拒绝", timeout: "超时", closed: "已结束",
    connected: "已连接", revoked: "已撤销", disabled: "已暂停", restart: "服务重启", disconnect: "断开"};
  const time = n => new Date(n * 1000).toLocaleString();
  if (!entries.length) box.append(element("p", "没有更多访问记录"));
  for (const row of entries) {
    const card = element("div", undefined, "audit");
    const mode = row.accepted ? (row.control ? " · 可操作" : " · 仅查看") : "";
    const who = row.viewer_user + " · " + row.viewer_name + " → " + row.host_name;
    card.append(element("b", who), element("small", time(row.requested) + " · " + (reasons[row.reason] || "已结束") + mode),
      element("small", (row.temporary ? "临时协助" : row.web ? "网页" : "Windows") +
        (row.ended ? " · 结束于 " + time(row.ended) : "")));
    box.append(card);
  }
  const actions = [button("关闭", hideModal)];
  if (entries.length === 40) actions.push(button("更早记录", () => send("history", {before: entries.at(-1).cursor})));
  modal("远控访问记录", box, actions);
}

function ask(d) {
  if (!ready || session || waiting) return;
  challenge = nonce();
  if (!send("ask", {id: d.id, code: d.code, nonce: challenge})) return;
  waiting = true;
  host = d;
  const note = element("p", "已向 " + d.name + " 发送远控请求。");
  const code = element("b");
  code.id = "safety";
  note.append(code);
  modal("等待对方确认", note, [button("取消请求", end)], end);
}

function waitingFor(j) {
  if (!waiting || (host.id && host.id !== j.id) || Boolean(host.code) !== j.temporary) {
    send("end", {sid: j.sid});
    return;
  }
  session = j.sid;
  host = j;
  safetyCode(identity.publicKey, j.publicKey, session).then(code => {
    if (session === j.sid && $("safety")) $("safety").textContent = "请核对安全码  " + code;
  });
}

function cover(message) {
  firstFrame = false;
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  $("cover").textContent = message;
  $("cover").hidden = false;
  $("frame-status").textContent = "";
}

function access() {
  $("access").textContent = recovering ? "正在重连" : locked ? "等待解锁" :
    (control ? "可操作" : "仅查看") + " · " + (channel?.direct ? "直连" : "中继");
  $("monitor").hidden = screens < 2 || locked || recovering;
  $("monitor").textContent = "屏幕 " + (monitor + 1) + "/" + screens;
}

function suspendViewer(id) {
  if (session !== id || waiting) { send("end", {sid: id}); return; }
  recovering = true;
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

function startViewer(j) {
  if (j.role !== "viewer" || (!waiting && !recovering) || session !== j.sid || j.id !== host?.id ||
      host.publicKey !== j.publicKey || j.viewerNonce !== challenge) {
    send("end", {sid: j.sid});
    closeViewer();
    return;
  }
  clearTimeout(resumeDeadline);
  recovering = waiting = locked = control = false;
  monitor = lastFrame = 0;
  screens = 1;
  hideModal();
  $("viewer").hidden = false;
  $("workspace").inert = true;
  $("peer").textContent = j.name;
  cover("正在验证设备密钥…");
  $("screen").focus();
  const fail = () => {
    if (channel !== current) return;
    end();
    toast(message("identity"));
  };
  const current = channel = new SecureChannel(session, data => {
    if (ready && channel === current && socket?.readyState === WebSocket.OPEN) socket.send(data);
  }, data => remoteData(current, data), fail, access);
  proofDeadline = setTimeout(fail, 12000);
  current.start(identity, state.me, j, stun).catch(fail);
  access();
}

function receiveRemote(buffer) {
  if (buffer.byteLength <= 41 || buffer.byteLength > 2097152 || new Uint8Array(buffer)[0] !== 82) return;
  if (decode.decode(new Uint8Array(buffer, 1, 16)) === session)
    channel?.receive(new Uint8Array(buffer, 17));
}

async function remoteData(current, data) {
  if (current !== channel || recovering || $("viewer").hidden) return;
  if (data[0] === 66) { receiveBlock(data); return; }
  if (data[0] === 74) {
    const j = JSON.parse(decode.decode(data.subarray(1)));
    if (["offer","accept","cancel","receipt"].includes(j.kind)) return transferEvent(j);
    if (j.kind === "rights") {
      clearTimeout(proofDeadline);
      control = j.control === true;
      locked = j.locked === true;
      cancelAnimationFrame(moveHandle);
      moveHandle = inputSequence = 0;
      inputGrant = j.grant || "";
      if (!locked && control && !/^[a-f0-9]{16}$/.test(inputGrant)) throw new Error("identity");
      if (locked) clearTransfer();
      else updateTransfer();
      if (locked || !firstFrame) cover(locked ? "对方已锁屏或处于安全桌面，解锁后自动继续" : "等待画面…");
      access();
    }
    if (j.kind === "display" && Number.isInteger(j.count) && j.count > 0 && j.count <= 16 &&
        Number.isInteger(j.screen) && j.screen >= 0 && j.screen < j.count) {
      screens = j.count;
      if (monitor !== j.screen) cover("正在切换屏幕…");
      monitor = j.screen;
      access();
    }
    return;
  }
  if (data[0] !== 70) return;
  const first = data.indexOf(46, 1), second = data.indexOf(46, first + 1);
  if (first < 2 || first > 11 || second <= first + 1 || second > first + 3) return;
  const serial = Number(decode.decode(data.subarray(1, first)));
  const selected = Number(decode.decode(data.subarray(first + 1, second)));
  if (!Number.isInteger(serial) || serial < 1 || !Number.isInteger(selected) || selected < 0 || selected >= 16) return;
  if (!locked && lastFrame < serial) {
    const frame = await createImageBitmap(new Blob([data.subarray(second + 1)], {type: "image/jpeg"}));
    try {
      if (channel !== current || locked || recovering) return;
      if (frame.width > 2560 || frame.height > 2560 || frame.width * frame.height > 3686400) throw new Error("frame");
      if (screenCanvas.width !== frame.width || screenCanvas.height !== frame.height) {
        screenCanvas.width = frame.width;
        screenCanvas.height = frame.height;
      }
      context.drawImage(frame, 0, 0);
      firstFrame = true;
      monitor = selected;
      lastFrame = serial;
      $("cover").hidden = true;
      $("frame-status").textContent = screenCanvas.width + " × " + screenCanvas.height;
    } finally { frame.close(); }
  }
  current.tell({kind: "seen", frame: serial});
}

function end() {
  if (session) send("end", {sid: session});
  closeViewer();
}
function closeViewer() {
  clearTransfer();
  clearTimeout(proofDeadline);
  clearTimeout(resumeDeadline);
  channel?.close();
  channel = host = null;
  if (waiting) hideModal();
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  $("viewer").hidden = true;
  $("workspace").inert = false;
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  firstFrame = waiting = recovering = control = false;
  session = "";
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
}
function input(kind, args = {}) {
  if (control && !locked && session && !waiting && firstFrame && inputGrant)
    channel?.tell({kind, screen: monitor, grant: inputGrant, sequence: ++inputSequence, ...args});
}
function point(event) {
  const r = screenCanvas.getBoundingClientRect();
  const fit = Math.min(r.width / screenCanvas.width, r.height / screenCanvas.height);
  const w = screenCanvas.width * fit, h = screenCanvas.height * fit;
  const x = event.clientX - r.left - (r.width - w) / 2;
  const y = event.clientY - r.top - (r.height - h) / 2;
  if ((!w || !h) || (!screenCanvas.hasPointerCapture(event.pointerId) && (x < 0 || y < 0 || x > w || y > h))) return;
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
  if (event.key === "F11") return;
  event.preventDefault();
  if (event.keyCode >= 8 && event.keyCode <= 254)
    input("key", { key: event.keyCode, down: type === "keydown", extended: event.location === 2 });
});
function releaseInput() {
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
  input("reset");
}
for (const type of ["blur", "pointercancel"]) screenCanvas.addEventListener(type, releaseInput);
window.addEventListener("blur", releaseInput);
window.addEventListener("pagehide", () => { if (session) end(); });
