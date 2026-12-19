"use strict";

const $ = (id) => document.getElementById(id);
const icons = {
  monitor: "M4 3H20Q22 3 22 5V15Q22 17 20 17H4Q2 17 2 15V5Q2 3 4 3ZM12 17V21M7 21H17",
  globe: "M21.5 12A9.5 9.5 0 1 1 2.5 12A9.5 9.5 0 1 1 21.5 12M16.3 12A4.3 9.5 0 1 1 7.7 12A4.3 9.5 0 1 1 16.3 12M3 9H21M3 15H21",
  network: "M9 2H15V8H9ZM2 16H8V22H2ZM16 16H22V22H16ZM12 8V12M5 16V12H19V16",
  gear: "M19 12A7 7 0 1 1 5 12A7 7 0 1 1 19 12M15 12A3 3 0 1 1 9 12A3 3 0 1 1 15 12M12 2V5M12 19V22M2 12H5M19 12H22M5 5L7 7M17 17L19 19M5 19L7 17M17 7L19 5",
  exit: "M11 3H4V21H11M9 12H21M16 7L21 12L16 17",
  trash: "M3 6H21M9 6V3H15V6M6 7L7 21H17L18 7M10 10V17M14 10V17",
  copy: "M8 8H21V21H8ZM5 16H3V3H16V5",
  arrow: "M4 12H20M13 5L20 12L13 19",
};
function element(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function glyph(name, target = element("span")) {
  target.dataset.icon = name;
  target.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = document.createElementNS(svg.namespaceURI, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  for (const [key, value] of Object.entries({
    fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round",
    "stroke-linejoin": "round", d: icons[name],
  })) path.setAttribute(key, value);
  svg.append(path);
  target.append(svg);
  return target;
}
document.querySelectorAll("[data-icon]").forEach((node) => glyph(node.dataset.icon, node));
function button(label, action, cls = "", icon = "") {
  const result = element("button", cls.includes("icon") ? "" : label, cls);
  result.type = "button";
  result.setAttribute("aria-label", label);
  result.title = label;
  if (icon) result.append(glyph(icon));
  result.addEventListener("click", action);
  return result;
}

const errors = {
  unauthorized: "账号或密码不正确，请重新输入。",
  limit: "操作频繁，请稍后再试。",
  password: "新密码至少 12 个字符，并且需要与原密码不同。",
  invalid: "请检查输入的内容。", offline: "设备不在线", busy: "设备正在使用中",
  denied: "对方拒绝了本次连接", disabled: "对方已暂停远控", timeout: "等待超时，请重试",
  disconnect: "连接已断开", conflict: "账号已被使用", missing: "项目已移除",
  forbidden: "没有执行这项操作的权限，或账号格式有误。", version: "版本不一致，请刷新页面。",
  device_limit: "设备数量已达上限。请先移除不用的设备。",
};
const message = (code) => errors[code] || "操作未完成，请检查网络后再试。";
let token = "", version = "", state, socket, ready = false, retry = 0, retryTimer, heartbeat, last;
let page = "devices", session = "", waiting = false, toastTimer, modalCancel;
$("origin").textContent = location.host;
function toast(text) {
  clearTimeout(toastTimer);
  $("toast").textContent = text;
  $("toast").hidden = false;
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 3800);
}
function send(op, args = {}) {
  if (socket?.readyState !== WebSocket.OPEN || (!ready && op !== "auth")) return false;
  socket.send(JSON.stringify({ op, ...args }));
  return true;
}
async function api(path, data) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch("/api/" + path, {
    method: "POST", headers, body: JSON.stringify(data), redirect: "error", credentials: "omit",
    signal: AbortSignal.timeout(17000),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}
$("credentials").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector("button");
  if (submit.disabled) return;
  submit.disabled = true;
  submit.textContent = "正在登录…";
  $("login-error").textContent = "";
  try {
    const health = await fetch("/health", { cache: "no-store", signal: AbortSignal.timeout(9000) });
    version = (await health.json()).version;
    const result = await api("login", { user: form.elements.user.value.trim().toLowerCase(),
      password: form.elements.password.value, name: "网页控制台", web: true, version });
    form.elements.password.value = "";
    token = result.token;
    retry = 0;
    connect();
  } catch (e) {
    $("login-error").textContent = message(e.message);
  } finally {
    submit.disabled = false;
    submit.textContent = "登录";
  }
});

function signOut(reason = "") {
  clearTimeout(retryTimer);
  clearInterval(heartbeat);
  closeViewer();
  hideModal();
  send("logout");
  const old = socket;
  socket = undefined;
  old?.close();
  state = undefined;
  ready = false;
  token = "";
  page = "devices";
  $("content").replaceChildren();
  $("workspace").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = reason;
  $("credentials").elements.password.focus();
}
function connect() {
  if (!token) return;
  clearTimeout(retryTimer);
  const ws = new WebSocket("wss://" + location.host + "/v1/link");
  socket = ws;
  ws.binaryType = "arraybuffer";
  const opening = setTimeout(() => { if (!ready) ws.close(); }, 15000);
  ws.onopen = () => {
    if (socket === ws) send("auth", { token, version });
  };
  ws.onmessage = (event) => {
    if (ws !== socket) return;
    last = Date.now();
    if (event.data instanceof ArrayBuffer) { drawFrame(event.data); return; }
    const j = JSON.parse(event.data);
    switch (j.op) {
      case "welcome":
        clearTimeout(opening);
        ready = true;
        retry = 0;
        clearInterval(heartbeat);
        heartbeat = setInterval(() => {
          if (Date.now() - last > 21000) ws.close();
          else send("ping");
        }, 7000);
        break;
      case "state":
        state = j;
        $("login").hidden = true;
        $("workspace").hidden = false;
        render();
        break;
      case "waiting":
        if (!waiting) { send("end", { sid: j.sid }); break; }
        session = j.sid;
        break;
      case "start":
        if (j.role !== "viewer" || !waiting || session !== j.sid) { send("end", { sid: j.sid }); break; }
        waiting = false;
        hideModal();
        $("viewer").hidden = false;
        $("workspace").inert = true;
        $("peer").textContent = j.name;
        $("frame-status").textContent = "等待画面…";
        $("screen").focus();
        break;
      case "ended":
        if (session === j.sid) {
          closeViewer();
          toast(j.reason === "closed" ? "远控已结束" : message(j.reason));
        }
        break;
      case "error":
        if (j.action === "auth") signOut("登录已失效，请重新登录。");
        else {
          if (j.action === "ask") closeViewer();
          toast(message(j.code));
        }
        break;
    }
  };
  ws.onclose = () => {
    clearTimeout(opening);
    if (socket !== ws || !token) return;
    ready = false;
    clearInterval(heartbeat);
    closeViewer();
    hideModal();
    if (state) render();
    else $("login-error").textContent = "正在重新连接…";
    retryTimer = setTimeout(connect, Math.min(30000, 1000 * 2 ** retry++));
  };
}

const headings = {
  devices: ["远程控制", "选择在线电脑，等待对方确认后开始远控。", "monitor", "还没有其他设备", "请在 Windows 上安装 NestLink，并用同一账号登录。"],
  tunnels: ["内网穿透", "复制公网链接，或停止分享内网服务。", "globe", "还没有隧道", "在 Windows 客户端选择“新建隧道”，填写服务地址和网址前缀。"],
  networks: ["虚拟组网", "查看在线成员，复制它们的虚拟 IP。", "network", "还没有网络", "在 Windows 客户端创建网络，然后让另一台电脑加入。"],
};
function row(icon, title, subtitle, on) {
  const item = element("div", undefined, on ? "row" : "row off");
  const details = element("div", undefined, "detail");
  details.append(element("b", title), element("small", subtitle, on ? "status on" : "status"));
  const actions = element("div", undefined, "actions");
  item.append(glyph(icon, element("span", undefined, "badge")), details, actions);
  return { item, actions };
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("已复制到剪贴板"); }
  catch { modal("复制地址", text, [button("关闭", hideModal)]); }
}
function render() {
  if (!state) return;
  const [title, description, icon, headline, hint] = headings[page];
  const list = page === "devices" ? [...state.devices].sort((a, b) => Number(b.online) - Number(a.online)) : state[page];
  $("username").textContent = state.user;
  $("online").textContent = ready ? "已连接" : "正在重连";
  $("online").classList.toggle("off", !ready);
  $("title").textContent = title;
  $("description").textContent = description;
  $("summary").textContent = page === "devices" ?
    (ready ? list.filter((d) => d.online).length : 0) + " 台在线  /  共 " + list.length + " 台" :
    "共 " + list.length + (page === "networks" ? " 个网络" : " 个隧道");
  document.querySelectorAll("[data-page]").forEach((b) => b.setAttribute("aria-current",
    b.dataset.page === page ? "page" : "false"));
  const result = document.createDocumentFragment();
  if (!list.length) {
    const empty = element("div", undefined, "empty");
    empty.append(glyph(icon), element("h3", headline), element("p", hint));
    result.append(empty);
  }
  for (const d of list) {
    if (page === "devices") {
      const online = ready && d.online;
      const { item, actions } = row(icon, d.name, !online ? "离线" : !d.allow ? "已暂停远控" : d.busy ? "正在使用" : "在线", online);
      const start = button("连接", () => ask(d), "primary");
      start.disabled = !online || !d.allow || d.busy;
      actions.append(start, remove("移除设备", d.name + " 将退出登录，本机隧道会被删除。", "revoke", { id: d.id }));
      result.append(item);
    } else if (page === "tunnels") {
      const url = "https://" + d.label + ".tunnel." + state.domain;
      const owner = state.devices.find((x) => x.id === d.device);
      const { item, actions } = row(icon, url.slice(8), (ready && d.active ? "运行中" : "未运行") + " · " +
        (owner?.name || "") + " · 端口 " + d.port, d.active && ready);
      item.classList.add("tunnel");
      actions.append(button("复制链接", () => copy(url), "", "copy"),
        remove("停止并删除", url + " 将停止转发，重新开放需要在本机创建新隧道。", "unpublish", { id: d.id }));
      result.append(item);
    } else {
      const block = element("section", undefined, "group");
      const members = state.devices.filter((m) => ready && m.network === d.id);
      const { item, actions } = row(icon, d.name, members.length + " 台在线", members.length > 0);
      actions.append(remove("删除网络", d.name + " 的所有成员都将断开，虚拟 IP 会被释放。", "delete_network", { network: d.id }));
      block.append(item);
      for (const member of members) {
        const line = element("div", undefined, "member");
        line.append(element("span", member.name), button(member.ip, () => copy(member.ip), "", "copy"));
        block.append(line);
      }
      result.append(block);
    }
  }
  $("content").replaceChildren(result);
}

function modal(title, body, actions, cancel) {
  const heading = element("h2", title);
  heading.id = "dialog-title";
  $("modal").setAttribute("aria-labelledby", heading.id);
  const group = element("div", undefined, "actions");
  group.append(...actions);
  $("modal-body").replaceChildren(heading, typeof body === "string" ? element("p", body) : body, group);
  modalCancel = cancel;
  if (!$("modal").open) $("modal").showModal();
}
function hideModal() {
  modalCancel = undefined;
  $("modal").close();
  $("modal-body").replaceChildren();
}
$("modal").addEventListener("cancel", (e) => {
  e.preventDefault();
  if (modalCancel) modalCancel();
  else hideModal();
});
function remove(label, description, op, args) {
  const control = button(label, () => {
    modal(label, description, [button("取消", hideModal), button(label, () => {
      if (!send(op, args)) toast(message("offline"));
      hideModal();
    }, "danger")]);
  }, "icon remove", "trash");
  control.disabled = !ready;
  return control;
}
function settings() {
  const box = element("div");
  box.append(element("p", state.user + " · " + state.domain),
    button("修改密码", () => accountForm(false), "wide", "arrow"));
  if (state.admin) box.append(button("添加账号", () => accountForm(true), "wide", "arrow"));
  modal("账号设置", box, [button("关闭", hideModal)]);
}
function accountForm(create) {
  const form = element("form");
  function field(title, name, password) {
    const label = element("label", title);
    const input = element("input");
    input.name = name;
    input.type = password ? "password" : "text";
    input.autocomplete = name === "password" ? "current-password" : password ? "new-password" : "off";
    input.maxLength = password ? 256 : 32;
    if (name === "newPassword") input.minLength = 12;
    if (!password) input.pattern = "[a-z0-9][a-z0-9_.\\-]{1,31}";
    input.required = true;
    label.append(input);
    form.append(label);
  }
  if (create) field("新账号（小写字母、数字、点、短横线或下划线）", "user", false);
  field(create ? "你的管理员密码" : "当前密码", "password", true);
  field(create ? "新账号密码（至少 12 位）" : "新密码（至少 12 位）", "newPassword", true);
  if (!create) form.append(element("p", "修改后，其他设备会退出登录，已创建的隧道也会移除。"));
  const error = element("div", "", "error");
  error.setAttribute("role", "alert");
  const commit = element("button", create ? "添加账号" : "保存新密码", "primary wide");
  form.append(error, commit);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    commit.disabled = true;
    try {
      await api(create ? "users" : "password", Object.fromEntries(new FormData(form)));
      if (!form.isConnected) return;
      hideModal();
      toast(create ? "已添加新账号" : "密码已修改，其他设备已退出");
    } catch (err) {
      error.textContent = message(err.message);
      commit.disabled = false;
    }
  });
  modal(create ? "添加账号" : "修改密码", form, [button("返回", settings)]);
}
function ask(d) {
  if (!ready || session || waiting || !send("ask", { id: d.id })) return;
  waiting = true;
  modal("等待对方确认", "已向 " + d.name + " 发送远控请求。", [button("取消请求", end)], end);
}
const screenCanvas = $("screen");
const context = screenCanvas.getContext("2d", { alpha: false });
let firstFrame = false, moveHandle = 0, nextMove;
async function drawFrame(buffer) {
  if (buffer.byteLength <= 17 || buffer.byteLength > 2097152 || new Uint8Array(buffer)[0] !== 70) return;
  const id = new TextDecoder().decode(new Uint8Array(buffer, 1, 16));
  if (id !== session || waiting || $("viewer").hidden) return;
  try {
    const frame = await createImageBitmap(new Blob([buffer.slice(17)], { type: "image/jpeg" }));
    if (session !== id) { frame.close(); return; }
    if (frame.width > 2560 || frame.height > 2560 || frame.width * frame.height > 3686400) {
      frame.close();
      throw new Error("frame");
    }
    if (screenCanvas.width !== frame.width || screenCanvas.height !== frame.height) {
      screenCanvas.width = frame.width;
      screenCanvas.height = frame.height;
    }
    context.drawImage(frame, 0, 0);
    frame.close();
    firstFrame = true;
    $("frame-status").textContent = screenCanvas.width + " × " + screenCanvas.height;
    send("seen", { sid: id });
  } catch {
    if (id === session) { end(); toast("画面解码失败，请重新连接"); }
  }
}
function end() {
  if (session) send("end", { sid: session });
  closeViewer();
}
function closeViewer() {
  if (waiting) hideModal();
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  $("viewer").hidden = true;
  $("workspace").inert = false;
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  firstFrame = waiting = false;
  session = "";
  cancelAnimationFrame(moveHandle);
  moveHandle = 0;
}
function input(kind, args = {}) {
  if (session && !waiting && firstFrame) send("input", { sid: session, kind, ...args });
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
document.addEventListener("click", (event) => {
  const node = event.target.closest("button");
  if (!node) return;
  if (node.dataset.page) { page = node.dataset.page; render(); return; }
  switch (node.dataset.action) {
    case "logout": signOut(); break;
    case "settings": settings(); break;
    case "full":
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if ($("viewer").requestFullscreen) $("viewer").requestFullscreen().catch(() => toast("无法进入全屏"));
      break;
    case "end": end(); break;
  }
});
document.addEventListener("fullscreenchange", () => {
  document.querySelector('[data-action="full"]').textContent = document.fullscreenElement ? "退出全屏" : "全屏";
});
