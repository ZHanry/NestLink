"use strict";

const $ = (id) => document.getElementById(id);
const icons = {
  file: "M6 2H14L20 8V22H6ZM14 2V8H20M13 18V12M10 15L13 12L16 15",
  monitor: "M4 3H20Q22 3 22 5V15Q22 17 20 17H4Q2 17 2 15V5Q2 3 4 3ZM12 17V21M7 21H17",
  shield: "M12 2L21 6V12C21 16 16 20 12 22C8 20 3 16 3 12V6ZM8 12L11 15L16 9",
  chevron: "M6 9L12 15L18 9",
  privacy: "M3 3L21 21M9 5.5C14 4 19 7 22 12L19 16M16 18C10 20 5 17 2 12L6 7M9 10A3 3 0 0 0 14 15",
  mute: "M3 9H7L12 4V20L7 15H3ZM16 10L21 15M21 10L16 15",
  lock: "M5 10H19Q21 10 21 12V19Q21 21 19 21H5Q3 21 3 19V12Q3 10 5 10ZM7 10V7A5 5 0 0 1 17 7V10M12 14V17",
  resolution: "M3 9V3H9M15 3H21V9M21 15V21H15M9 21H3V15",
  add: "M4 12H20M12 4V20",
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
  identity: "无法建立端到端加密，请检查浏览器或更新客户端。",
  hevc_encoder: "被控电脑无法编码 H.265。请在被控电脑安装 HEVC 视频扩展或更新显卡驱动。",
  hevc_decoder: "此浏览器无法解码 H.265。请检查系统 HEVC 支持和浏览器硬件加速，或改用支持 H.265 的 Windows 客户端。",
  assist: "设备码无效或对方暂时无法接入，请检查服务端和设备码。",
  control_password: "控制密码不正确、未设置或已失效。",
  throttled: "尝试次数过多，请稍后再试。",
  relay_off: "管理员未开启中转，请改用自动或仅直连。",
  revoked: "设备授权已撤销。", locked: "锁屏时不能使用临时协助。",
  lock_off: "被控电脑暂时无法在锁屏时连接，请先在本机解锁。",
  lock_service: "锁屏服务尚未就绪，正在自动恢复。",
  lock_authorization: "当前 Windows 会话未授权，请在被控电脑解锁并等待服务就绪。",
  lock_system: "Windows 要求在被控电脑上确认，完成后可继续。",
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
let relayAllowed = false, relayRequest;
const routeMemory = new Map();
const routes = {
  auto: ["自动", "优先直连，无法直连时经服务器中转。"],
  direct: ["仅直连", "只尝试直连，部分网络下可能无法连接。"],
  relay: ["始终中转", "始终经服务器转发，不尝试直连，延迟可能更高。"],
};
$("origin").textContent = "当前服务器  " + location.host;
const fileEndings = {
  closed: "文件传输已结束。",
  locked: "被控电脑已锁屏或离开桌面，文件传输已结束。解锁后可重新发起。"
};
function endedMessage(reason) {
  if (filesOnly && reason === "closed" && (!channel?.connected || exchange || downloadUrl))
    return "文件连接已中断或未建立。未完成的文件需重新发送，可导出上次日志。";
  if (filesOnly && Object.hasOwn(fileEndings, reason)) return fileEndings[reason];
  return reason === "closed" ? "远控已结束" : message(reason);
}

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
  const response = await fetch("/api/v1/" + path, {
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
  if (submit.disabled || visiting || assistAttempt) return;
  submit.disabled = true;
  submit.textContent = "正在登录…";
  $("login-error").textContent = "";
  try {
    const health = await fetch("/health", { cache: "no-store", signal: AbortSignal.timeout(9000) });
    version = (await health.json()).version;
    identity = await webIdentity();
    const result = await api("login", { user: form.elements.user.value.trim().toLowerCase(),
      password: form.elements.password.value, name: "网页控制台", web: true, version, publicKey: identity.publicKey });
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
  dropReport();
  hideModal();
  clearTimeout(relayRequest?.timer);
  relayRequest = undefined;
  relayAllowed = false;
  send("logout");
  const old = socket;
  socket = undefined;
  old?.close();
  state = undefined;
  ready = false;
  token = "";
  identity = undefined;
  page = "devices";
  $("content").replaceChildren();
  $("workspace").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = reason;
  $("credentials").elements.password.focus();
}
function readStun(j) {
  stun = typeof j.stunServer === "string" && /^[a-z0-9.-]{1,253}:[1-9]\d{0,4}$/.test(j.stunServer)
    && Number(j.stunServer.split(":")[1]) <= 65535 ? "stun:" + j.stunServer : "";
  stunHint = stunAddress(j.stunAddress, stun);
  stun6 = stunAddress6(j.stunAddress6, stun);
}
function connect() {
  if (!token) return;
  clearTimeout(retryTimer);
  const ws = new WebSocket("wss://" + location.host + "/api/v1/link");
  socket = ws;
  ws.binaryType = "arraybuffer";
  const opening = setTimeout(() => { if (!ready) ws.close(); }, 15000);
  ws.onopen = () => {
    if (socket === ws) send("auth", { token, version, publicKey: identity.publicKey });
  };
  ws.onmessage = (event) => {
    if (ws !== socket) return;
    last = Date.now();
    if (event.data instanceof ArrayBuffer) { receiveRemote(event.data); return; }
    const j = JSON.parse(event.data);
    switch (j.op) {
      case "welcome":
        clearTimeout(opening);
        ready = true;
        readStun(j);
        if (session && recovering && session !== j.resume) {
          closeViewer();
          toast("上一次远控已经结束。如需继续，请重新连接。");
        }
        setRelay(j.relayAllowed);
        retry = 0;
        clearInterval(heartbeat);
        heartbeat = setInterval(() => {
          if (Date.now() - last > 21000) ws.close();
          else send("ping");
        }, 7000);
        break;
      case "stun":
        stunHint = stunAddress(j.stunAddress, stun);
        stun6 = stunAddress6(j.stunAddress6, stun);
        if (channel && !channel.unsupported) {
          const gained = (stunHint && channel.stunHint !== stunHint) || (stun6 && channel.stun6 !== stun6);
          channel.stunHint = stunHint;
          channel.stun6 = stun6;
          if (gained && ["retry", "failed"].includes(channel.stage)) channel.retry();
        }
        break;
      case "state":
        state = j;
        setRelay(j.relayAllowed);
        $("login").hidden = true;
        $("workspace").hidden = false;
        render();
        break;
      case "relay_policy": setRelay(j.enabled); break;
      case "relay": channel?.relayTicket(j); break;
      case "challenge": answerChallenge(j); break;
      case "waiting": waitingFor(j); break;
      case "start": startViewer(j); break;
      case "suspended": suspendViewer(j.sid); break;
      case "history": showHistory(j.entries); break;
      case "ended":
        if (session === j.sid) {
          if (waiting && failedAssist(j.reason)) break;
          const text = endedMessage(j.reason);
          closeViewer(j.reason);
          toast(text);
        }
        break;
      case "error":
        if (j.action === "auth") signOut(j.code === "version" ? message("version") : "登录已失效，请重新登录。");
        else if (j.action === "relay_policy") relayFailed(j.code === "forbidden" ?
          "只有管理员可以更改中转设置。" : message(j.code));
        else {
          if (j.action === "ask" && failedAssist(j.code)) break;
          const text = endedMessage(j.code);
          if (["ask","resume"].includes(j.action)) closeViewer(j.code);
          toast(text);
        }
        break;
    }
  };
  ws.onclose = () => {
    clearTimeout(opening);
    if (socket !== ws || !token) return;
    ready = false;
    clearInterval(heartbeat);
    if (session && !waiting) suspendViewer(session);
    else closeViewer();
    hideModal();
    if (relayRequest) relayFailed("连接中断，重新连接后会显示服务器的实际状态。");
    if (state) render();
    else $("login-error").textContent = "正在重新连接…";
    retryTimer = setTimeout(connect, Math.min(30000, 1000 * 2 ** retry++));
  };
}

const headings = {
  devices: ["远程控制", "同账号设备可直接连接。临时协助可用控制密码，也可请对方确认。", "monitor", "还没有其他设备", "请在 Windows 上安装 NestLink，并用同一账号登录。"],
  tunnels: ["内网穿透", "网站通过 HTTPS 公开访问。请在原 Windows 设备上编辑内网地址。", "globe", "还没有隧道", "在 Windows 客户端选择“新建隧道”，填写服务地址和网址前缀。"],
  networks: ["虚拟组网", "查看网卡状态与授权。请在 Windows 客户端加入网络、检查互通和邀请成员。", "network", "还没有网络", "在 Windows 客户端创建网络，然后让另一台电脑加入。"],
};
function row(icon, title, subtitle, on) {
  const item = element("div", undefined, on ? "row" : "row off");
  const details = element("div", undefined, "detail");
  details.append(element("b", title), element("small", subtitle, on ? "status on" : "status"));
  const actions = element("div", undefined, "actions");
  item.append(glyph(icon, element("span", undefined, "badge")), details, actions);
  return { item, actions };
}
async function copy(text, label = "复制地址") {
  try { await navigator.clipboard.writeText(text); toast("已复制到剪贴板"); }
  catch { modal(label, text, [button("关闭", hideModal)]); }
}
// The local probe and an observed arrival are separate facts. Neither verifies the service end to end.
function tcpStatus(d) {
  const local = {checking: "正在检查内网", connected: "内网可连接", refused: "内网端口未监听",
    local_timeout: "内网连接超时", timeout: "内网检查无响应"}[d.health || "timeout"] || "内网不可达";
  const ingress = {waiting: "等待外部连接，请在 15 秒内用其他网络连接端口 " + d.outside,
    seen: "有外部连接，仅确认入站，服务请自行验证", rejected: "外部连接的来源均被拒，请核对允许的来源 IP",
    none: "无外部连接，请检查 " + d.outside + " 端口、服务器防火墙和云安全组"}[d.ingress];
  return local + " · " + ingress;
}
function renderShare(d) {
  const site = d.protocol === "https";
  const host = site ? d.label + ".tunnel." + state.domain : state.domain + ":" + d.outside;
  const url = site ? "https://" + host : host;
  const owner = state.devices.find(x => x.id === d.device);
  const scope = d.restricted ? "指定 IP" : "完全公开";
  const active = ready && d.active;
  const last = {checking: "正在检查…", http: (d.status >= 200 && d.status < 400 ? "公网可达" : "网站响应") + " · HTTP " + d.status,
    refused: "内网端口未监听", local_timeout: "内网连接超时", connected: "内网 TCP 可连接", unreachable: "请检查内网服务和防火墙", dns: "公网域名解析失败",
    certificate: "请检查 HTTPS 证书", gateway: "网关或公网入口未响应", timeout: "公网请求超时",
    udp: "请使用 UDP 应用确认应答"};
  const status = !ready ? "重连后刷新" : d.paused ? "已暂停" : !active ? (owner?.online ? "等待内网服务就绪" : "等待设备上线") : "转发中 · " + (d.ingress ? tcpStatus(d) : last[d.health] || "尚未检查");
  const {item, actions} = row("globe", host, status, active);
  item.classList.add("tunnel");
  const title = item.querySelector(".detail b");
  title.replaceChildren();
  for (const [i, segment] of host.split(".").entries()) {
    if (i) title.append(".", element("wbr"));
    title.append(segment);
  }
  const label = (owner?.name || "原设备") + " · " + d.protocol.toUpperCase() + " → 内网端口 " + d.port + " · " + scope;
  item.querySelector(".detail").append(element("small", label));
  const pause = button(d.paused ? "恢复" : "暂停", () =>
    send("pause_route", {id:d.id, revision:d.revision, paused:!d.paused}));
  pause.disabled = !ready;
  const test = button("检查", () => send("check_route", {id:d.id}));
  test.disabled = !active || d.health === "checking" || d.ingress === "waiting";
  actions.append(button(site ? "复制链接" : "复制地址", () => copy(url), "", "copy"), test, pause,
    remove("停止并删除", host + " 将停止转发，重新开放需要在本机创建新隧道。", "unpublish", {id:d.id}));
  return item;
}

function render() {
  if (!state) return;
  const [title, description, icon, headline, hint] = headings[page];
  const list = page === "devices" ? [...state.devices].sort((a, b) => Number(b.online) - Number(a.online)) : state[page];
  $("remote-actions").hidden = page !== "devices";
  $("remote-actions").querySelectorAll("button").forEach(b => { b.disabled = !ready; });
  $("failure-export").disabled = false;
  $("username").textContent = state.user;
  $("online").textContent = ready ? "已连接" : "正在重连";
  $("online").classList.toggle("off", !ready);
  $("title").textContent = title;
  $("description").textContent = description;
  $("summary").textContent = page === "devices" ?
    (ready ? list.filter(d => d.online).length + " 台在线" : "状态未知") + "  /  共 " + list.length + " 台" :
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
      const status = !ready ? "状态未知" : !online ? "离线" : !d.allow ? "已暂停远控" : d.busy ? "正在使用" :
        !d.locked ? "在线" : d.desktop === "offline" ? "等待用户登录" : d.desktop === "secure" ? "等待本机确认" : d.desktop === "display" ? "正在恢复显示" : d.lockState === "ready" ? "已锁屏 · 可登录 Windows" :
          d.lockState === "service" ? "锁屏服务准备中" : d.lockState === "system" ? "等待本机确认" :
          d.lockState === "authorization" ? "当前 Windows 会话未授权" : "已锁屏，等待本机解锁";
      const { item, actions } = row(icon, d.note || d.name, status, online);
      item.classList.add("device");
      if (d.note) item.querySelector(".detail b").after(element("small", d.name));
      if (typeof d.note === "string") {
        const edit = button("备注", () => editDeviceNote(d), "quiet");
        edit.disabled = !ready;
        edit.title = "编辑设备备注 · " + d.name;
        actions.append(edit);
      }
      const files = button("文件传输", () => routed(() => ask(d, true)));
      files.disabled = !online || !d.allow || d.busy || d.locked;
      const start = button("连接", () => routed(() => ask(d)), "primary");
      start.disabled = !online || !d.allow || d.busy || (d.locked && (d.desktop !== "locked" || d.lockState !== "ready"));
      const caption = d.note ? d.note + "（" + d.name + "）" : d.name;
      actions.append(files, start, remove("移除设备", caption + " 将退出登录，远控授权、分享配置和虚拟地址也会移除。", "revoke", { id: d.id }));
      result.append(item);
    } else if (page === "tunnels") {
      result.append(renderShare(d));
    } else {
      const block = element("section", undefined, "group");
      const members = d.members;
      const count = members.filter(m => ready && m.ready).length;
      const role = d.owned ? "我的网络" : "来自 " + d.owner;
      const {item,actions} = row(icon, d.name, role + " · " + (ready ? count + " 台网卡就绪" : "状态未知"), count > 0);
      actions.append(d.owned ?
        remove("删除网络", d.name + " 的所有成员都将断开，虚拟 IP 会被释放。", "delete_network", {network: d.id}) :
        remove("退出受邀网络", "此账号的全部设备都将退出并放弃授权，重新加入需要对方再次邀请。", "decline_network", {network: d.id}));
      block.append(item);
      for (const member of members) {
        const line = element("div", undefined, "member");
        const label = element("span", member.name);
        const status = !ready ? "状态未知" : member.ready ? "网卡就绪" : member.online ? "未连接网络" : "离线";
        label.append(element("small", member.user + " · " + status));
        line.append(label, button(member.ip, () => copy(member.ip), "", "copy"));
        block.append(line);
      }
      if (d.services.length) block.append(element("h3", d.owned ? "服务授权" : "获准访问", "grants-title"));
      for (const rule of d.services) {
        const device = members.find(m => m.id === rule.device);
        const line = element("div", undefined, "member");
        const access = (device?.name || "设备") + " · " + rule.protocol.toUpperCase() + " " + rule.port;
        line.append(element("span", (d.owned ? rule.guest + " → " : "") + access));
        if (d.owned) line.append(remove("撤销服务授权", rule.guest + " 将失去对 " + access + " 的访问权限。",
          "revoke_service", {network:d.id, id:rule.id}));
        block.append(line);
      }
      result.append(block);
    }
  }
  $("content").replaceChildren(result);
  syncRelay();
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
function editDeviceNote(device) {
  const form = element("form");
  const label = element("label", "设备原名 · " + device.name);
  const input = element("input");
  input.autocomplete = "off";
  input.placeholder = "例如：书房电脑";
  input.setAttribute("aria-label", "设备备注");
  input.value = device.note;
  label.append(input);
  const error = element("div", "", "error");
  error.setAttribute("role", "alert");
  form.append(label, element("small", "同账号同步，最多 32 个字符。留空保存可清除备注。"), error);
  form.addEventListener("submit", event => {
    event.preventDefault();
    const note = input.value.trim();
    const current = state.devices.find(d => d.id === device.id);
    if (!current) error.textContent = "该设备已移除。";
    else if (current.note !== device.note) error.textContent = "备注已在其他设备修改，请重新打开。";
    else if ([...note].length > 32 || /[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/u.test(note))
      error.textContent = "请填写不超过 32 个字符的单行备注。";
    else if (note === current.note || send("device_note", { id: device.id, note })) hideModal();
    else error.textContent = "服务器连接已断开，请稍后重试。";
  });
  modal("设备备注", form, [button("取消", hideModal), button("保存", () => form.requestSubmit(), "primary")]);
  input.focus();
  input.select();
}

function settings() {
  const box = element("div");
  box.append(element("p", state.user + " · " + state.domain),
    button("连接方式", () => routeForm(settings), "wide", "arrow"),
    button("修改密码", () => accountForm(false), "wide", "arrow"));
  if (state.admin) box.append(button("添加账号", () => accountForm(true), "wide", "arrow"), relaySection());
  modal("账号设置", box, [button("关闭", hideModal)]);
  syncRelay();
}

// The origin already separates servers, so the key only needs the user.
const routeKey = () => "nestlink.route." + state.user;
function routePreference() {
  let saved = routeMemory.get(state.user);
  if (!saved) try { saved = localStorage.getItem(routeKey()); } catch { /* Storage is blocked. */ }
  return Object.hasOwn(routes, saved) ? saved : "auto";
}
function saveRoute(value) {
  try {
    localStorage.setItem(routeKey(), value);
    routeMemory.delete(state.user);
  } catch { routeMemory.set(state.user, value); }
  syncRelay();
}
function routeChoice() {
  const saved = routePreference();
  if (relayAllowed) return saved;
  return saved === "relay" ? "blocked" : "direct";
}
// Never turn "始终中转" into a direct attempt without asking.
function routed(action) {
  if (routeChoice() !== "blocked") { action(); return; }
  modal("当前无法使用中转",
    "此浏览器设置为“始终中转”，但管理员已关闭中转。改为自动后会尝试直连，对方可能看到你的网络地址。",
    [button("取消", hideModal), button("改为自动并继续", () => {
      saveRoute("auto");
      hideModal();
      action();
    }, "primary")]);
}
function routeForm(back) {
  const box = element("div"), options = element("div", undefined, "routes");
  options.setAttribute("role", "radiogroup");
  options.setAttribute("aria-labelledby", "dialog-title");
  options.setAttribute("aria-describedby", "route-note");
  for (const [value, [name, detail]] of Object.entries(routes)) {
    const option = element("label", undefined, "route-option"), input = element("input");
    const text = element("span"), title = element("b", name), hint = element("small", detail);
    title.id = "route-" + value;
    hint.id = title.id + "-detail";
    input.type = "radio";
    input.name = "route";
    input.value = value;
    input.setAttribute("aria-labelledby", title.id);
    input.setAttribute("aria-describedby", hint.id);
    input.addEventListener("change", () => saveRoute(value));
    text.append(title, hint);
    option.append(input, text);
    options.append(option);
  }
  const note = element("small");
  note.id = "route-note";
  note.setAttribute("role", "status");
  box.append(element("p", "用于由此浏览器发起的远控和文件传输，从下次连接开始生效。"), options, note);
  modal("连接方式", box, [back ? button("返回", back) : button("关闭", hideModal)], back);
  syncRelay();
  box.querySelector(":checked").focus();
}

function relaySection() {
  const section = element("section", undefined, "policy");
  const label = element("b", "允许所有用户使用中转"), status = element("small");
  const help = element("small", "适用于远程桌面、文件传输、虚拟组网和临时协助，远控双方无需单独授权中转。");
  const error = element("div", "", "error"), toggle = element("button", undefined, "switch");
  label.id = "relay-label";
  status.id = "relay-state";
  status.setAttribute("role", "status");
  help.id = "relay-help";
  error.id = "relay-error";
  error.setAttribute("role", "alert");
  toggle.id = "relay-switch";
  toggle.type = "button";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-labelledby", label.id);
  toggle.setAttribute("aria-describedby", status.id + " " + help.id);
  toggle.addEventListener("click", () => { if (!relayRequest) relayForm(!relayAllowed); });
  section.append(label, toggle, status, help, error);
  return section;
}
function relaySettings() {
  settings();
  $("relay-switch")?.focus();
}
function relayForm(enabled) {
  const box = element("div"), progress = element("small"), error = element("div", "", "error");
  progress.id = "relay-progress";
  progress.setAttribute("role", "status");
  error.id = "relay-error";
  error.setAttribute("role", "alert");
  box.append(...(enabled ? [
    element("p", "此服务器的所有用户都可以使用中转，包括临时协助。流量会占用此服务器的带宽。"),
    element("p", "仅转发已获准的加密会话。设备授权、控制密码与本机确认规则不变。"),
  ] : [
    element("p", "正在使用中转的远程桌面、文件传输和虚拟组网会立即中断。"),
    element("p", "允许直连的连接会尝试改为直连，但不一定成功。未完成的文件可能需要重新发送。"),
  ]), progress, error);
  const cancel = button("取消", relaySettings);
  const commit = button(enabled ? "开启中转" : "关闭中转", () => requestRelay(enabled),
    enabled ? "primary" : "danger");
  commit.id = "relay-commit";
  commit.dataset.enabled = String(enabled);
  modal(enabled ? "开启服务器中转？" : "关闭服务器中转？", box, [cancel, commit], relaySettings);
  syncRelay();
  cancel.focus();
}
function requestRelay(enabled) {
  if (relayRequest) return;
  $("relay-error").textContent = "";
  if (!send("relay_policy", { enabled })) {
    relayFailed("未连接到服务器，设置没有更改。");
    return;
  }
  relayRequest = { enabled, timer: setTimeout(() =>
    relayFailed("服务器没有确认这项更改。当前显示的是服务器上次报告的状态，可以重试。"), 10000) };
  syncRelay();
}
function relayFailed(text) {
  clearTimeout(relayRequest?.timer);
  relayRequest = undefined;
  // A toast sits behind an open dialog and is inert there.
  if ($("relay-error")) $("relay-error").textContent = text;
  else toast(text);
  syncRelay();
}
function setRelay(enabled) {
  if (typeof enabled !== "boolean") return;
  const changed = enabled !== relayAllowed;
  relayAllowed = enabled;
  if (state) state.relayAllowed = enabled;
  if (relayRequest?.enabled === enabled) {
    clearTimeout(relayRequest.timer);
    relayRequest = undefined;
    if (!$("modal").open) toast(enabled ? "已开启中转，所有用户均可使用" : "已关闭中转");
  }
  // This also covers a late answer, or another administrator making the same change.
  if ($("relay-commit")?.dataset.enabled === String(enabled)) relaySettings();
  syncRelay();
  if (changed) channel?.relayPolicy?.(enabled);
}
function syncRelay() {
  if (!state || !token) return;
  const saved = routePreference(), choice = routeChoice(), pending = Boolean(relayRequest);
  $("route-button").textContent = "连接方式 · " + (choice === "blocked" ? "中转不可用" : routes[choice][0]);
  $("route-button").classList.toggle("attention", choice === "blocked");
  if ($("relay-switch")) {
    $("relay-switch").setAttribute("aria-checked", String(relayAllowed));
    $("relay-switch").setAttribute("aria-disabled", String(pending));
    $("relay-state").textContent = pending ? "正在等待服务器确认…" : relayAllowed ? "已开启" : "已关闭";
  }
  if ($("relay-commit")) {
    $("relay-commit").setAttribute("aria-disabled", String(pending));
    $("relay-progress").textContent = pending ? "正在等待服务器确认…" : "";
  }
  if (!$("route-note")) return;
  document.querySelectorAll("#modal [name=route]").forEach((input) => {
    input.checked = input.value === saved;
    input.disabled = input.value === "relay" && saved !== "relay" && !relayAllowed;
  });
  $("route-note").textContent = (choice === "blocked" ? "管理员已关闭中转，“始终中转”目前无法连接。请改选其他方式。" :
    relayAllowed ? "服务器已开启中转。" : "管理员未开启中转，目前只会尝试直连。") +
    (routeMemory.has(state.user) ? "浏览器不允许保存设置，重新打开页面后需再次选择。" : "");
}
window.addEventListener("storage", syncRelay);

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
  if (!create) form.append(element("p", "修改后，其他设备会退出登录。已登记电脑的隧道配置和虚拟地址会保留。如有设备遗失，请同时移除它。"));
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
document.addEventListener("click", (event) => {
  const node = event.target.closest("button");
  if (!node) return;
  if (node.dataset.page) { page = node.dataset.page; render(); return; }
  switch (node.dataset.action) {
    case "logout": signOut(); break;
    case "settings": settings(); break;
    case "history": send("history"); break;
    case "assist": assistForm(); break;
    case "route": routeForm(); break;
    case "full":
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if ($("viewer").classList.contains("immersive")) toast("按 F11 退出浏览器全屏");
      else if ($("viewer").requestFullscreen) $("viewer").requestFullscreen({navigationUI: "hide"})
        .catch(() => toast("无法进入全屏，请尝试 F11"));
      else toast("此浏览器不支持页面全屏");
      break;
    case "end": end(); break;
  }
});
