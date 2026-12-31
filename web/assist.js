"use strict";

const assistErrors = new Map([
  ["control_password", "控制密码错误、未设置或已过期。"],
  ["throttled", "尝试次数过多，请稍后再试。"],
  ["assist", "找不到这台设备，请核对编码，并确认对方已开启协助。"],
  ["offline", "暂时无法连接服务器，请检查网络后重试。"],
  ["relay_off", "该服务器未开启中转，改选自动或仅直连后再试。"],
  ["denied", "对方拒绝了这次请求。"],
  ["timeout", "对方没有及时确认，可以再试一次。"]
]);
let assistAttempt = null, visiting = false, assistSeries = 0;
// A signed-in socket loss closes the dialog. Restore only the non-secret
// fields when the same sign-in opens it again, never across account changes.
const interruptedAssist = new WeakMap();

function deviceCode(text) {
  const digits = String(text).normalize("NFKC").replace(/[\s-]/g, "");
  return /^[0-9]{9}$/.test(digits) ? digits : "";
}
function groupCode(code) {
  return code.replace(/(\d{3})(?=\d)/g, "$1 ");
}
function controlPassword(text) {
  return /^(?=.*[0-9])(?=.*[A-Za-z])[A-Za-z0-9]{8,32}$/.test(text);
}
// Only the origin survives, so a pasted link cannot carry credentials along.
function assistUrl(text) {
  const raw = String(text).trim();
  if (/[?#@\\\s]/.test(raw)) return "";
  if (!raw) return "";
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw);
    if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || !url.hostname) return "";
    return url.origin + "/#assist";
  } catch { return ""; }
}

function assistInput(parent, title, options) {
  const label = element("label", title), node = element("input");
  Object.assign(node, {autocomplete: "off", spellcheck: false, ...options});
  label.append(node);
  parent.append(label);
  return node;
}
function assistError(parent, ...inputs) {
  const box = element("div", "", "error");
  box.id = "assist-error-" + ++assistSeries;
  box.setAttribute("role", "alert");
  for (const node of inputs) node.setAttribute("aria-describedby", box.id);
  parent.append(box);
  return (text, node) => {
    for (const each of inputs) each.removeAttribute("aria-invalid");
    box.textContent = text;
    if (!node) return;
    node.setAttribute("aria-invalid", "true");
    node.focus();
  };
}

function assistPanel(code = "", retry = false) {
  const root = element("div", undefined, "assist"), form = element("form");
  form.noValidate = true;
  const codeInput = assistInput(form, "对方的设备编码", {name: "code", inputMode: "numeric",
    maxLength: 20, placeholder: "9 位数字，例如 482 615 930", value: groupCode(code)});
  codeInput.onblur = () => {
    const clean = deviceCode(codeInput.value);
    if (clean) codeInput.value = groupCode(clean);
  };
  const row = element("div", undefined, "secret");
  const secret = assistInput(row, "控制密码（可不填）", {name: "secret", type: "password",
    maxLength: 64, placeholder: "8–32 位数字和字母"});
  const eye = element("button", "显示");
  eye.type = "button";
  const reveal = on => {
    secret.type = on ? "text" : "password";
    eye.textContent = on ? "隐藏" : "显示";
    eye.setAttribute("aria-label", on ? "隐藏控制密码" : "显示控制密码");
  };
  reveal(false);
  eye.onclick = () => reveal(secret.type === "password");
  row.append(eye);
  const hint = element("small", "留空则由对方在电脑前确认。");
  form.append(row, hint);
  const route = element("select");
  route.name = "route";
  for (const [value, [label]] of Object.entries(routes)) {
    const item = element("option", label);
    item.value = value;
    route.append(item);
  }
  route.value = token ? routePreference() : "auto";
  const choice = element("label", "连接方式", "assist-route");
  choice.append(route);
  form.append(choice);
  const report = assistError(form, codeInput, secret, route);
  const note = form.querySelector(".error");
  const submit = element("button", "", "primary wide");
  const manual = element("button", "改为请求确认", "wide assist-retry-manual");
  manual.type = "button";
  manual.hidden = true;
  const updateButton = () => {
    submit.textContent = retry ? "用密码重新连接" : secret.value ? "使用密码连接" : "请求对方确认";
    if (!retry || !manual.hidden) return;
    manual.hidden = false;
    secret.required = true;
    secret.previousSibling.data = "控制密码";
    secret.placeholder = "请重新输入控制密码";
    hint.textContent = "上次的密码已清除，也可改由对方在电脑前确认。";
    note.classList.add("assist-retry-note");
    note.tabIndex = -1;
    row.before(note);
  };
  secret.addEventListener("input", updateButton);
  form.append(submit, manual);
  updateButton();
  const connect = async consent => {
    if (submit.disabled) return;
    const target = deviceCode(codeInput.value), password = consent ? "" : secret.value;
    if (!target) return report("请输入对方的 9 位设备编码。", codeInput);
    if (retry && !consent && !password)
      return report("请输入控制密码，或点“改为请求确认”。", secret);
    if (password && !controlPassword(password))
      return report("控制密码为 8–32 位，须同时包含英文字母和数字。", secret);
    report("");
    secret.value = "";
    reveal(false);
    // Commit to password mode before preflight, even if the form is not replaced.
    if (password) {
      retry = true;
      updateButton();
    }
    submit.disabled = manual.disabled = true;
    submit.textContent = "正在连接…";
    try {
      await startAssist(target, password, route.value);
    } catch (e) {
      if (root.isConnected) root.report(e.message);
      else toast(assistErrors.get(e.message) || message(e.message));
    } finally {
      submit.disabled = manual.disabled = false;
      updateButton();
    }
  };
  form.onsubmit = event => { event.preventDefault(); connect(false); };
  manual.onclick = () => connect(true);

  const elsewhere = element("details"), jump = element("form");
  jump.noValidate = true;
  const server = assistInput(jump, "对方的服务器地址", {name: "server", inputMode: "url",
    maxLength: 256, placeholder: "例如 console.example.com"});
  jump.append(element("small", "会在新标签页打开，请在那里输入编码和密码。"));
  const refuse = assistError(jump, server);
  jump.append(element("button", "在新标签页打开", "wide"));
  jump.onsubmit = event => {
    event.preventDefault();
    const url = assistUrl(server.value);
    if (!url) return refuse("请输入有效的 HTTPS 服务器地址。", server);
    if (url === location.origin + "/#assist")
      return refuse("这就是当前服务器，请直接在下方填写设备编码。", server);
    refuse("");
    window.open(url, "_blank", "noopener,noreferrer");
    toast("请在新页面核对服务器地址后填写设备编码。");
  };
  const summary = element("summary"), where = element("span", "当前服务器 ", "assist-host");
  where.append(element("b", location.host));
  summary.append(glyph("globe"), where, element("span", "跨网协助", "assist-change"));
  elsewhere.append(summary, jump);
  // Before the form in the DOM, so focus order matches what is shown.
  root.append(elsewhere, form);
  root.report = reason => {
    const field = reason === "relay_off" ? route : reason === "assist" ? codeInput :
      reason === "control_password" ? secret : null;
    const focusNote = retry && (!field || matchMedia("(pointer: coarse)").matches);
    report(assistErrors.get(reason) || message(reason), focusNote ? null : field);
    if (focusNote) {
      note.focus();
      // Keep both choices in reach on short screens without opening the keyboard.
      manual.scrollIntoView({block: "nearest"});
    }
  };
  return root;
}

async function startAssist(code, password, route) {
  if (waiting || session || checkingVideo || assistAttempt) return;
  if (token && !ready) throw new Error("offline");
  if (token && route === "relay" && !relayAllowed) throw new Error("relay_off");
  const attempt = assistAttempt = {code, password, route, requested: Boolean(password)};
  try {
    await ask({id: "", code, name: "对方电脑"});
  } finally {
    if (assistAttempt === attempt && !waiting && !session) finishAssist();
  }
}

function finishAssist() {
  const attempt = assistAttempt;
  assistAttempt = null;
  if (token && !ready && identity) {
    const form = $("modal").querySelector(".assist [name=secret]:required")?.form;
    if (attempt?.requested) interruptedAssist.set(identity, {code: attempt.code, route: attempt.route});
    else if (form) interruptedAssist.set(identity, {
      code: deviceCode(form.elements.code.value), route: form.elements.route.value
    });
  }
  if (attempt) {
    attempt.password = "";
    clearTimeout(attempt.deadline);
  }
  if (visiting) {
    clearInterval(heartbeat);
    const previous = socket;
    socket = state = identity = undefined;
    ready = visiting = relayAllowed = false;
    previous?.close();
    $("login").inert = false;
  }
  return attempt;
}

function failedAssist(reason) {
  const attempt = assistAttempt;
  if (!attempt) return false;
  closeViewer(reason);
  const panel = (token ? assistForm : mountGuest)(attempt.code, attempt.requested);
  panel.querySelector("select").value = attempt.route;
  panel.report(reason);
  return true;
}

// A signed-out visitor has a one-call socket and a new key pair. The
// destination receives no originating account credentials or device name.
async function openGuest(attempt) {
  visiting = true;
  const health = await fetch("/health", {cache: "no-store", credentials: "omit", redirect: "error",
    signal: AbortSignal.timeout(9000)});
  if (!health.ok) throw new Error("offline");
  const info = await health.json(), fresh = await webIdentity();
  if (attempt !== assistAttempt || !visiting) return;
  version = info.version;
  identity = fresh;
  const ws = socket = new WebSocket("wss://" + location.host + "/api/v1/assist");
  ws.binaryType = "arraybuffer";
  ws.onopen = () => {
    if (ws !== socket || attempt !== assistAttempt) return;
    ws.send(JSON.stringify({op: "guest", version, web: true, code: attempt.code,
      publicKey: fresh.publicKey, access: attempt.requested ? "password" : "consent", nonce: challenge}));
  };
  ws.onmessage = event => {
    if (ws !== socket || attempt !== assistAttempt) return;
    last = Date.now();
    try {
      if (event.data instanceof ArrayBuffer) return receiveRemote(event.data);
      const j = JSON.parse(event.data);
      if (j.op === "error") return failedAssist(j.code);
      if (j.op === "welcome" && !ready) {
        if (j.guest !== true || j.version !== version || !/^[0-9a-f]{16}$/.test(j.id)) throw new Error("identity");
        state = {me: j.id, user: "@guest"};
        ready = true;
        setRelay(j.relayAllowed);
        if (attempt.route === "relay" && !relayAllowed) return failedAssist("relay_off");
        readStun(j);
        heartbeat = setInterval(() => {
          if (Date.now() - last > 21000) ws.close();
          else send("ping");
        }, 7000);
        return;
      }
      if (!ready) throw new Error("identity");
      switch (j.op) {
        case "pong": break;
        case "waiting": waitingFor(j); break;
        case "challenge": answerChallenge(j); break;
        case "relay": channel?.relayTicket(j); break;
        case "relay_policy": setRelay(j.enabled); break;
        case "start":
          if (j.temporary !== true || j.user !== "@remote" || j.filesOnly) throw new Error("identity");
          startViewer(j);
          break;
        case "ended":
          if (j.sid !== session) break;
          if (waiting) return failedAssist(j.reason);
          closeViewer(j.reason);
          toast(endedMessage(j.reason));
          break;
        default: throw new Error("identity");
      }
    } catch { failedAssist("identity"); }
  };
  ws.onclose = () => {
    if (ws !== socket) return;
    if (waiting) failedAssist("disconnect");
    else { closeViewer("disconnect"); toast(message("disconnect")); }
  };
}

async function answerChallenge(j) {
  const a = assistAttempt;
  if (!a || !a.requested || !waiting || j.sid !== session || a.challenged) return;
  a.challenged = true;
  try {
    if (![j.nonce, j.salt, challenge].every(x => typeof x === "string" && /^[a-f0-9]{32}$/.test(x)) ||
        ![state.me, host.id, session].every(x => typeof x === "string" && /^[a-f0-9]{16}$/.test(x)) ||
        !/^04[a-f0-9]{128}$/.test(host.publicKey)) throw new Error("identity");
    const me = state.me, peer = host.id, scope = "assist/proof/" + session + "/" + challenge + "/" + j.nonce;
    const binding = ["NestLink/assist/1", session, a.code, j.salt, me, peer, challenge, j.nonce,
      identity.publicKey, host.publicKey].join("\n");
    a.nonce = j.nonce;
    const [tx, rx] = await sessionKeys(identity, me, peer, host.publicKey, scope);
    if (a !== assistAttempt || !waiting || j.sid !== session) return;
    const raw = utf.encode(a.password);
    a.password = "";
    const secret = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
    raw.fill(0);
    const key = await crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", iterations: 600000,
      salt: utf.encode("NestLink/assist/1/" + a.code + "/" + j.salt)}, secret,
      {name: "HMAC", hash: "SHA-256", length: 256}, false, ["sign", "verify"]);
    const tag = await crypto.subtle.sign("HMAC", key, utf.encode("viewer\n" + binding));
    const proof = hex(await sealRecord(tx, 1n, tag));
    if (a !== assistAttempt || !waiting || j.sid !== session) return;
    a.verify = async start => {
      if (start.hostNonce !== a.nonce || !start.control || !/^[0-9a-f]{112}$/.test(start.hostProof)) return false;
      const remote = await openRecord(rx, 1n, hexBytes(start.hostProof));
      return crypto.subtle.verify("HMAC", key, remote, utf.encode("host\n" + binding));
    };
    if (!send("prove", {sid: session, proof})) failedAssist("disconnect");
  } catch { if (a === assistAttempt) failedAssist("identity"); }
}

function assistForm(code = "", retry = false) {
  const saved = !code && interruptedAssist.get(identity);
  interruptedAssist.delete(identity);
  const panel = assistPanel(saved ? saved.code : code, retry || !!saved);
  modal("临时协助", panel, [button("关闭", hideModal)]);
  if (saved) {
    panel.querySelector("select").value = saved.route;
    panel.report("disconnect");
  } else if (!retry) panel.querySelector("[name=code]").focus();
  return panel;
}
function mountGuest(code = "", retry = false) {
  const panel = assistPanel(code, retry);
  $("guest").replaceChildren(panel);
  return panel;
}
function showEntry(name) {
  for (const each of ["login", "assist"]) {
    const on = each === name;
    $("tab-" + each).setAttribute("aria-selected", String(on));
    $("tab-" + each).tabIndex = on ? 0 : -1;
    $("panel-" + each).hidden = !on;
  }
}
function chooseEntry(name) {
  if (assistAttempt || token) return;
  $("credentials").elements.password.value = "";
  if (name === "login") mountGuest();
  history.replaceState(null, "", name === "assist" ? "#assist" : location.pathname + location.search);
  showEntry(name);
  $("tab-" + name).focus();
}
function syncEntry() {
  showEntry(location.hash === "#assist" ? "assist" : "login");
}
for (const [name, next] of [["login", "assist"], ["assist", "login"]]) {
  $("tab-" + name).addEventListener("click", () => chooseEntry(name));
  $("tab-" + name).addEventListener("keydown", event => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    chooseEntry(next);
  });
}
addEventListener("hashchange", syncEntry);
mountGuest();
syncEntry();
