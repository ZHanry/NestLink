"use strict";

let windowsLogin, canLogon = false, desktopState = "";
const windowsForm = $("windows"), windowsOpen = $("windows-open");
const loginErrors = {
  module: "无法加载 Windows 登录组件，请检查服务端版本和浏览器网络。",
  certificate: "无法验证这台电脑的远程桌面证书，登录已停止。",
  credentials: "Windows 登录未成功，请检查用户名、密码及远程桌面权限。",
  nla: "对方电脑未提供可用的网络级别身份验证。",
  closed: "Windows 连接已结束",
  timeout: "Windows 登录超时，请重试。",
  unavailable: "对方电脑的远程桌面服务或证书暂不可用。"
};
function showDesktop() {
  windowsOpen.hidden = !canLogon || !!windowsLogin;
  if (windowsLogin) return;
  if (locked) {
    cover(desktopState === "secure" ? "请在对方电脑完成系统确认，随后自动继续" :
      desktopState === "display" ? "暂时无法获取显示画面，正在重试" :
      desktopState === "login" ? "正在切换 Windows 桌面…" :
      canLogon ? "对方电脑已锁屏" : "对方电脑已锁屏，解锁后自动继续");
  } else if (!firstFrame) cover("等待画面…");
}
function windowsRights(j) {
  desktopState = j.desktop || "";
  canLogon = locked && desktopState === "locked" && control && j.unlock === true &&
    host?.temporary === false && host.user === state.user;
  if (windowsLogin && !canLogon &&
      !(locked && control && desktopState === "login" && windowsLogin.id)) stopWindows();
  showDesktop();
}
function stopWindows(reason, sendClose = true) {
  const prev = windowsLogin;
  windowsLogin = null;
  windowsForm.reset();
  windowsForm.hidden = true;
  $("windows-stop").hidden = windowsOpen.hidden = true;
  if (!prev) return;
  clearTimeout(prev.timer);
  prev.worker.terminate();
  if (prev.id && sendClose && prev.owner === channel)
    channel.tell({kind: "windows", action: "close", id: prev.id}, true);
  firstFrame = false;
  context.clearRect(0, 0, screenCanvas.width, screenCanvas.height);
  showDesktop();
  access();
  if (reason) toast(loginErrors[reason] || "Windows 连接失败，请重试。");
}
function windowsTimeout(login, delay) {
  clearTimeout(login.timer);
  login.timer = setTimeout(() => {
    if (windowsLogin === login) stopWindows("timeout");
  }, delay);
}
windowsOpen.onclick = () => {
  if (!channel || !canLogon || windowsLogin || !locked || recovering) return;
  let worker;
  try { worker = new Worker("/logon-worker.js", {type: "module"}); }
  catch { toast(loginErrors.module); return; }
  const login = windowsLogin = {worker, owner: channel};
  windowsOpen.hidden = $("cover").hidden = true;
  windowsForm.hidden = false;
  $("windows-host").textContent = host.name;
  $("windows-submit").disabled = true;
  $("windows-status").textContent = "正在加载安全登录组件…";
  $("windows-user").focus();
  windowsTimeout(login, 60000);
  worker.onerror = () => { if (windowsLogin === login) stopWindows("module"); };
  worker.onmessage = ({data: m}) => {
    if (windowsLogin !== login || channel !== login.owner) return;
    if (m.kind === "end") { stopWindows(m.value); return; }
    if (m.kind === "loaded") {
      login.loaded = true;
      $("windows-submit").disabled = false;
      $("windows-status").textContent = "";
      windowsTimeout(login, 180000);
      return;
    }
    if (!login.started) return;
    if (m.kind === "size") {
      screenCanvas.width = m.value;
      screenCanvas.height = m.x;
      windowsForm.hidden = true;
      $("windows-stop").hidden = false;
      cover("正在加载 Windows 桌面…");
      screenCanvas.focus();
    } else if (m.kind === "paint") {
      context.putImageData(new ImageData(m.value, m.width, m.height), m.x, m.y);
      clearTimeout(login.timer);
      if (!login.active) {
        login.active = true;
        $("cover").hidden = true;
        access();
      }
    } else if (m.kind === "ack" || m.kind === "data") {
      const data = m.kind === "ack" ? utf.encode("a" + m.value) : concat(utf.encode("d"), m.value);
      channel.send(concat(utf.encode("D" + login.id), data), true);
    }
  };
};
windowsForm.onsubmit = event => {
  event.preventDefault();
  const login = windowsLogin;
  if (!login?.loaded || login.id || !canLogon || channel !== login.owner || !locked) return;
  login.id = nonce().slice(0, 16);
  $("windows-submit").disabled = true;
  $("windows-status").textContent = "正在连接对方的 Windows…";
  channel.tell({kind: "windows", action: "open", id: login.id}, true);
  windowsTimeout(login, 15000);
};
$("windows-cancel").onclick = $("windows-stop").onclick = () => stopWindows();

function windowsEvent(j) {
  const login = windowsLogin;
  if (!login?.id || j.id !== login.id || login.owner !== channel) return;
  if (j.action === "failed" || j.action === "close") {
    stopWindows(j.action === "failed" ? "unavailable" : "closed", false);
    return;
  }
  if (j.action !== "ready" || login.started || !control || !locked) return;
  if (!/^[a-f0-9]{64}$/.test(j.certificate) || typeof j.computer !== "string" ||
      !j.computer || j.computer.length > 63 || /[\x00-\x1f\\\/]/.test(j.computer)) {
    stopWindows("certificate");
    return;
  }
  login.started = true;
  login.worker.postMessage({kind: "start", computer: j.computer, certificate: j.certificate,
    user: $("windows-user").value.trim(), password: $("windows-password").value});
  windowsForm.reset();
  windowsForm.hidden = true;
  $("windows-stop").hidden = false;
  cover("正在验证 Windows 身份…");
  windowsTimeout(login, 60000);
}
function windowsData(data) {
  const login = windowsLogin;
  if (!login?.started || login.owner !== channel || data.length < 18 ||
      decode.decode(data.subarray(1, 17)) !== login.id) return;
  if (data[17] === 100 && data.length > 18 && data.length <= 32768 + 18) {
    const value = data.subarray(18);
    login.worker.postMessage({kind: "data", value}, [value.buffer]);
  } else if (data[17] === 97 && data.length <= 23 && /^[1-9]\d{0,4}$/.test(decode.decode(data.subarray(18)))) {
    login.worker.postMessage({kind: "ack", value: Number(decode.decode(data.subarray(18)))});
  } else stopWindows("session");
}

// Windows Set 1 scan codes preserve physical keys and left/right modifiers.
const scan = {Escape:1, Minus:12, Equal:13, Backspace:14, Tab:15, BracketLeft:26, BracketRight:27,
  Enter:28, ControlLeft:29, Semicolon:39, Quote:40, Backquote:41, ShiftLeft:42, Backslash:43,
  Comma:51, Period:52, Slash:53, ShiftRight:54, NumpadMultiply:55, AltLeft:56, Space:57, CapsLock:58,
  NumLock:69, ScrollLock:70, Numpad7:71, Numpad8:72, Numpad9:73, NumpadSubtract:74,
  Numpad4:75, Numpad5:76, Numpad6:77, NumpadAdd:78, Numpad1:79, Numpad2:80, Numpad3:81, Numpad0:82,
  NumpadDecimal:83, IntlBackslash:86, F11:87, F12:88, NumpadEnter:0xe01c, ControlRight:0xe01d,
  NumpadDivide:0xe035, AltRight:0xe038, Home:0xe047, ArrowUp:0xe048, PageUp:0xe049, ArrowLeft:0xe04b,
  ArrowRight:0xe04d, End:0xe04f, ArrowDown:0xe050, PageDown:0xe051, Insert:0xe052, Delete:0xe053,
  MetaLeft:0xe05b, MetaRight:0xe05c, ContextMenu:0xe05d};
for (const [base, row] of [[16,"QWERTYUIOP"],[30,"ASDFGHJKL"],[44,"ZXCVBNM"]])
  for (let i = 0; i < row.length; ++i) scan["Key" + row[i]] = base + i;
for (let i = 0; i < 10; ++i) {
  scan["Digit" + ((i + 1) % 10)] = i + 2;
  scan["F" + (i + 1)] = i + 59;
}
function windowsInput(kind, args) {
  const login = windowsLogin;
  if (!login?.active || !control || !locked || channel !== login.owner) return;
  if (kind === "key" && !scan[args.code]) return;
  const value = kind === "key" ? scan[args.code] : args.button ?? args.delta ?? 0;
  login.worker.postMessage({kind, value, down: !!args.down,
    x: Math.round((args.x || 0) * (screenCanvas.width - 1) / 65535),
    y: Math.round((args.y || 0) * (screenCanvas.height - 1) / 65535)});
}
