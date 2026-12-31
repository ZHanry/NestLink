"use strict";

// The active display and every switch are confirmed by the host. The
// browser never sends a device ID, an arbitrary Windows mode or a path.
const viewer = $("viewer"), viewerBar = $("viewer-tools"), ball = $("ball");
const settingErrors = new Map(Object.entries({
  exposed: "部分屏幕未遮挡，旁人可能看到桌面", unverified: "防窥效果待验证，旁人可能看到桌面",
  shade: "防窥未生效，被控端仍能看到桌面", mute: "无法静音，请检查被控端的音频输出",
  unmuted: "静音已停止，请检查被控端声音", lock: "被控端的系统策略不允许锁屏",
  super: "虚拟屏无法独占显示，请检查驱动或占用", hotkey: "被控端的紧急退出快捷键已被占用",
  restore: "设置未完全还原，请在被控端检查", changed: "显示器已变化，请重新选择",
  noFrame: "画面没有恢复，已还原显示设置", busy: "上一次操作还在处理，请稍后重试",
  slow: "被控端设置仍未完成，请检查防窥和显示状态",
  guard: "无法启动设置助手，请在被控端检查", timeout: "未收到设置确认，请检查连接"
}));
let displayInfo, protections = {}, settingsSequence = 0, settingsWait;
const dimension = m => m && Number.isInteger(m.width) && m.width >= 320 && m.width <= 32768 &&
  Number.isInteger(m.height) && m.height >= 200 && m.height <= 32768;
const sizeLabel = m => m.width + " × " + m.height;
const displayName = (m, i) => "显示屏 " + (i + 1) + (m.name ? "（" + m.name + "）" : "");

function resetOptions(clearDisplays) {
  clearTimeout(settingsWait);
  settingsSequence = 0;
  protections = {};
  if (clearDisplays) displayInfo = null;
}

function receiveDisplays(j) {
  if (!Number.isInteger(j.revision) || j.revision < 1 || j.revision > 2147483647 ||
      j.revision < (displayInfo?.revision || 0) || !Number.isInteger(j.count) || j.count < 1 || j.count > 16 ||
      !Number.isInteger(j.screen) || j.screen < 0 || j.screen >= j.count ||
      !Array.isArray(j.monitors) || j.monitors.length !== j.count || !j.monitors.every(m =>
        dimension(m) && typeof m.name === "string" && m.name.length <= 256 &&
        Number.isInteger(m.scale) && m.scale >= 0 && m.scale <= 1000) ||
      !Array.isArray(j.modes) || j.modes.length > 96 || !j.modes.every(dimension) ||
      !Array.isArray(j.scales) || j.scales.length > 12 ||
      !j.scales.every(v => [100,125,150,175,200,225,250,300,350,400,450,500].includes(v))) return false;
  for (const output of j.monitors)
    output.name = output.name.replace(/[\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, "").trim();
  if (j.revision !== displayInfo?.revision || j.screen !== displayInfo?.screen) {
    cancelAnimationFrame(moveHandle);
    moveHandle = 0;
    forwardedKeys.clear();
    heldButtons.clear();
    clearPointer();
  }
  displayInfo = j;
  $("outputs").replaceChildren(...j.monitors.map((m, i) =>
    new Option(displayName(m, i) + "  " + sizeLabel(m) + (m.scale ? " · " + m.scale + "%" : ""), i)));
  const current = j.monitors[j.screen];
  function choices(id, values, value, label) {
    const options = values.map((v, i) => new Option(label(v), i));
    const selected = values.findIndex(v => label(v) === label(value));
    if (selected === -1) options.unshift(new Option(value ? label(value) : "暂不支持", "-1"));
    $(id).replaceChildren(...options);
    $(id).dataset.current = String(selected);
  }
  choices("mode", j.modes, current, sizeLabel);
  choices("scale", j.scales, current.scale, v => v + "%");
  return true;
}

function waitForSetting() {
  clearTimeout(settingsWait);
  settingsWait = setTimeout(() => {
    protections.busy = false;
    protections.error = "timeout";
    if (!activePanel) toast(settingErrors.get("timeout"));
    drawControls();
  }, 20000);
}
function receiveOptions(j) {
  if (j.busy === true && j.error !== "slow") waitForSetting();
  else clearTimeout(settingsWait);
  const previous = protections.error, priorCover = protections.cover;
  protections = {error: typeof j.error === "string" ? j.error.slice(0, 40) : ""};
  protections.cover = ["exposed", "unverified"].includes(j.cover) ? j.cover : "";
  for (const k of ["allowed", "shade", "mute", "lock", "super", "driver", "modified", "busy"])
    protections[k] = j[k] === true;
  if (!activePanel && protections.error && previous !== protections.error)
    toast(settingErrors.get(protections.error) || "被控端未能应用设置，请重试");
  drawControls();
  if (priorCover !== protections.cover && full) revealBall();
}

function canAdjust() {
  return channel?.connected && !recovering && !locked && !desktopState && firstFrame &&
    displayInfo?.screen === monitor && control && inputGrant && host?.temporary === false &&
    host.user === state.user && protections.allowed;
}

function requestSetting(option, args = {}) {
  if (!canAdjust() || protections.busy || settingsSequence >= 2147483647) return;
  channel.tell({kind: "settings", option, ...args, screen: monitor, revision: displayInfo.revision,
    grant: inputGrant, sequence: ++settingsSequence});
  protections.busy = true;
  protections.error = "";
  waitForSetting();
  drawControls();
}

function drawControls() {
  const s = protections;
  const live = channel?.connected && !locked && !recovering && !desktopState;
  const selected = displayInfo?.monitors[monitor];
  const canSelect = live && firstFrame && selected && displayInfo.screen === monitor && !s.busy;
  const enabled = canAdjust() && !s.busy;
  $("monitor").hidden = !live || !selected;
  $("monitor-name").textContent = s.super ? "超级屏" : selected ? displayName(selected, monitor) : "显示设置";
  $("monitor").title = $("monitor-name").textContent + " · 显示设置";
  $("outputs").value = String(monitor);
  $("outputs").disabled = !canSelect || screens < 2 || s.super;
  $("mode").disabled = !enabled || !displayInfo?.modes.length;
  $("scale").disabled = !enabled || !displayInfo?.scales.length;
  for (const id of ["mode", "scale"]) $(id).value = $(id).dataset.current || "-1";
  $("restore").disabled = !enabled || !(s.modified || s.super);
  for (const id of ["mute", "lock", "super"]) {
    $(id).disabled = !enabled || (id === "super" && !s.super && !s.driver);
    $(id).setAttribute("aria-checked", String(!!s[id]));
    $(id).textContent = s[id] ? "开" : "关";
  }
  $("cover-alert").hidden = !s.cover || !live;
  $("cover-alert").textContent = settingErrors.get(s.cover) || "";
  ball.classList.toggle("cover-warning", !!s.cover);
  $("shade").options[1].text = s.cover ? "重新验证" : "隐私屏保";
  $("shade").value = s.cover ? "uncertain" : s.shade ? "on" : "off";
  $("shade").disabled = !enabled;
  $("shade-state").textContent = s.cover ? "请检查或重新验证" : s.shade ? "被控端屏幕已遮挡" : "遮挡被控端屏幕";
  $("mute-state").textContent = s.mute ? "已静音" : "关闭被控端播放声音";
  $("lock-state").textContent = s.lock ? "断开后锁定电脑" : "断开后不锁屏";
  $("super-state").textContent = s.super ? "仅虚拟屏显示" : s.driver ? "只在虚拟屏显示桌面" : "需在被控端安装虚拟屏驱动";
  const safetyError = s.cover || ["shade", "mute", "unmuted", "lock", "hotkey", "guard",
    "restore", "slow", "timeout"].includes(s.error);
  const status = !canAdjust() ? "不可更改" : s.busy && s.error !== "slow" ? "正在应用" : safetyError ? "设置异常" :
    s.shade && s.mute && s.lock ? "已保护" : "需关注";
  $("protection").textContent = status;
  $("shield").title = "安全状态 · " + status;
  $("protection").dataset.state = $("shield").dataset.state = status;
  const notice = s.cover && live ? settingErrors.get(s.cover) : !live ? "当前连接或 Windows 桌面暂不支持更改" : host?.temporary ? "临时协助中不能更改被控电脑设置" :
    !control ? "仅查看模式不能更改被控电脑" : !firstFrame ? "正在等待新画面…" : !canAdjust() ? "被控端暂不允许更改设置" :
    s.busy && s.error !== "slow" ? "正在应用，请稍候…" :
    s.error && (safetyError || activePanel !== $("safety-panel")) ? settingErrors.get(s.error) || "被控端未能应用设置，请重试" : "";
  const warn = !notice && s.shade && !s.lock;
  $("safety-note").textContent = notice || (warn ? "未开启自动锁屏，断开后桌面将直接可见" : "防窥与静音在结束远控后自动还原");
  $("display-note").textContent = notice || "仅在远控期间生效，断开后自动还原";
  $("safety-note").classList.toggle("warn", !!warn);
  $("safety-note").classList.toggle("failure", status === "设置异常");
  $("display-note").classList.toggle("failure", !!s.cover || (!!s.error && canAdjust()));
  if (activePanel === $("display-panel") && $("monitor").hidden) showPanel(null);
  positionTools();
}

$("outputs").onchange = () => {
  const screen = Number($("outputs").value);
  if (!$("outputs").disabled && screen !== monitor && displayInfo?.monitors[screen])
    channel.tell({kind: "select", screen, revision: displayInfo.revision});
  $("outputs").value = String(monitor);
};
$("mode").onchange = () => {
  const mode = displayInfo?.modes[Number($("mode").value)];
  if (mode) requestSetting("mode", {width: mode.width, height: mode.height});
};
$("scale").onchange = () => {
  const scale = displayInfo?.scales[Number($("scale").value)];
  if (scale) requestSetting("scale", {scale});
};
$("shade").onchange = () => requestSetting("shade", {value: $("shade").value === "on"});
$("restore").onclick = () => requestSetting("restore");
for (const name of ["mute", "lock", "super"]) $(name).onclick = () => requestSetting(name, {value: !protections[name]});

// Fullscreen uses the same controls as the title strip, laid out beside
// the ball. There is deliberately no top-edge mouse or touch handler.
const fullscreenMode = matchMedia("(display-mode: fullscreen)");
const centerOpen = () => viewer.classList.contains("center-open");
let f11 = false, full = false, leftDock = true, dockAt = .5, activePanel = null;
let gesture, tuckTimer, hoverTimer, ignoreClick = false;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(v, hi));

function dockY() {
  const space = Math.max(0, viewer.clientHeight - 44), gap = Math.min(64, space / 2);
  return clamp(Math.round(space * dockAt), gap, space - gap);
}
function positionTools() {
  if (viewer.hidden) return;
  const w = viewer.clientWidth, h = viewer.clientHeight;
  if (full && !gesture) {
    ball.classList.toggle("right", !leftDock);
    ball.style.left = (leftDock ? 8 : w - 52) + "px";
    ball.style.top = dockY() + "px";
  }
  const pop = activePanel || (centerOpen() ? viewerBar : null);
  if (!pop) return;
  let x, y;
  if (full) {
    x = leftDock ? 60 : w - pop.offsetWidth - 60;
    y = dockY() + 22 - pop.offsetHeight / 2;
  } else {
    const control = activePanel === $("safety-panel") ? $("shield") : $("monitor");
    const anchor = control.getBoundingClientRect();
    x = activePanel === $("safety-panel") ? anchor.left - 64 : anchor.left;
    y = viewerBar.getBoundingClientRect().bottom + 6;
  }
  pop.style.left = Math.round(clamp(x, 6, w - pop.offsetWidth - 6)) + "px";
  pop.style.top = Math.round(clamp(y, 6, h - pop.offsetHeight - 6)) + "px";
}
function revealBall() {
  clearTimeout(tuckTimer);
  clearTimeout(hoverTimer);
  ball.classList.remove("tucked");
  if (!full || activePanel || centerOpen() || locked || !firstFrame || recovering || protections.cover ||
      gesture || (exchange?.incoming && !exchange.accepted)) return;
  tuckTimer = setTimeout(() => {
    if (!ball.matches(":hover, :focus-visible")) ball.classList.add("tucked");
  }, 1600);
}
function showPanel(panel, focus = true) {
  if (!$("quality-panel").hidden) toggleQuality(false);
  const center = panel === viewerBar && full;
  activePanel = panel === viewerBar ? null : panel;
  viewer.classList.toggle("center-open", center);
  ball.setAttribute("aria-expanded", String(center));
  for (const id of ["shield", "monitor"]) {
    const button = $(id), target = $(button.getAttribute("aria-controls"));
    target.hidden = activePanel !== target;
    button.setAttribute("aria-expanded", String(!target.hidden));
  }
  $("viewer-scrim").hidden = !activePanel && !center;
  screenCanvas.inert = !$("viewer-scrim").hidden;
  revealBall();
  positionTools();
  if (focus && !viewer.hidden) {
    const target = activePanel || (center ? $("shield") : screenCanvas);
    target.focus({preventScroll: true});
  }
}
function toggleCenter() {
  if (!full) {
    $("shield").focus();
    return;
  }
  showPanel(centerOpen() ? null : viewerBar);
}
function syncFullscreen() {
  const current = !viewer.hidden && (document.fullscreenElement === viewer || fullscreenMode.matches ||
    window.fullScreen === true || (f11 && Math.abs(innerHeight - screen.height) <= 1 &&
      Math.abs(innerWidth - screen.width) <= 1));
  if (full !== current || viewer.hidden) {
    full = current;
    gesture = null;
    ball.hidden = !full;
    viewer.classList.toggle("immersive", full);
    viewerBar.querySelector('[data-action="full"]').textContent = full ? "退出全屏" : "全屏";
    (full ? viewer : document.body).append($("toast"));
    showPanel(null);
  }
  positionTools();
}
document.addEventListener("fullscreenchange", syncFullscreen);
fullscreenMode.addEventListener("change", syncFullscreen);
window.addEventListener("resize", syncFullscreen);
new ResizeObserver(positionTools).observe(viewerBar);
for (const node of document.querySelectorAll(".viewer-panel")) new ResizeObserver(positionTools).observe(node);

window.addEventListener("keydown", event => {
  if (event.key === "F11" && !event.repeat) f11 = !f11;
  if (viewer.hidden || $("modal").open) return;
  if (event.key === "Home" && event.ctrlKey && event.altKey && event.shiftKey && !event.getModifierState("AltGraph")) {
    event.stopPropagation();
    event.preventDefault();
    if (!event.repeat) toggleCenter();
  } else if (event.key === "Escape" && (activePanel || centerOpen())) {
    event.stopPropagation();
    event.preventDefault();
    showPanel(null);
  }
}, true);

$("viewer-scrim").onclick = () => showPanel(null);
for (const close of document.querySelectorAll(".panel-close")) close.onclick = () => showPanel(null);
for (const [id, panel] of [["shield", "safety-panel"], ["monitor", "display-panel"]])
  $(id).onclick = () => showPanel($(panel).hidden ? $(panel) : null);
viewerBar.addEventListener("click", event => {
  if (event.target.closest("#quality, #transfer, [data-action]") && (activePanel || centerOpen())) showPanel(null, false);
}, true);
viewerBar.addEventListener("change", event => {
  if (event.target.matches("select") && (activePanel || centerOpen())) showPanel(null);
}, true);

ball.addEventListener("pointerdown", event => {
  if (gesture || !event.isPrimary || event.button !== 0) return;
  const box = ball.getBoundingClientRect();
  gesture = {id: event.pointerId, x: event.clientX, y: event.clientY, left: box.left, top: box.top};
  ignoreClick = false;
  ball.setPointerCapture(event.pointerId);
  revealBall();
});
ball.addEventListener("pointermove", event => {
  if (gesture?.id !== event.pointerId) return;
  const dx = event.clientX - gesture.x, dy = event.clientY - gesture.y;
  if (Math.hypot(dx, dy) < 5 && !gesture.dragged) return;
  if (!gesture.dragged) showPanel(null, false);
  gesture.dragged = true;
  ball.style.left = clamp(gesture.left + dx, 0, viewer.clientWidth - 44) + "px";
  ball.style.top = clamp(gesture.top + dy, 0, viewer.clientHeight - 44) + "px";
});
for (const type of ["pointerup", "pointercancel", "lostpointercapture"]) ball.addEventListener(type, event => {
  if (gesture?.id !== event.pointerId) return;
  ignoreClick = gesture.dragged || type !== "pointerup";
  if (gesture.dragged && type === "pointerup") {
    leftDock = ball.offsetLeft + 22 < viewer.clientWidth / 2;
    dockAt = ball.offsetTop / Math.max(1, viewer.clientHeight - 44);
  }
  gesture = null;
  positionTools();
  if (ignoreClick && !viewer.hidden && !activePanel && !centerOpen() && !$("modal").open)
    screenCanvas.focus({preventScroll: true});
  revealBall();
});
ball.addEventListener("click", event => {
  if (!ignoreClick || !event.detail) toggleCenter();
  ignoreClick = false;
});
ball.addEventListener("contextmenu", event => event.preventDefault());
ball.addEventListener("pointerenter", () => {
  clearTimeout(tuckTimer);
  hoverTimer = setTimeout(revealBall, 150);
});
ball.addEventListener("pointerleave", () => {
  clearTimeout(hoverTimer);
  if (!ball.classList.contains("tucked")) revealBall();
});
ball.addEventListener("focus", revealBall);
ball.addEventListener("blur", revealBall);
