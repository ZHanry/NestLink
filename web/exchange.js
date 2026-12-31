
"use strict";
const blockSize = 32768;
const fileLimit = 128 * 1024 * 1024;
let exchange, transferTimeout, activeDialog, downloadUrl;

let fileResult = "", pickedFor, retryDraw;

function transferAllowed() {
  return channel?.connected && !locked && !desktopState && !recovering && (!filesOnly || filesReady);
}

function safeFileName(name) {
  return typeof name === "string" && name.length > 0 && name.trim() === name && !name.endsWith(".") &&
    utf.encode(name).length <= 192 && !/[\\/:*?"<>|\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/.test(name) &&
    !/^(con(in\$|out\$)?|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]) *(?:\.|$)/i.test(name);
}

function updateTransfer() {
  clearTimeout(transferTimeout);
  const t = exchange;
  const b = $("transfer");
  b.disabled = !transferAllowed();
  b.textContent = !t ? "传递" : !t.accepted ? (t.incoming ? "待接收" : "等待接收") :
    Math.floor(100 * t.confirmed / Math.max(1, t.size)) + "%";
  b.classList.toggle("primary", !!t?.incoming && !t.accepted);
  const incoming = !!t?.incoming && !t.accepted;
  if (ball.classList.contains("pending") !== incoming) {
    ball.classList.toggle("pending", incoming);
    revealBall();
  }
  if (filesOnly) drawFiles();
  if (t) transferTimeout = setTimeout(() => stopTransfer("传递超时", true), t.accepted ? 30000 : 90000);
}

function stopTransfer(reason, cancel = false) {
  const t = exchange;
  if (t && cancel) channel?.tell({kind: "cancel", id: t.id});
  clearTimeout(t?.retry);
  exchange = null;
  if (activeDialog?.isConnected) hideModal();
  if (filesOnly && t && reason) fileResult = t.name + " · " + reason;
  if (t) mark(cancel ? "传输取消" : t.confirmed === t.size ? "传输完成" : "传输结束");
  updateTransfer();
  if (reason && !filesOnly) toast(reason);
}
function clearTransfer(reason) {
  stopTransfer(reason);
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = null;
}
function offerTransfer(type, blob, name = "") {
  if (!transferAllowed() || exchange || (filesOnly && type !== "file")) return false;
  if (!blob || blob.size > (type === "text" ? 65536 : fileLimit) ||
      (type === "text" ? !blob.size : !safeFileName(name))) {
    toast(filesOnly ? "单个文件限 128 MB，请检查文件和文件名。" : "文字限 64 KB，文件限 128 MB，请检查内容和文件名。");
    return false;
  }
  const description = {kind: "offer", id: nonce().slice(0, 16), size: blob.size, name, type};
  exchange = {...description, blob, offset: 0, confirmed: 0, pending: new Map()};
  channel.tell(description);
  updateTransfer();
  return true;
}
function acceptTransfer(t) {
  if (!t || exchange !== t || !t.incoming || t.accepted || !transferAllowed()) return;
  t.accepted = true;
  t.blocks = [];
  t.pending = new Map();
  channel.tell({kind: "accept", id: t.id});
  hideModal();
  updateTransfer();
}

function transferMenu() {
  if (filesOnly || !transferAllowed()) return;
  releaseInput();
  const box = activeDialog = element("div");
  const t = exchange;
  if (t) {
    box.append(element("p", t.type === "text" ? "剪贴板文字" : t.name), element("p", t.size.toLocaleString() + " 字节"));
    const actions = [button("关闭", hideModal), button(t.incoming && !t.accepted ? "拒绝" : "取消传递",
      () => stopTransfer("已取消", true))];
    if (t.incoming && !t.accepted) actions.push(button("接收", () => acceptTransfer(t), "primary"));
    modal(t.incoming ? "接收内容" : "正在发送", box, actions);
    return;
  }
  const field = element("textarea");
  field.placeholder = "在这里粘贴文字或一个文件，也可以直接输入文字";
  field.setAttribute("aria-label", "要传递的文字");
  field.rows = 4;
  const file = element("input");
  file.type = "file";
  file.hidden = true;
  const submit = (type, blob, name = "") => {
    if (!box.isConnected || filesOnly) return;
    if (type === "text" && field.value.includes("\0")) { toast("请检查文字内容。"); return; }
    if (offerTransfer(type, blob, name)) hideModal();
  };
  file.onchange = () => {
    const selected = file.files[0];
    if (selected && file.isConnected) submit("file", selected, selected.name);
  };
  const info = element("p", "对方确认后才会接收。文字限 64 KB，单个文件限 128 MB。请勿发送密码等敏感信息。");
  // The browser supplies files only for a user paste inside this dialog.
  // Show the exact file and require an explicit send before making an offer.
  field.onpaste = event => {
    const {files, types} = event.clipboardData ?? {};
    // Spreadsheets can include a preview image with the selected text.
    if (!files?.length || (types.includes("text/plain") && types.includes("text/html"))) return;
    event.preventDefault();
    const chosen = files[0];
    if (files.length !== 1 || !safeFileName(chosen.name) || chosen.size > fileLimit ||
        [...event.clipboardData.items].some(item => item.webkitGetAsEntry?.()?.isDirectory)) {
      info.textContent = "一次只能发送一个普通文件，最大 128 MB。请检查文件名或点击“选择文件”。";
      return;
    }
    box.replaceChildren(element("p", chosen.name + " · " + chosen.size.toLocaleString() + " 字节"),
      element("p", "确认发送这个文件？对方接收后可以自行保存。"));
    modal("传递文件", box, [button("取消", hideModal),
      button("发送文件", () => submit("file", chosen, chosen.name), "primary")]);
  };
  box.append(info, field, file);
  modal("传递文字或文件", box, [button("取消", hideModal), button("选择文件", () => file.click()),
    button("发送文字", () => submit("text", new Blob([field.value])), "primary")]);
  field.focus();
}

async function transferEvent(j) {
  if (!/^[a-f0-9]{16}$/.test(j.id)) return;
  if (j.kind === "offer") {
    if (!transferAllowed() || exchange || (filesOnly && j.type !== "file") || !Number.isInteger(j.size) || j.size < 0 || j.size > fileLimit ||
        !["text", "file"].includes(j.type) || (j.type === "text" && (!j.size || j.size > 65536)) ||
        (j.type === "file" && !safeFileName(j.name))) {
      channel.tell({kind: "cancel", id: j.id});
      return;
    }
    exchange = {incoming: true, id: j.id, name: j.name, size: j.size, type: j.type, confirmed: 0};
    if (!filesOnly) toast("对方请求传递内容，请点击“待接收”查看。");
    updateTransfer();
    return;
  }
  const t = exchange;
  if (!t || t.id !== j.id) return;
  if (j.kind === "cancel") { stopTransfer("已取消传递"); return; }
  if (t.incoming) return;
  if (j.kind === "accept" && !t.accepted) t.accepted = true;
  else if (j.kind === "receipt" && t.accepted && Number.isInteger(j.offset) && j.offset <= t.offset &&
           j.offset >= 0 && (j.offset === t.size || j.offset % blockSize === 0)) {
    if (t.size && j.offset <= t.confirmed) return;
    t.confirmed = j.offset;
    for (const at of t.pending.keys()) if (at < t.confirmed) t.pending.delete(at);
    if (t.confirmed === t.size) { stopTransfer("已送达"); return; }
  } else { stopTransfer("传递失败", true); return; }
  updateTransfer();
  try {
    while ((t.offset < t.size && t.offset - t.confirmed < blockSize * 4) || (!t.size && !t.empty)) {
      const data = await t.blob.slice(t.offset, t.offset + blockSize).arrayBuffer();
      if (t !== exchange || !transferAllowed()) return;
      if (data.byteLength !== Math.min(blockSize, t.size - t.offset)) throw new Error("size");
      const position = new Uint8Array(4);
      new DataView(position.buffer).setUint32(0, t.offset);
      const packet = concat(utf.encode("B" + t.id), position, data);
      t.pending.set(t.offset, packet);
      t.offset += data.byteLength;
      t.empty = !t.size;
      channel.send(packet);
    }
    clearTimeout(t.retry);
    t.retry = setTimeout(() => {
      if (t === exchange && transferAllowed())
        for (const packet of t.pending.values()) channel.send(packet);
    }, 3000);
  } catch { stopTransfer("文件读取失败", true); }
}

function receiveBlock(data) {
  const t = exchange;
  if (!transferAllowed() || !t?.incoming || !t.accepted || decode.decode(data.subarray(1,17)) !== t.id) return;
  if (data.length < 21) { stopTransfer("数据不完整", true); return; }
  const position = new DataView(data.buffer, data.byteOffset + 17, 4).getUint32(0);
  const part = data.subarray(21);
  if (position % blockSize || position > t.size || (position === t.size && t.size) ||
      position >= t.confirmed + 4 * blockSize || part.length !== Math.min(blockSize, t.size - position)) {
    stopTransfer("数据不完整", true);
    return;
  }
  if (position >= t.confirmed && !t.pending.has(position)) t.pending.set(position, part);
  while (t.pending.has(t.confirmed)) {
    const bytes = t.pending.get(t.confirmed);
    t.pending.delete(t.confirmed);
    t.blocks.push(bytes);
    t.confirmed += bytes.length;
  }
  channel.tell({kind: "receipt", id: t.id, offset: t.confirmed});
  if (t.confirmed !== t.size) { updateTransfer(); return; }
  stopTransfer();
  const box = activeDialog = element("div");
  if (t.type === "text") {
    const field = element("textarea");
    field.readOnly = true;
    field.rows = 6;
    field.value = decode.decode(concat(...t.blocks));
    box.append(field);
    modal("已收到文字", box, [button("关闭", hideModal), button("复制文字", () => copy(field.value, "复制文字"), "primary")]);
  } else {
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = URL.createObjectURL(new Blob(t.blocks, {type: "application/octet-stream"}));
    const link = element("a", "保存文件");
    link.download = t.name;
    link.href = downloadUrl;
    box.append(element("p", t.name + " · " + t.size.toLocaleString() + " 字节"), link);
    const release = () => {
      if (downloadUrl) URL.revokeObjectURL(downloadUrl);
      downloadUrl = null;
      hideModal();
    };
    modal("已收到文件", box, [button("关闭", release)], release);
  }
}
$("transfer").addEventListener("click", transferMenu);

function fileRights(current, j) {
  if (j.filesOnly !== true || j.control !== false || j.grant || j.folders || j.fileGrant ||
      host?.temporary !== false || host.user !== state.user) throw new Error("identity");
  clearTimeout(proofDeadline);
  if (j.locked === true) {
    const text = endedMessage("locked");
    end();
    toast(text);
    return;
  }
  current.observedIp = displayIp(j.peerIp);
  current.helloAttempts = 0;
  filesReady = true;
  mark("文件会话已就绪");
  updateTransfer();
}

function openFiles(name) {
  $("file-peer").textContent = name;
  if (!$("file-session").hidden) return;
  $("file-session").hidden = false;
  $("file-session").focus({preventScroll: true});
}
function closeFiles() {
  filesOnly = filesReady = false;
  fileResult = "";
  pickedFor = null;
  clearTimeout(retryDraw);
  $("file-input").value = "";
  for (const id of ["file-peer", "file-name", "file-size", "file-result"]) $(id).textContent = "";
  $("file-session").hidden = true;
}
function drawFiles() {
  if (!filesOnly) return;
  clearTimeout(retryDraw);
  const t = exchange, live = Boolean(transferAllowed());
  const failed = !recovering && ["failed", "disabled", "relay_failed", "relay_off"].includes(channel?.stage);
  $("file-state").textContent = recovering || !channel ? "网络中断，正在恢复加密会话…"
    : !channel.connected ? pathMessage()
    : !filesReady ? "正在等待对方电脑准备…" : (channel.relay ? "已通过服务器中转。" : "已直连。") + "对方在电脑上确认后才会接收文件。";
  $("file-state").classList.toggle("on", live);
  $("file-item").hidden = !t;
  if (t) {
    $("file-name").textContent = t.name;
    $("file-size").textContent = t.size.toLocaleString() + " 字节 · " + (t.accepted ?
      (t.incoming ? "正在接收" : "正在发送") : t.incoming ? "对方请求发送给你" : "等待对方接收");
    $("file-progress").value = Math.floor(100 * t.confirmed / Math.max(1, t.size));
  }
  $("file-progress").hidden = !t?.accepted;
  $("file-result").textContent = t ? "" : fileResult;
  $("file-pick").hidden = Boolean(t) || failed;
  $("file-pick").disabled = !live;
  $("file-accept").hidden = !t?.incoming || t.accepted;
  $("file-cancel").hidden = !t;
  $("file-cancel").textContent = t?.incoming && !t.accepted ? "拒绝" : "取消传递";
  $("file-report").hidden = !failed;
  $("file-retry").hidden = !failed || !["failed","relay_failed"].includes(channel.stage);
  const rest = failed ? 5000 - (performance.now() - channel.lastRetry) : 0;
  $("file-retry").disabled = rest > 0;
  if (rest > 0) retryDraw = setTimeout(drawFiles, rest);
}
function requestFileClose() {
  if (!exchange) { end(); return; }
  const call = channel, pending = exchange;
  modal("结束文件传输", "还有文件未传完。结束连接并取消本次传输？", [
    button("继续传输", hideModal),
    button("结束传输", () => {
      hideModal();
      if (filesOnly && channel === call && exchange === pending) end();
    }, "danger")
  ]);
}
$("file-close").onclick = requestFileClose;
$("file-retry").onclick = () => channel?.retry();
$("file-report").onclick = () => { if (channel) showReport(reportText(channel)); };
$("file-accept").onclick = () => acceptTransfer(exchange);
$("file-cancel").onclick = () => stopTransfer("已取消", true);
$("file-pick").onclick = () => {
  if (!transferAllowed() || exchange) return;
  pickedFor = channel;
  $("file-input").click();
};
$("file-input").onchange = event => {
  const [selected] = event.target.files, owner = pickedFor;
  event.target.value = "";
  pickedFor = null;
  if (!selected) return;
  // The call may have ended or changed while the system picker was open.
  if (!filesOnly || !owner || owner !== channel || !transferAllowed()) {
    toast("连接已变化，文件没有发送。请重新选择。");
    return;
  }
  offerTransfer("file", selected, selected.name);
};
$("file-session").onkeydown = event => {
  if (event.key === "Escape" && !$("modal").open) {
    event.preventDefault();
    requestFileClose();
  }
};
// Dropping a local file on a browser page must not navigate away from the session.
for (const type of ["dragover", "drop"]) $("file-session").addEventListener(type, event => {
  event.preventDefault();
  if (type === "drop") toast("请点「选择文件」，每次发送一个文件。");
});
