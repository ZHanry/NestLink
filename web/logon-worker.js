import init, {Logon} from "./winlogin.js";

// One worker owns one RDP client, including TLS and CredSSP state. The main
// page terminates it on every exit and never persists credential fields.
function emit(kind, value, x, y, width, height) {
  const transfer = ArrayBuffer.isView(value) ? [value.buffer] : [];
  postMessage({kind, value, x, y, width, height}, transfer);
}
function fail(reason) {
  emit("end", typeof reason === "string" ? reason : "session");
  close();
}
try {
  await init();
  const client = new Logon(emit);
  let started = false;
  onmessage = ({data: m}) => {
    try {
      if (m.kind === "start" && !started) {
        started = true;
        client.start(m.computer, m.certificate, m.user, m.password).then(() => fail("closed"), fail);
        m.user = m.password = "";
      } else if (!started) fail("session");
      else if (m.kind === "data") {
        if (!client.receive(m.value)) fail("session");
      } else if (m.kind === "ack") {
        if (!client.ack(m.value)) fail("session");
      } else if (!client.input(m.kind, m.x, m.y, m.value, m.down)) fail("session");
    } catch { fail("session"); }
  };
  emit("loaded");
} catch { fail("module"); }
