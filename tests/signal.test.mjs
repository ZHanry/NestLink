import test from "node:test";
import assert from "node:assert/strict";
import "../web/signal.js";

const live = {key: "a", live: true, broken: false};
test("host report turns red, holds, then clears", () => {
  const s = new LinkSignal();
  assert.equal(s.update({...live, weak: false}, 1000), "good");
  assert.equal(s.update({...live, weak: true}, 2000), "poor");
  assert.equal(s.update({...live, weak: false}, 3499), "poor");
  assert.equal(s.update({...live, weak: false}, 3500), "good");
});
test("a slow decoder alone does not count as a slow network", () => {
  const s = new LinkSignal();
  assert.equal(s.update({...live, weak: false, frameMs: 1144, rtt: 22}, 1000), "good");
  assert.equal(s.update({...live, weak: false, frameMs: 65, rtt: 400}, 1500), "poor");
  assert.equal(s.update({...live, weak: false, rtt: 23}, 3000), "good");
});
test("silence is red even when no report can arrive", () => {
  const s = new LinkSignal();
  assert.equal(s.update({...live, heardAt: 1000}, 3499), "good");
  assert.equal(s.update({...live, heardAt: 1000}, 3500), "poor");
});
test("an old host without the field is not an error", () => {
  assert.equal(new LinkSignal().update(live, 9000), "good");
  assert.equal(new LinkSignal().update({...live, weak: "yes"}, 9000), "good");
});
test("connecting, broken, new session and files only", () => {
  const s = new LinkSignal();
  assert.equal(s.update({...live, live: false}, 1), "waiting");
  assert.equal(s.update({...live, broken: true}, 2), "poor");
  assert.equal(s.update({...live, weak: true}, 3), "poor");
  assert.equal(s.update({...live, key: "b"}, 4), "good");
  assert.equal(s.update({...live, key: null}, 5), "off");
});
