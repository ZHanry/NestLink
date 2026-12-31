// Link state for direct and relayed paths. No DOM and no clock of its own.
(() => {
  "use strict";
  const silentMs = 2500, holdMs = 1500;
  class LinkSignal {
    #key = null;
    #until = 0;
    update({key, live, broken, weak, rtt, heardAt}, now) {
      if (key !== this.#key) { this.#key = key; this.#until = 0; }
      if (key == null) return "off";
      if (broken) return "poor";
      if (!live) return "waiting";
      if (weak === true || (Number.isFinite(rtt) && rtt >= 400) ||
          (Number.isFinite(heardAt) && now - heardAt >= silentMs))
        this.#until = now + holdMs;
      return now < this.#until ? "poor" : "good";
    }
  }
  globalThis.LinkSignal = LinkSignal;
})();
