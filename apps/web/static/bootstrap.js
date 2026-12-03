// Trunk supplies the two content-hashed URLs in the entry page.
const { js, wasm: wasmUrl } = document.getElementById("nestlink-bootstrap").dataset;
const bindings = await import(js);
const wasm = await bindings.default({ module_or_path: wasmUrl });
window.wasmBindings = bindings;
dispatchEvent(new CustomEvent("TrunkApplicationStarted", { detail: { wasm } }));
