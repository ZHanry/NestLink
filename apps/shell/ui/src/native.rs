use nestlink_ui_model::{DesktopAction, Problem, WindowControl, Workspace};
use nestlink_web_ui::WorkspaceBackend;
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = r#"
    export const snapshot = () => window.__TAURI__.core.invoke("snapshot");
    export const submit = (generation, action) => window.__TAURI__.core.invoke("submit", { generation, action });
    export const window_control = control => window.__TAURI__.core.invoke("window_control", { control });
    export const listen = callback => window.__TAURI__.event.listen("snapshot-changed", callback);
    export const copy = value => navigator.clipboard.writeText(value);
    export const make_id = () => crypto.randomUUID();
    export const now = () => Date.now();
    export const short_time = (millis, english) => new Intl.DateTimeFormat(english ? "en" : "zh-CN", {
        dateStyle: "medium", timeStyle: "short"
    }).format(new Date(millis));
"#)]
unsafe extern "C" {
    #[wasm_bindgen(catch)]
    async fn snapshot() -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn submit(generation: f64, action: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn window_control(control: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn listen(callback: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn copy(value: String) -> Result<JsValue, JsValue>;
    pub(super) fn make_id() -> String;
    pub(super) fn now() -> f64;
    pub(super) fn short_time(millis: f64, english: bool) -> String;
}

#[derive(Clone, Copy)]
pub(super) struct NativeBackend;

impl NativeBackend {
    pub async fn observe(callback: impl FnMut(JsValue) + 'static) -> Result<(), Problem> {
        let callback = Closure::<dyn FnMut(JsValue)>::new(callback);
        // The listener and root component have the same lifetime as the WebView.
        listen(callback.into_js_value()).await.map_err(problem)?;
        Ok(())
    }

    pub async fn copy(value: String) -> Result<(), Problem> {
        copy(value).await.map_err(problem)?;
        Ok(())
    }

    pub async fn control(control: WindowControl) -> Result<(), Problem> {
        let value = serde_wasm_bindgen::to_value(&control).map_err(|_| Problem::OperationFailed)?;
        window_control(value).await.map_err(problem)?;
        Ok(())
    }
}

impl WorkspaceBackend for NativeBackend {
    async fn snapshot(&self) -> Result<Workspace, Problem> {
        let view = snapshot().await.map_err(problem)?;
        serde_wasm_bindgen::from_value(view).map_err(|_| Problem::DaemonUnavailable)
    }

    async fn submit(&self, generation: u64, action: DesktopAction) -> Result<(), Problem> {
        let encoded = action
            .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
            .map_err(|_| Problem::OperationFailed)?;
        drop(action);
        submit(generation as f64, encoded).await.map_err(problem)?;
        Ok(())
    }
}

fn problem(error: JsValue) -> Problem {
    serde_wasm_bindgen::from_value(error).unwrap_or(Problem::DaemonUnavailable)
}
