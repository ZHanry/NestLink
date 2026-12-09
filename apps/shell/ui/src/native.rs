use nestlink_ui_model::{DesktopAction, HostAction, HostNotice, Problem, WindowControl, Workspace};
use nestlink_web_ui::WorkspaceBackend;
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = r#"
    export const snapshot = () => window.__TAURI__.core.invoke("snapshot");
    export const submit = (generation, action) => window.__TAURI__.core.invoke("submit", { generation, action });
    export const device_thumbnail = (generation, deviceId, capturedAtUnixMs) =>
        window.__TAURI__.core.invoke("device_thumbnail", { generation, deviceId, capturedAtUnixMs });
    export const wait_for_thumbnail_retry = () => new Promise(resolve =>
        setTimeout(resolve, 300 + Math.random() * 300));
    export const window_control = control => window.__TAURI__.core.invoke("window_control", { control });
    export const listen = callback => window.__TAURI__.event.listen("snapshot-changed", callback);
    export const host_window = () => window.location.pathname === "/host-request.html" ? 1
        : window.location.pathname === "/host-session.html" ? 2 : 0;
    export const host_notice = () => window.__TAURI__.core.invoke("host_notice");
    export const host_action = action => window.__TAURI__.core.invoke("host_action", { action });
    export const host_drag = () => window.__TAURI__.core.invoke("host_drag");
    export const host_listen = callback => window.__TAURI__.event.listen("host-notice-changed", callback);
    export const copy = value => navigator.clipboard.writeText(value);
    export const make_id = () => crypto.randomUUID();
    export const new_temporary_password = () => {
        const bytes = crypto.getRandomValues(new Uint8Array(18));
        const password = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_");
        bytes.fill(0);
        return password;
    };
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
    async fn device_thumbnail(
        generation: f64,
        device_id: String,
        captured_at_unix_ms: f64,
    ) -> Result<JsValue, JsValue>;
    async fn wait_for_thumbnail_retry();
    #[wasm_bindgen(catch)]
    async fn window_control(control: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn listen(callback: JsValue) -> Result<JsValue, JsValue>;
    pub(super) fn host_window() -> u8;
    #[wasm_bindgen(catch)]
    async fn host_notice() -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn host_action(action: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn host_drag() -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn host_listen(callback: JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn copy(value: String) -> Result<JsValue, JsValue>;
    pub(super) fn make_id() -> String;
    #[wasm_bindgen(catch)]
    pub(super) fn new_temporary_password() -> Result<String, JsValue>;
    pub(super) fn now() -> f64;
    pub(super) fn short_time(millis: f64, english: bool) -> String;
}

#[derive(Clone, Copy)]
pub(super) struct NativeBackend;

impl NativeBackend {
    pub async fn device_thumbnail(generation: u64, id: String, timestamp: u64) -> Option<String> {
        for attempt in 0..3 {
            match device_thumbnail(generation as f64, id.clone(), timestamp as f64).await {
                Ok(value) => return value.as_string(),
                Err(error) if attempt < 2 && problem(error.clone()) != Problem::StaleView => {
                    // An initial directory load can contend for the bounded local IPC slots.
                    wait_for_thumbnail_retry().await;
                }
                Err(_) => return None,
            }
        }
        None
    }

    pub async fn observe_host(callback: impl FnMut(JsValue) + 'static) -> Result<(), Problem> {
        let callback = Closure::<dyn FnMut(JsValue)>::new(callback);
        host_listen(callback.into_js_value())
            .await
            .map_err(problem)?;
        Ok(())
    }

    pub async fn host_notice() -> Result<Option<HostNotice>, Problem> {
        let value = host_notice().await.map_err(problem)?;
        serde_wasm_bindgen::from_value(value).map_err(|_| Problem::OperationFailed)
    }

    pub async fn host_action(action: HostAction) -> Result<(), Problem> {
        let value = action
            .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
            .map_err(|_| Problem::OperationFailed)?;
        host_action(value).await.map_err(problem)?;
        Ok(())
    }

    pub async fn host_drag() {
        let _ = host_drag().await;
    }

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
