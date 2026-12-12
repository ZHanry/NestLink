//! Session-local resolution policy. Measure the stage, never the decoded video:
//! an encoder resize must not feed back into the next viewport request.
use super::{BrowserPeer, HtmlVideoElement, QualityOperation, QualitySnapshot, QualityStatus, t};
use leptos::prelude::*;
use nestlink_protocol::resolution::{Resolution, ViewportTracker};

#[derive(Clone, Copy)]
pub(super) struct ResolutionChoice {
    controller: RwSignal<bool>,
    decoded: RwSignal<(u32, u32)>,
    revision: RwSignal<u64>,
}

impl ResolutionChoice {
    pub fn new() -> Self {
        Self {
            controller: RwSignal::new(false),
            decoded: RwSignal::new((0, 0)),
            revision: RwSignal::new(0),
        }
    }
    pub fn reset(self) {
        self.controller.set(false);
        self.decoded.set((0, 0));
    }
    fn select(self, controller: bool) {
        self.controller.set(controller);
        self.revision.update(|value| *value = value.wrapping_add(1));
    }
}

#[derive(Default)]
pub(super) struct ViewportSync {
    tracker: ViewportTracker,
    revision: u64,
}

impl ViewportSync {
    pub fn sync(
        &mut self,
        choice: ResolutionChoice,
        video: &HtmlVideoElement,
        peer: &BrowserPeer,
        now: u64,
    ) {
        let decoded = (video.video_width(), video.video_height());
        if choice.decoded.try_get_untracked() != Some(decoded) {
            let _ = choice.decoded.try_set(decoded);
        }
        let state = peer.video_settings();
        let Some(current) = state.resolution else {
            return;
        };
        if state.status == QualityStatus::Waiting {
            return;
        }
        let Some(revision) = choice.revision.try_get_untracked() else {
            return;
        };
        if self.revision != revision {
            self.revision = revision;
            self.tracker = ViewportTracker::default();
            if state.resolution_failed {
                // A lost acknowledgement does not establish which mode is active.
                peer.request_video_settings(QualityOperation::Query);
                return;
            }
        }
        let target = if choice.controller.try_get_untracked() == Some(true) {
            let (Some(stage), Some(window)) = (video.parent_element(), web_sys::window()) else {
                return;
            };
            let rect = stage.get_bounding_client_rect();
            let Some(target) =
                Resolution::viewport(rect.width(), rect.height(), window.device_pixel_ratio())
            else {
                return;
            };
            target
        } else {
            Resolution::Host
        };
        if !state.resolution_failed && self.tracker.due(target, current, now) {
            peer.request_video_settings(QualityOperation::SetResolution { resolution: target });
            self.tracker.submitted(target);
        }
    }
}

#[component]
pub(super) fn ResolutionControl(
    choice: ResolutionChoice,
    quality: RwSignal<QualitySnapshot>,
    switching: RwSignal<bool>,
) -> impl IntoView {
    let controller = move || choice.controller.get() && quality.get().resolution.is_some();
    let busy = move || switching.get() || quality.get().status == QualityStatus::Waiting;
    let disabled = move || busy() || quality.get().resolution.is_none();
    view! {
        <div class="session-resolution">
            <div class="resolution-heading">
                <strong id="remote-resolution-title">{move || t("分辨率", "Resolution")}</strong>
                <span id="remote-decoded-size">{move || {
                    let (w,h)=choice.decoded.get();
                    (w>0 && h>0).then(||format!("{}  {w} × {h}", t("实际接收", "Receiving")))
                }}</span>
            </div>
            <div class="resolution-choices" role="group" aria-labelledby="remote-resolution-title">
                <button type="button" id="remote-resolution-host" disabled=disabled aria-pressed=move || (!controller()).to_string()
                    on:click=move |_| choice.select(false)>{move || t("跟随被控端", "Follow host")}</button>
                <button type="button" id="remote-resolution-controller" disabled=disabled aria-pressed=move || controller().to_string()
                    on:click=move |_| choice.select(true)>{move || t("跟随控制端", "Follow controller")}</button>
            </div>
            <p id="remote-resolution-status" role="status" aria-live="polite">{move || {
                let state=quality.get();
                if busy() {t("正在同步显示设置…", "Syncing display settings…")}
                else if state.resolution_failed {t("未收到确认，请重新选择。", "Not confirmed. Select a mode to retry.")}
                else if state.resolution.is_none() {t("当前连接只支持被控端分辨率，可调整本地缩放。", "Fixed stream resolution. You can still adjust local zoom.")}
                else if controller() {t("按本机窗口和旋转方向等比传输，不放大原画面。", "Fits this window and its orientation without upscaling.")}
                else {t("以远端屏幕尺寸为上限，网络较差时自动降低。", "Up to the remote screen size, reduced on slow connections.")}
            }}</p>
        </div>
    }
}
