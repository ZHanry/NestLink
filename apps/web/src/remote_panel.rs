//! The page owns authorization, media and stop cleanup for a persistent browser
//! installation. Access methods retain their explicit authorization boundaries.
use crate::{
    Api, RemoteDestination, RemoteTarget, SdkHandle,
    device_activity::DeviceActivity,
    remote_access::{AccessFields, RequestedPermissions, SessionOptions},
    session_history::{BrowserHistory, BrowserVisit},
};
use gloo_timers::{
    callback::{Interval, Timeout},
    future::TimeoutFuture,
};
use leptos::{prelude::*, task::spawn_local};
use nestlink_auth::Secret;
use nestlink_protocol::api::{CodeAccessKind, RemoteRequest};
use nestlink_protocol::diagnostics::{
    ConnectionFailure, ConnectionStage, ConnectionTimeline, ControlAttempt,
};
use nestlink_protocol::webrtc_data::WebRtcDataChannel;
use nestlink_web::browser_clipboard::BrowserClipboard;
use nestlink_web::browser_data::{LocalDataApproval, LocalDataConsent};
use nestlink_web::browser_diagnostics::BrowserConnectionDiagnostics;
use nestlink_web::browser_files::BrowserFiles;
use nestlink_web::browser_identity::{self, BrowserIdentityError};
use nestlink_web::browser_input::{BrowserInputCapture, BrowserInputEvent, BrowserInputLayout};
use nestlink_web::browser_metrics::{CandidateEndpoint, MediaStatistics};
use nestlink_web::browser_peer::{
    BrowserPeer, PeerCancellation, PeerDisplaySnapshot, PeerError, PeerInputSender, PeerPathMode,
    SelectedPath, network_event_requires_ice_restart,
};
use nestlink_web::browser_rpc::BrowserRpc;
use nestlink_web::{
    i18n::{self, text as t},
    localized_format,
};
use nestlink_web_ui::{Glyph, Icon, ScreenArt, SessionRecord, SessionRoute};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    DomException, Event, EventTarget, HtmlTextAreaElement, HtmlVideoElement, MediaStream,
};
use zeroize::Zeroizing;

mod data_panel;
pub(crate) mod recovery;
use crate::wake::Intent;
use data_panel::RemoteDataPanel;
mod display_selector;
mod resolution;
mod video_settings;
use display_selector::RemoteDisplaySelector;
use nestlink_protocol::webrtc::quality::Operation as QualityOperation;
use nestlink_web::browser_peer::{QualitySnapshot, QualityStatus};
use resolution::{ResolutionChoice, ResolutionControl};
use video_settings::RemoteVideoSettings;

thread_local! {
    // A stopped page cannot discard a browser disk owner whose cleanup failed.
    // Keep the original run until all actual startup/data owners have stopped,
    // clipboard Promises have settled, and the server confirms revocation.
    static RETAINED_RUNS: RefCell<Vec<Rc<RemoteRun>>> = const { RefCell::new(Vec::new()) };
}
fn retained_count() -> usize {
    RETAINED_RUNS.with(|runs| runs.borrow().len())
}
#[derive(Clone)]
struct RemoteDiagnosticSnapshot {
    control_attempt: Option<ControlAttempt>,
    preflight: ConnectionTimeline,
    peer: Option<ConnectionTimeline>,
    receiver: Option<MediaStatistics>,
}

fn export_media_diagnostic(snapshot: Option<RemoteDiagnosticSnapshot>) -> Result<(), ()> {
    let snapshot = snapshot.ok_or(())?;
    let report = serde_json::json!({
        "schema_version": 1, "version": env!("CARGO_PKG_VERSION"),
        "request_sha256": snapshot.preflight.request_sha256, "receiver": snapshot.receiver,
        "controller_preflight_timeline": snapshot.preflight,
        "controller_timeline": snapshot.peer,
        "control_attempts": snapshot.control_attempt.into_iter().collect::<Vec<_>>(),
        "measurement": "receiver counter deltas; not end-to-end input latency",
        "hardware_decoder": null,
    });
    let content = serde_json::to_string_pretty(&report).map_err(|_| ())?;
    let parts = js_sys::Array::new();
    parts.push(&content.into());
    let blob = web_sys::Blob::new_with_str_sequence(&parts).map_err(|_| ())?;
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(|_| ())?;
    let result = (|| {
        let document = web_sys::window()
            .and_then(|window| window.document())
            .ok_or(())?;
        let anchor = document
            .create_element("a")
            .map_err(|_| ())?
            .dyn_into::<web_sys::HtmlAnchorElement>()
            .map_err(|_| ())?;
        anchor.set_href(&url);
        anchor.set_download(&format!(
            "NestLink-{}-diagnostics.json",
            env!("CARGO_PKG_VERSION")
        ));
        anchor.click();
        Ok(())
    })();
    spawn_local(async move {
        TimeoutFuture::new(10_000).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    result
}
fn release_clean_run(run: &RemoteRun) {
    if !run.has_pending_cleanup() {
        RETAINED_RUNS.with(|runs| runs.borrow_mut().retain(|item| item.id != run.id));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccessMethod {
    LocalApproval,
    TrustedDevice,
}

impl AccessMethod {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "local_approval" => Some(Self::LocalApproval),
            "trusted_device" => Some(Self::TrustedDevice),
            _ => None,
        }
    }
}

enum CodeCredential {
    Trusted,
    Confirm,
    Password(Secret),
}

#[derive(Clone, Copy)]
struct SessionUi {
    phase: RwSignal<u8>,
    status: RwSignal<String>,
    approved_paths: RwSignal<Vec<i32>>,
    picture: RwSignal<bool>,
    generation: RwSignal<u64>,
    revision: u64,
    data_ready: RwSignal<bool>,
    audio_ready: RwSignal<bool>,
    displays: RwSignal<Option<PeerDisplaySnapshot>>,
    display_switching: RwSignal<bool>,
    route: RwSignal<Option<SelectedPath>>,
    statistics: RwSignal<Option<MediaStatistics>>,
    quality: RwSignal<QualitySnapshot>,
    resolution: ResolutionChoice,
    observe_connected: UnsyncCallback<(SelectedPath, f64)>,
    shortcuts_ready: RwSignal<bool>,
}
impl SessionUi {
    fn status(self, message: impl Into<String>) {
        let _ = self.status.try_set(message.into());
    }
    fn picture(self, value: bool) {
        let _ = self.picture.try_set(value);
    }
}

struct RemoteRun {
    sdk: SdkHandle,
    live_connected: RwSignal<bool>,
    approval_change: RwSignal<u64>,
    id: String,
    diagnostics: BrowserConnectionDiagnostics,
    control_attempt: RefCell<Option<ControlAttempt>>,
    history_visit: RefCell<Option<BrowserVisit>>,
    cancelled: Cell<bool>,
    run_finished: Cell<bool>,
    cleanup_busy: Cell<bool>,
    peer: RefCell<Option<PeerCancellation>>,
    request_created: Cell<bool>,
    original: RemoteTarget,
    replacement: Option<Intent>,
    grant: RefCell<Option<Intent>>,
    resume_key: RefCell<Option<nestlink_identity::BrowserResumeKey>>,
    presented: Cell<bool>,
    verified: Cell<u64>,
    frame_time: Cell<u64>,
    wake: recovery::Recovery,
    display_request: Cell<Option<u32>>,
    quality_request: Cell<Option<QualityOperation>>,
    input_paused: Rc<Cell<bool>>,
    shortcut_sender: RefCell<Option<PeerInputSender>>,
    stream: MediaStream,
    video: HtmlVideoElement,
    files: RefCell<Option<BrowserFiles>>,
    clipboard: RefCell<Option<BrowserClipboard>>,
    data_consent: [LocalDataApproval; 4],
    prompt_after_cleanup: Cell<bool>,
}

enum SessionTarget {
    Device {
        id: String,
        access: AccessMethod,
    },
    Code {
        code: u32,
        credential: CodeCredential,
    },
}

impl RemoteRun {
    fn request_playback(self: &Rc<Self>, blocked: RwSignal<bool>) {
        if self.check().is_err() || !self.video.paused() {
            return;
        }
        let attempt = self.video.play();
        let run = Rc::downgrade(self);
        spawn_local(async move {
            let result = match attempt {
                Ok(promise) => wasm_bindgen_futures::JsFuture::from(promise).await,
                Err(error) => Err(error),
            };
            if let Some(run) = run.upgrade()
                && run.check().is_ok()
                && run.video.src_object().as_ref() == Some(&run.stream)
            {
                let denied = result
                    .err()
                    .and_then(|error| error.dyn_into::<DomException>().ok())
                    .is_some_and(|error| error.name() == "NotAllowedError");
                let _ = blocked.try_set(denied && run.video.paused());
            }
        });
    }

    fn first_failure(&self) -> Option<ConnectionFailure> {
        let snapshot = self.diagnostic_snapshot(None);
        snapshot
            .peer
            .and_then(|trace| trace.first_failure)
            .or(snapshot.preflight.first_failure)
            .and_then(|event| event.failure)
    }

    fn diagnostic_snapshot(&self, receiver: Option<MediaStatistics>) -> RemoteDiagnosticSnapshot {
        RemoteDiagnosticSnapshot {
            control_attempt: self.control_attempt.borrow().clone(),
            preflight: self.diagnostics.snapshot(),
            peer: self
                .peer
                .borrow()
                .as_ref()
                .map(PeerCancellation::connection_timeline),
            receiver,
        }
    }

    fn cancel(&self) {
        self.cancelled.set(true);
        if let Some(mut visit) = self.history_visit.borrow_mut().take() {
            visit.finish(performance_ms().ok());
        }
        self.display_request.set(None);
        self.quality_request.set(None);
        self.input_paused.set(true);
        for approval in &self.data_consent {
            approval.revoke();
        }
        if let Some(clipboard) = self.clipboard.borrow().as_ref() {
            clipboard.clear();
        }
        if let Some(peer) = self.peer.borrow().as_ref() {
            peer.cancel();
        }
        for track in self.stream.get_tracks().iter() {
            if let Ok(track) = track.dyn_into::<web_sys::MediaStreamTrack>() {
                track.stop();
            }
        }
        if self.video.src_object().as_ref() == Some(&self.stream) {
            let _ = self.video.pause();
            self.video.set_src_object(None);
        }
    }

    fn consent(
        self: &Rc<Self>,
        kind: WebRtcDataChannel,
        task_cancel: Rc<Cell<bool>>,
    ) -> LocalDataConsent {
        let owner = self.clone();
        let approval = data_index(kind)
            .map(|index| owner.data_consent[index].consent())
            .unwrap_or_else(|| Rc::new(|| false));
        Rc::new(move || !task_cancel.get() && owner.check().is_ok() && approval())
    }
    fn set_data_consent(&self, kind: WebRtcDataChannel, allowed: bool) {
        if let Some(index) = data_index(kind) {
            let approval = &self.data_consent[index];
            if allowed && self.check().is_ok() {
                approval.approve();
            } else {
                approval.revoke();
            }
        }
        if kind == WebRtcDataChannel::ClipboardRead
            && !allowed
            && let Some(clipboard) = self.clipboard.borrow().as_ref()
        {
            clipboard.clear();
        }
    }
    fn has_pending_files(&self) -> bool {
        self.files
            .borrow()
            .as_ref()
            .is_some_and(BrowserFiles::has_pending)
    }
    fn has_pending_cleanup(&self) -> bool {
        !self.run_finished.get()
            || self.cleanup_busy.get()
            || self.has_pending_files()
            || self
                .clipboard
                .borrow()
                .as_ref()
                .is_some_and(BrowserClipboard::has_unsettled_operation)
            || self.request_created.get()
    }

    fn check(&self) -> Result<(), String> {
        if self.cancelled.get()
            || self
                .peer
                .borrow()
                .as_ref()
                .is_some_and(PeerCancellation::is_cancelled)
        {
            return Err(t(
                "连接已停止，或授权已经到期。",
                "The connection stopped or its authorization expired.",
            )
            .into());
        }
        Ok(())
    }

    async fn cleanup(&self) -> Vec<String> {
        self.cancel();
        if !self.run_finished.get() {
            return vec![t("上一连接仍在停止实际操作，请稍后重试清理。", "Operations from the previous connection are still stopping. Retry cleanup shortly.").into()];
        }
        if self.cleanup_busy.replace(true) {
            return vec![
                t(
                    "上一连接正在清理，请等待当前清理结束。",
                    "The previous connection is being cleaned up. Wait for cleanup to finish.",
                )
                .into(),
            ];
        }
        let mut problems = Vec::new();
        let files = self.files.borrow().clone();
        if let Some(files) = files
            && let Err(problem) = files.cleanup().await
        {
            problems.push(localized_format!(
                "浏览器暂存文件尚未清理：{problem} 请点击重试清理。",
                "Temporary browser files remain: {problem}. Click Retry cleanup."
            ));
        }
        if self.request_created.replace(false)
            && let Err(problem) = self.sdk.lock().await.revoke_remote(&self.id).await
        {
            self.request_created.set(true);
            problems.push(nestlink_web::localized_detail!(
                "服务器未确认会话撤销：{}",
                "The server did not confirm session revocation: {}",
                i18n::sdk_error(&problem)
            ));
        }
        if self
            .clipboard
            .borrow()
            .as_ref()
            .is_some_and(BrowserClipboard::has_unsettled_operation)
        {
            problems.push(
                t("本机剪贴板操作尚未结束，结果可能稍后生效。请等待浏览器操作结束后点击“重试清理”；清理完成前不能开始新连接。", "A local clipboard operation is still running and may take effect later. Wait for it to finish, then click Retry cleanup. New connections remain blocked until cleanup completes.")
                    .into(),
            );
        }
        self.cleanup_busy.set(false);
        problems
    }
}

fn data_index(kind: WebRtcDataChannel) -> Option<usize> {
    match kind {
        WebRtcDataChannel::FileRead => Some(0),
        WebRtcDataChannel::FileWrite => Some(1),
        WebRtcDataChannel::ClipboardRead => Some(2),
        WebRtcDataChannel::ClipboardWrite => Some(3),
        _ => None,
    }
}

fn approved_path_names(paths: &[i32]) -> String {
    paths
        .iter()
        .map(|path| match path {
            1 => t("直连", "Direct"),
            2 => t("中继", "Relay"),
            _ => t("未知", "Unknown"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn fullscreen_call(target: &wasm_bindgen::JsValue, method: &str) -> Result<js_sys::Promise, ()> {
    js_sys::Reflect::get(target, &method.into())
        .map_err(|_| ())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| ())?
        .call0(target)
        .map_err(|_| ())?
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| ())
}

fn remote_is_fullscreen(document: &web_sys::Document) -> bool {
    document
        .fullscreen_element()
        .is_some_and(|element| element.id() == "remote-session")
}

fn change_remote_fullscreen() -> Result<js_sys::Promise, ()> {
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or(())?;
    if remote_is_fullscreen(&document) {
        fullscreen_call(document.as_ref(), "exitFullscreen")
    } else {
        let element = document.get_element_by_id("remote-session").ok_or(())?;
        // Invoke during the click's trusted activation, before the first await.
        fullscreen_call(element.as_ref(), "requestFullscreen")
    }
}

fn exit_remote_fullscreen() {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    if remote_is_fullscreen(&document)
        && let Ok(promise) = fullscreen_call(document.as_ref(), "exitFullscreen")
    {
        spawn_local(async move {
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        });
    }
}

struct FullscreenObserver {
    document: web_sys::Document,
    changed: Closure<dyn FnMut(Event)>,
}

impl FullscreenObserver {
    fn attach(state: RwSignal<bool>) -> Option<Self> {
        let document = web_sys::window()?.document()?;
        state.set(remote_is_fullscreen(&document));
        let observed = document.clone();
        let changed = Closure::<dyn FnMut(Event)>::new(move |_| {
            let _ = state.try_set(remote_is_fullscreen(&observed));
        });
        document
            .add_event_listener_with_callback("fullscreenchange", changed.as_ref().unchecked_ref())
            .ok()?;
        Some(Self { document, changed })
    }
}

impl Drop for FullscreenObserver {
    fn drop(&mut self) {
        let _ = self.document.remove_event_listener_with_callback(
            "fullscreenchange",
            self.changed.as_ref().unchecked_ref(),
        );
    }
}

#[component]
fn SessionGlyph(path: &'static str) -> impl IntoView {
    view! {
        <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d=path /></svg>
    }
}

#[component]
pub fn RemotePanel(
    api: Api,
    target: RwSignal<Option<RemoteTarget>>,
    session_revision: RwSignal<u64>,
    live_connected: RwSignal<bool>,
    approval_change: RwSignal<u64>,
    activity: DeviceActivity,
    history: BrowserHistory,
) -> impl IntoView {
    let options = RwSignal::new(SessionOptions::default());
    // A route change is a new authorized request, never an ICE policy downgrade.
    let switch_dialog = RwSignal::new(false);
    let route_failed = RwSignal::new(false);
    let switch_after_cleanup = RwSignal::new(None::<(u64, u64)>);
    let using_relay = move || options.with(|draft| draft.path_mode == "relay_only");
    let switch_label = move || {
        if using_relay() {
            t("切回 P2P", "Use P2P")
        } else {
            t("改用中转", "Use relay")
        }
    };
    let switch_title = move || match (using_relay(), route_failed.get()) {
        (false, true) => t(
            "P2P 直连失败，是否改用中转？",
            "P2P connection failed. Use a relay?",
        ),
        (false, false) => t("改用中转连接？", "Switch to a relay?"),
        (true, _) => t("切回 P2P 直连？", "Switch back to P2P?"),
    };
    let files_only = move || options.with(|draft| draft.permissions.files_only);
    let code_password_valid = RwSignal::new(false);
    let code_password = NodeRef::<leptos::html::Input>::new();
    let code_dialog = NodeRef::<leptos::html::Dialog>::new();
    let remote_dialog = NodeRef::<leptos::html::Dialog>::new();
    let by_code = move || {
        target.with(|value| {
            value
                .as_ref()
                .is_some_and(|host| matches!(host.destination, RemoteDestination::Code(_)))
        })
    };
    let fullscreen = RwSignal::new(false);
    let active = RwSignal::new(false);
    let connection_seconds = RwSignal::new(0_u32);
    let connection_timer = StoredValue::new_local(None::<Interval>);
    let phase = RwSignal::new(0_u8);
    let picture = RwSignal::new(false);
    let approved_paths = RwSignal::new(Vec::<i32>::new());
    let data_ready = RwSignal::new(false);
    let shortcuts_ready = RwSignal::new(false);
    let audio_ready = RwSignal::new(false);
    let muted = RwSignal::new(true);
    let playback_blocked = RwSignal::new(false);
    let sound_unlocked = RwSignal::new(false);
    let original_size = RwSignal::new(false);
    let resolution = ResolutionChoice::new();
    let displays = RwSignal::new(None::<PeerDisplaySnapshot>);
    let display_switching = RwSignal::new(false);
    let route = RwSignal::new(None::<SelectedPath>);
    let statistics = RwSignal::new(None::<MediaStatistics>);
    let quality = RwSignal::new(QualitySnapshot::default());
    let tools_open = RwSignal::new(false);
    let toolbar_hidden = RwSignal::new(false);
    let toolbar_timeout = StoredValue::new_local(None::<Timeout>);
    let toolbar_pinned = RwSignal::new(false);
    let tools_toggle = NodeRef::<leptos::html::Button>::new();
    let options_open = RwSignal::new(false);
    let tools_dialog = super::modal_ref(tools_open.into());
    let pending_cleanup = RwSignal::new(retained_count());
    let status = RwSignal::new(
        t(
            "选择需要的权限，然后在被控设备批准本次访问。",
            "Choose permissions, then approve this request on the remote device.",
        )
        .to_owned(),
    );
    let problem = RwSignal::new(String::new());
    let generation = RwSignal::new(0_u64);
    let wake = recovery::Recovery::new();
    let owner: StoredValue<Option<Rc<RemoteRun>>, LocalStorage> = StoredValue::new_local(None);
    // Only redacted values outlive cleanup. No peer, key or permission owner is retained.
    let last_diagnostic: StoredValue<Option<RemoteDiagnosticSnapshot>, LocalStorage> =
        StoredValue::new_local(None);
    let clear_code_password = move || {
        if let Some(field) = code_password.get_untracked() {
            field.set_value("");
        }
        code_password_valid.set(false);
    };
    let reset = move || {
        switch_after_cleanup.set(None);
        switch_dialog.set(false);
        route_failed.set(false);
        generation.update(|value| *value = value.saturating_add(1));
        wake.clear();
        if let Some(run) = owner.get_value() {
            run.cancel();
        }
        owner.set_value(None);
        last_diagnostic.set_value(None);
        active.set(false);
        phase.set(0);
        picture.set(false);
        approved_paths.set(Vec::new());
        data_ready.set(false);
        shortcuts_ready.set(false);
        audio_ready.set(false);
        muted.set(true);
        playback_blocked.set(false);
        sound_unlocked.set(false);
        original_size.set(false);
        resolution.reset();
        displays.set(None);
        display_switching.set(false);
        route.set(None);
        statistics.set(None);
        quality.set(QualitySnapshot::default());
        tools_open.set(false);
        options_open.set(false);
        toolbar_hidden.set(false);
        toolbar_pinned.set(false);
        toolbar_timeout.set_value(None);
        clear_code_password();
        exit_remote_fullscreen();
    };

    let fullscreen_observer: StoredValue<Option<FullscreenObserver>, LocalStorage> =
        StoredValue::new_local(FullscreenObserver::attach(fullscreen));
    on_cleanup(move || {
        reset();
        let _ = fullscreen_observer.try_update_value(|observer| *observer = None);
    });

    let show_code_prompt = move || {
        clear_code_password();
        if let Some(prompt) = code_dialog.get_untracked()
            && let Some(dialog) = remote_dialog.get_untracked()
            && dialog.open()
            && prompt.show_modal().is_ok()
        {
            dialog.close();
        }
    };
    let start = move |credential: Option<CodeCredential>, replacement: Option<Intent>| {
        if replacement.is_none() {
            wake.clear();
        }
        if active.get_untracked() {
            return;
        }
        route_failed.set(false);
        switch_dialog.set(false);
        phase.set(0);
        if retained_count() != 0 {
            pending_cleanup.set(retained_count());
            problem.set(
                t("上一连接仍有操作或清理未完成（可能包括浏览器剪贴板操作）。请等待操作结束，或点击重试清理。", "The previous connection still has operations or cleanup pending, which may include browser clipboard operations. Wait or click Retry cleanup.")
                    .into(),
            );
            return;
        }
        let Some(host) = target.get_untracked() else {
            return;
        };
        let Some(sdk) = api.get_value() else {
            problem.set(t("请先登录。", "Sign in first.").into());
            return;
        };
        let selected = options.get_untracked();
        if !selected.permissions.valid() {
            problem.set(t("请勾选文件传输。", "Enable file transfer.").into());
            return;
        }
        let original = RemoteTarget {
            options: selected.clone(),
            ..host.clone()
        };
        let session_target = match (host.destination, credential) {
            (RemoteDestination::Device(id), None) => {
                let Some(access) = AccessMethod::parse(&selected.access_method) else {
                    problem.set(t("请重新发起连接。", "Start a new connection.").into());
                    return;
                };
                SessionTarget::Device { id, access }
            }
            (RemoteDestination::Code(code), credential) => SessionTarget::Code {
                code,
                credential: credential.unwrap_or(CodeCredential::Trusted),
            },
            _ => return,
        };
        let video = web_sys::window()
            .and_then(|window| window.document())
            .and_then(|document| document.get_element_by_id("remote-view-video"))
            .and_then(|element| element.dyn_into::<HtmlVideoElement>().ok());
        let Some(video) = video else {
            problem.set(
                t(
                    "浏览器画面容器不可用。",
                    "The browser video element is unavailable.",
                )
                .into(),
            );
            return;
        };
        let Ok(stream) = MediaStream::new() else {
            problem.set(
                t(
                    "浏览器媒体能力不可用。",
                    "Browser media capabilities are unavailable.",
                )
                .into(),
            );
            return;
        };
        muted.set(true);
        sound_unlocked.set(false);
        playback_blocked.set(false);
        video.set_muted(true);
        video.set_src_object(Some(&stream));
        let request_id = nestlink_auth::random_id();
        let remote_id = match &session_target {
            SessionTarget::Device { id, .. } => Some(id.as_str()),
            SessionTarget::Code { .. } => None,
        };
        let recent_device = remote_id.map(str::to_owned);
        let activity_scope = activity.scope.get_untracked();
        let account_session = session_revision.get_untracked();
        let visit = activity_scope.clone().map(|scope| {
            BrowserVisit::new(
                history,
                scope,
                SessionRecord {
                    id: request_id.clone(),
                    peer_name: remote_id.map(|_| host.name),
                    device_id: recent_device.clone(),
                    files_only: selected.permissions.files_only,
                    incoming: false,
                    started_unix_ms: 0,
                    duration_ms: None,
                    route: None,
                },
            )
        });
        let diagnostics = BrowserConnectionDiagnostics::preflight(&request_id, remote_id);
        diagnostics.mark(ConnectionStage::RequestStarted);
        let run = Rc::new(RemoteRun {
            live_connected,
            approval_change,
            sdk,
            id: request_id,
            diagnostics,
            control_attempt: RefCell::new(None),
            history_visit: RefCell::new(visit),
            cancelled: Cell::new(false),
            run_finished: Cell::new(false),
            cleanup_busy: Cell::new(false),
            peer: RefCell::new(None),
            request_created: Cell::new(false),
            original,
            replacement,
            wake,
            grant: RefCell::new(None),
            resume_key: RefCell::new(None),
            presented: Cell::new(false),
            verified: Cell::new(0),
            frame_time: Cell::new(0),
            display_request: Cell::new(None),
            quality_request: Cell::new(None),
            input_paused: Rc::new(Cell::new(true)),
            shortcut_sender: RefCell::new(None),
            stream,
            video,
            files: RefCell::new(None),
            clipboard: RefCell::new(None),
            data_consent: std::array::from_fn(|_| LocalDataApproval::default()),
            prompt_after_cleanup: Cell::new(false),
        });
        RETAINED_RUNS.with(|runs| runs.borrow_mut().push(run.clone()));
        pending_cleanup.set(retained_count());
        let revision = generation.get_untracked().saturating_add(1);
        generation.set(revision);
        owner.set_value(Some(run.clone()));
        last_diagnostic.set_value(None);
        active.set(true);
        picture.set(false);
        shortcuts_ready.set(false);
        problem.set(String::new());
        let requested = selected.permissions;
        let requested_path = selected.path_mode;
        options_open.set(false);
        status.set(
            t(
                "正在读取并核验此浏览器的控制设备身份…",
                "Loading and verifying this browser's controller device…",
            )
            .into(),
        );
        spawn_local(async move {
            let observation = run.clone();
            let result = run_session(
                run.clone(),
                session_target,
                requested,
                requested_path,
                SessionUi {
                    phase,
                    status,
                    picture,
                    generation,
                    revision,
                    approved_paths,
                    data_ready,
                    audio_ready,
                    displays,
                    display_switching,
                    route,
                    statistics,
                    quality,
                    resolution,
                    observe_connected: UnsyncCallback::new(move |(path, now)| {
                        if generation.try_get_untracked() == Some(revision)
                            && session_revision.try_get_untracked() == Some(account_session)
                            && activity
                                .scope
                                .try_with_untracked(|scope| scope == &activity_scope)
                                == Some(true)
                        {
                            observation.frame_time.set(js_sys::Date::now() as u64);
                            if !observation.presented.replace(true)
                                && observation.replacement.is_some()
                            {
                                wake.clear();
                            }
                            let route = match path {
                                SelectedPath::Direct => Some(SessionRoute::Direct),
                                SelectedPath::Relay => Some(SessionRoute::Relay),
                                SelectedPath::Mixed => None,
                            };
                            if observation
                                .history_visit
                                .borrow_mut()
                                .as_mut()
                                .is_some_and(|record| record.observed(route, now))
                                && let Some(device) = &recent_device
                            {
                                let _ = activity.update(device, |value| {
                                    value.activity.last_connected_unix_ms =
                                        Some(js_sys::Date::now() as u64);
                                });
                            }
                        }
                    }),
                    shortcuts_ready,
                },
            )
            .await;
            run.run_finished.set(true);
            if let Some(attempt) = run.control_attempt.borrow_mut().as_mut() {
                attempt.stopped = true;
            }
            let was_cancelled = run.cancelled.get();
            if generation.try_get_untracked() == Some(revision) {
                wake.ended(&run, result.is_err());
            }
            if was_cancelled {
                run.diagnostics.failure(ConnectionFailure::Cancelled);
            } else if result.is_err()
                && run.diagnostics.snapshot().first_failure.is_none()
                && run.peer.borrow().is_none()
            {
                run.diagnostics.failure(ConnectionFailure::Unclassified);
            }
            if result.is_err()
                && !was_cancelled
                && let Some(peer) = run.peer.borrow().as_ref()
            {
                peer.record_unclassified_failure();
            }
            let path_error = !was_cancelled
                && result.is_err()
                && crate::wake::route_failure(run.first_failure());
            run.cancel();
            run.diagnostics.mark(ConnectionStage::Stopped);
            if generation.try_get_untracked() == Some(revision) {
                let _ = last_diagnostic
                    .try_set_value(Some(run.diagnostic_snapshot(statistics.get_untracked())));
                let _ = picture.try_set(false);
                let _ = approved_paths.try_set(Vec::new());
                let _ = data_ready.try_set(false);
                let _ = shortcuts_ready.try_set(false);
                let _ = audio_ready.try_set(false);
                let _ = playback_blocked.try_set(false);
                let _ = displays.try_set(None);
                let _ = display_switching.try_set(false);
                let _ = route.try_set(None);
                let _ = statistics.try_set(None);
                let _ = quality.try_set(QualitySnapshot::default());
                let _ = status.try_set(t("连接已停止。", "Connection stopped.").into());
                if !was_cancelled && let Err(error) = result {
                    let _ = problem.try_set(error);
                }
            }
            // Access tokens are shorter lived than a phone lock. Revalidate
            // before cleanup as well as before creating a replacement.
            if generation.try_get_untracked() == Some(revision)
                && wake.pending.get_untracked()
                && window().navigator().on_line()
            {
                let mut sdk = run.sdk.lock().await;
                let _ = recovery::refresh_if_due(&mut sdk).await;
            }
            let cleanup = run.cleanup().await;
            release_clean_run(&run);
            let _ = pending_cleanup.try_set(retained_count());
            if generation.try_get_untracked() == Some(revision) {
                let _ = active.try_set(false);
                if !run.has_pending_cleanup() {
                    let _ = owner.try_set_value(None);
                }
                // Do not open a stale prompt after cancellation, sign-out, route
                // change, a replacement run or an uncertain create response.
                if run.prompt_after_cleanup.get()
                    && !was_cancelled
                    && !wake.pending.get_untracked()
                    && run.replacement.is_none()
                    && switch_after_cleanup.get_untracked().is_none()
                    && session_revision.try_get_untracked() == Some(account_session)
                    && owner.get_value().is_none()
                    && retained_count() == 0
                    && cleanup.is_empty()
                    && target
                        .get_untracked()
                        .is_some_and(|host| host.destination == run.original.destination)
                {
                    show_code_prompt();
                    return;
                }
                if wake.pending.get_untracked() {
                    status.set(
                        t(
                            "等待网络恢复后继续远程桌面…",
                            "Waiting to resume the remote desktop…",
                        )
                        .into(),
                    );
                }
                // A suspended old peer gets its normal wake attempt first. If
                // the replacement itself cannot connect, ask rather than loop.
                if path_error
                    && (!wake.pending.get_untracked() || run.replacement.is_some())
                    && recovery::foreground()
                    && window().navigator().on_line()
                    && retained_count() == 0
                    && cleanup.is_empty()
                {
                    wake.clear();
                    route_failed.set(true);
                    tools_open.set(false);
                    options_open.set(false);
                    switch_dialog.set(!using_relay());
                } else if switch_after_cleanup.get_untracked().is_none() {
                    switch_dialog.set(false);
                }
                if !cleanup.is_empty() {
                    switch_after_cleanup.set(None);
                    let _ = problem.try_update(|message| {
                        let previous = std::mem::take(message);
                        *message = i18n::join_feedback(
                            &[previous, i18n::join_feedback(&cleanup, " ")],
                            " ",
                        );
                    });
                }
            }
        });
    };

    let stop_session = move || {
        wake.clear();
        if let Some(run) = owner.get_value() {
            run.cancel();
        }
        picture.set(false);
        data_ready.set(false);
        status.set(
            t(
                "画面已停止，正在清理授权…",
                "Video stopped. Revoking access…",
            )
            .into(),
        );
    };
    let stop = move |_| {
        switch_after_cleanup.set(None);
        switch_dialog.set(false);
        stop_session();
    };
    let retry_cleanup = move |_| {
        let runs = RETAINED_RUNS.with(|runs| runs.borrow().clone());
        if active.get_untracked() {
            return;
        }
        spawn_local(async move {
            let mut problems = Vec::new();
            for run in runs {
                problems.extend(run.cleanup().await);
                release_clean_run(&run);
            }
            let _ = pending_cleanup.try_set(retained_count());
            let _ = problem.try_set(i18n::join_feedback(&problems, " "));
        });
    };
    let close_connection = move || {
        reset();
        target.set(None);
    };
    let close = move |_| close_connection();
    let retry_connection = move || start(None, None);
    let can_switch = move || {
        switch_after_cleanup.get().is_none()
            && (active.get()
                || (pending_cleanup.get() == 0
                    && (route_failed.get()
                        || (using_relay() && problem.with(|message| !message.is_empty())))))
            && !wake.pending.get()
    };
    let ask_to_switch = move |_| {
        if untrack(can_switch) {
            if let Some(run) = owner.get_value()
                && let Some(sender) = run.shortcut_sender.borrow().as_ref()
            {
                let _ = sender.send(BrowserInputEvent::ReleaseAll);
            }
            tools_open.set(false);
            switch_dialog.set(true);
        }
    };
    let confirm_switch = move |_| {
        if !switch_dialog.get_untracked() || !untrack(can_switch) {
            return;
        }
        switch_dialog.set(false);
        switch_after_cleanup.set(Some((
            generation.get_untracked(),
            session_revision.get_untracked(),
        )));
        if active.get_untracked() {
            stop_session();
        }
    };
    Effect::new(move |_| {
        let Some((attempt, account)) = switch_after_cleanup.get() else {
            return;
        };
        if active.get() {
            return;
        }
        untrack(|| {
            switch_after_cleanup.set(None);
            if generation.get_untracked() != attempt
                || session_revision.get_untracked() != account
                || target.get_untracked().is_none()
                || retained_count() != 0
                || pending_cleanup.get_untracked() != 0
                || !recovery::foreground()
            {
                return;
            }
            options.update(|draft| {
                draft.path_mode = if draft.path_mode == "relay_only" {
                    "direct_only"
                } else {
                    "relay_only"
                }
                .into()
            });
            problem.set(String::new());
            route_failed.set(false);
            retry_connection();
        });
    });
    let continue_code = move |credential| {
        if !active.get_untracked()
            && untrack(by_code)
            && let Some(prompt) = code_dialog.get_untracked()
            && prompt.open()
            && let Some(dialog) = remote_dialog.get_untracked()
            && dialog.show_modal().is_ok()
        {
            clear_code_password();
            prompt.close();
            problem.set(String::new());
            start(Some(credential), None);
        }
    };
    let submit_code_password = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if let Some(input) = code_password.get_untracked() {
            let mut password = Zeroizing::new(input.value());
            if (12..=1024).contains(&password.len()) {
                continue_code(CodeCredential::Password(Secret::from_text(std::mem::take(
                    &mut *password,
                ))));
            }
        }
    };
    let play = move || {
        if let Some(run) = owner.get_value() {
            run.request_playback(playback_blocked);
        }
    };
    let set_playback_muted = UnsyncCallback::new(move |value: bool| {
        if let Some(run) = owner.get_value()
            && run.check().is_ok()
        {
            run.video.set_muted(value);
            muted.set(value);
            sound_unlocked.set(true);
        }
    });
    let unlock_sound = UnsyncCallback::new(move |()| {
        if audio_ready.get_untracked() && !sound_unlocked.get_untracked() {
            set_playback_muted.run(false);
        }
    });
    let toggle_fullscreen = move |_| {
        let revision = generation.get_untracked();
        match change_remote_fullscreen() {
            Ok(promise) => {
                spawn_local(async move {
                    let result = wasm_bindgen_futures::JsFuture::from(promise).await;
                    if generation.try_get_untracked() != Some(revision) {
                        exit_remote_fullscreen();
                    } else if result.is_err() {
                        let _ = problem.try_set(t("浏览器未允许切换全屏。请使用工具栏按钮重试。", "The browser did not allow fullscreen. Retry using the toolbar button.").into());
                    }
                })
            }
            Err(()) => problem.set(
                t(
                    "此浏览器无法使用全屏模式。",
                    "Fullscreen is unavailable in this browser.",
                )
                .into(),
            ),
        }
    };

    let submit_video_settings = Callback::new(move |operation: QualityOperation| {
        if active.get_untracked()
            && !display_switching.get_untracked()
            && let Some(run) = owner.get_value()
            && run.check().is_ok()
            && run.quality_request.get().is_none()
            && quality.get_untracked().status != QualityStatus::Waiting
        {
            run.quality_request.set(Some(operation));
            quality.update(|state| state.status = QualityStatus::Waiting);
        }
    });
    let select_display = Callback::new(move |source: u32| {
        if !active.get_untracked() || display_switching.get_untracked() {
            return;
        }
        let Some(snapshot) = displays.get_untracked() else {
            return;
        };
        if snapshot.pending_source.is_some()
            || snapshot
                .selected
                .as_ref()
                .is_some_and(|item| item.source == source)
            || !snapshot.displays.iter().any(|item| item.source == source)
        {
            return;
        }
        if let Some(run) = owner.get_value()
            && run.check().is_ok()
            && run.display_request.get().is_none()
        {
            run.display_request.set(Some(source));
            run.input_paused.set(true);
            display_switching.set(true);
            picture.set(false);
            status.set(t("正在切换显示器…", "Switching displays…").into());
        }
    });

    recovery::Monitor {
        api,
        owner,
        active,
        generation,
        target,
        pending_cleanup,
        status,
        problem,
        playback_blocked,
        resume: UnsyncCallback::new(move |(intent, host): (Intent, RemoteTarget)| {
            options.set(host.options);
            start(None, Some(intent));
        }),
    }
    .install(wake, activity.scope);
    // A launch comes from the device action. Mount the media element before starting,
    // and consume the intent once even if the dialog or another signal notifies again.
    Effect::new(move |previous: Option<Option<(u64, RemoteDestination)>>| {
        let revision = session_revision.get();
        let host = target.get();
        let dialog = remote_dialog.get();
        let prompt = code_dialog.get();
        let previous = previous.flatten();
        untrack(|| {
            let Some(host) = host else {
                if previous.is_some() {
                    reset();
                }
                return None;
            };
            if previous.as_ref().is_some_and(|(old, _)| *old != revision) {
                reset();
                target.set(None);
                return None;
            }
            let Some(dialog) = dialog else {
                return previous;
            };
            let use_code = matches!(host.destination, RemoteDestination::Code(_));
            if use_code && prompt.is_none() {
                return previous;
            }
            let key = (revision, host.destination);
            if previous.as_ref() != Some(&key) {
                let cold = wake.cold.get_value().filter(|intent| {
                    host.options == intent.target(String::new()).options
                        && key.1 == RemoteDestination::Device(intent.device.clone())
                });
                wake.cold.set_value(None);
                if cold.is_none() {
                    reset();
                }
                options.set(host.options);
                problem.set(String::new());
                if dialog.open() || dialog.show_modal().is_ok() {
                    start(None, cold);
                }
            }
            Some(key)
        })
    });
    let progress_phase =
        move || (active.get() || problem.with(|text| !text.is_empty())).then(|| phase.get());
    let toolbar_shown = move || !toolbar_hidden.get() || !picture.get();
    let pending_screen =
        Memo::new(move |_| active.get() && phase.get() < 3 && !files_only() && !fullscreen.get());
    let connecting = move || pending_screen.get();
    Effect::new(move |_| {
        if pending_screen.get() {
            connection_seconds.set(0);
            connection_timer.set_value(Some(Interval::new(1_000, move || {
                let _ =
                    connection_seconds.try_update(|seconds| *seconds = seconds.saturating_add(1));
            })));
        } else {
            connection_timer.set_value(None);
        }
    });
    let schedule_toolbar = move || {
        if fullscreen.get_untracked()
            && picture.get_untracked()
            && !tools_open.get_untracked()
            && !toolbar_pinned.get_untracked()
            && !toolbar_hidden.get_untracked()
        {
            toolbar_timeout.set_value(Some(Timeout::new(3_000, move || {
                let _ = toolbar_hidden.try_set(true);
            })));
        } else {
            toolbar_timeout.set_value(None);
        }
    };
    Effect::new(move |_| {
        let (fullscreen, picture, tools_open) = (fullscreen.get(), picture.get(), tools_open.get());
        if !fullscreen || !picture || tools_open {
            toolbar_hidden.set(false);
        }
    });
    Effect::new(move |_| {
        let _ = (
            fullscreen.get(),
            picture.get(),
            tools_open.get(),
            toolbar_pinned.get(),
            toolbar_hidden.get(),
        );
        schedule_toolbar();
    });
    let show_toolbar = move || {
        toolbar_hidden.set(false);
        schedule_toolbar();
    };
    let current_tool = RwSignal::new("");
    let open_tool = move |section: &'static str| {
        current_tool.set(section);
        tools_open.set(true);
    };
    let can_send_shortcut =
        move || picture.get() && shortcuts_ready.get() && !display_switching.get();
    let send_shortcut = move |keys: &'static [u16]| {
        if !untrack(can_send_shortcut) {
            return;
        }
        let Some(run) = owner
            .get_value()
            .filter(|run| !run.cancelled.get() && !run.input_paused.get())
        else {
            return;
        };
        if let Some(sender) = run.shortcut_sender.borrow().as_ref() {
            let result = sender.send(BrowserInputEvent::ReleaseAll).and_then(|()| {
                nestlink_protocol::input::key_chord(keys).try_for_each(|(usage, down)| {
                    sender.send(BrowserInputEvent::Key { usage, down })
                })
            });
            if result.is_err() {
                problem.set(t("快捷键未能发送。", "Could not send shortcut.").into());
            }
        }
    };
    // Both states expose the same actions. During playback they live in the
    // route dialog; the disconnected and file-only views retain their footer.
    let connection_actions = move || {
        view! {
            <div class="remote-permission-controls">
                <button class="secondary" type="button" hidden=by_code aria-controls="remote-permissions" aria-haspopup="dialog"
                    aria-expanded=move || options_open.get().to_string() on:click=move |_| options_open.set(true)>{move || t("权限", "Access")}</button>
                <button type="button" class="secondary switch-route" hidden=move || !can_switch() aria-haspopup="dialog" on:click=ask_to_switch>{switch_label}</button>
                <span>{move || approved_paths.with(|paths| if paths.is_empty() {
                    t("权限按本次请求授予", "Access is granted per request").to_owned()
                } else {
                    localized_format!("获准路径：{}", "Approved paths: {}", approved_path_names(paths))
                })}</span>
            </div>
        }
    };
    let ime = NodeRef::<leptos::html::Textarea>::new();
    let focus_keyboard = move |_| {
        if !untrack(can_send_shortcut) {
            return;
        }
        // Close the modal synchronously: focus must stay within the tap's user
        // activation for the system keyboard to open on a phone.
        if let Some(dialog) = tools_dialog.get_untracked() {
            dialog.close();
        }
        tools_open.set(false);
        if let Some(input) = ime.get_untracked() {
            let _ = input.focus();
        }
    };
    view! {
        <Show when=move || wake.pending.get() && target.with(Option::is_none)>
            <super::TaskDialog open=Signal::derive(move || wake.pending.get() && target.with(Option::is_none))
                label=Signal::derive(move || t("恢复连接", "Resume connection").to_owned())
                on_close=Callback::new(move |_| wake.clear())>
                <h2>{move || t("正在恢复远程桌面…", "Resuming desktop…")}</h2>
                <p role="status">{move || status.get()}</p>
                <button class="secondary" type="button" on:click=move |_| wake.clear()>{move || t("取消恢复", "Cancel reconnect")}</button>
            </super::TaskDialog>
        </Show>
        <Show when=move || target.get().is_some()>
            <dialog id="remote-code-password" node_ref=code_dialog class="task-dialog"
                aria-labelledby="remote-code-heading"
                on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); close_connection(); }>
                <button class="dialog-close" type="button" aria-label=move || t("关闭", "Close") on:click=close>"×"</button>
                <form class="form-stack" on:submit=submit_code_password>
                    <h2 id="remote-code-heading">{move || t("临时密码", "Temporary password")}</h2>
                    <p class="muted">{move || target.with(|value| value.as_ref().map(|host| host.name.clone()).unwrap_or_default())}</p>
                    <label for="remote-code-password-value">{move || t("输入对方提供的临时密码", "Enter the temporary password from the other device")}</label>
                    <input id="remote-code-password-value" node_ref=code_password type="password"
                        required minlength="12" maxlength="1024" autocomplete="off" spellcheck="false" autofocus
                        on:input=move |event| {
                            let input = Zeroizing::new(event_target_value(&event));
                            code_password_valid.set((12..=1024).contains(&input.len()));
                        } />
                    <p class="form-error" role="alert">{move || problem.get()}</p>
                    <div class="remote-code-actions">
                        <button class="secondary request-confirmation" type="button" on:click=move |_| continue_code(CodeCredential::Confirm)>{move || t("请求确认", "Request confirmation")}</button>
                        <button class="primary" type="submit" disabled=move || !code_password_valid.get()>{move || t("连接", "Connect")}</button>
                    </div>
                </form>
            </dialog>
            <dialog node_ref=remote_dialog class="remote-frame"
                aria-label=move || target.get().map(|host| host.name).unwrap_or_else(|| t("远程会话", "Remote session").into())
                on:click=move |_| unlock_sound.run(())
                on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); reset(); target.set(None); }>
                // HTML dialogs cannot enter fullscreen. Keep the modal for focus and
                // Escape handling, but fullscreen its content, including all tools.
                <div id="remote-session" class="remote-session"
                    class:remote-streaming=move || picture.get() && !files_only()
                    class:remote-tools-open=move || tools_open.get()
                    class:remote-connecting=connecting>
                <Show when=move || !toolbar_shown()>
                    <button type="button" class="remote-toolbar-handle" title=move || t("显示会话工具", "Show session tools")
                        aria-label=move || t("显示会话工具", "Show session tools")
                        on:pointerenter=move |event: leptos::ev::PointerEvent| {
                            // Touch produces pointerenter before click. Keep the handle
                            // under the finger until click so it cannot trigger a tool.
                            if event.pointer_type() == "mouse" && fullscreen.get_untracked() {
                                show_toolbar();
                            }
                        }
                        on:click=move |_| show_toolbar()>
                        <SessionGlyph path="M5 9l7 7 7-7" />
                    </button>
                </Show>
                <header class="remote-toolbar" hidden=move || !toolbar_shown()
                    on:pointermove=move |_| schedule_toolbar()
                    on:focusin=move |event: leptos::ev::FocusEvent| {
                        let keyboard_focus = event.target()
                            .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
                            .is_some_and(|element| element.matches(":focus-visible").unwrap_or(true));
                        toolbar_pinned.set(keyboard_focus);
                    }
                    on:keydown=move |_| toolbar_pinned.set(true)
                    on:focusout=move |event: leptos::ev::FocusEvent| {
                        let remains_in_toolbar = event.related_target()
                            .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
                            .and_then(|element| element.closest(".remote-toolbar").ok().flatten())
                            .is_some();
                        if !remains_in_toolbar {
                            toolbar_pinned.set(false);
                        }
                    }>
                    <div class="remote-heading">
                        <div class="remote-identity">
                            <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false">
                                <path d=move || if files_only() { "M3 6h7l2 2h9v11H3z" } else { "M3 4h18v12H3z M8 21h8 M12 16v5" } />
                            </svg>
                            <h2 id="remote-session-title" title=move || target.get().map(|host| host.name).unwrap_or_default()>{move || target.get().map(|host| host.name).unwrap_or_default()}</h2>
                        </div>
                        <p role="status">{move || status.get()}</p>
                        <super::BrandMark small=true />
                        <button hidden=move || !picture.get() class="session-network" type="button" aria-haspopup="dialog"
                            title=move || statistics.with(|value| connection_summary(value.as_ref())) on:click=move |_| open_tool("remote-performance-title")>
                            <span class="presence-dot online"></span>
                            <span class="session-network-label">{move || {
                                let Some(path) = route.get() else { return t("连接", "Link").to_owned() };
                                match path {
                                    SelectedPath::Direct => "P2P",
                                    SelectedPath::Relay => t("中转", "Relay"),
                                    SelectedPath::Mixed => t("混合", "Mixed"),
                                }.to_owned()
                            }}</span>
                            <span class="session-stats">{move || {
                                let mut label = String::new();
                                statistics.with(|value| {
                                    if let Some(stats) = value {
                                        if let Some(ms) = stats.sample.rtt_ms {
                                            label.push_str(&format!(" · {ms:.0} ms"));
                                        }
                                        if let Some(fps) = stats.fps {
                                            label.push_str(&format!(" · {fps:.0} fps"));
                                        }
                                    }
                                });
                                label
                            }}</span>
                            <SessionGlyph path="M4 8h16l-4-4m4 12H4l4 4" />
                        </button>
                    </div>
                    <div class="remote-actions">
                        <button hidden=move || !picture.get() class="secondary session-tool session-shortcut session-extra" type="button"
                            aria-label=move || t("显示器", "Displays") title=move || t("显示器", "Displays")
                            on:click=move |_| open_tool("remote-playback-title")><Glyph icon=Icon::Monitor /><span class="session-caption" aria-hidden="true">{move || t("显示器", "Screen")}</span></button>
                        <span class="retry-cleanup-slot"><Show when=move || pending_cleanup.get() != 0 && !active.get()><button class="secondary session-tool" type="button" title=move || t("重试清理", "Retry cleanup") on:click=retry_cleanup><SessionGlyph path="M20 5v5h-5 M20 10a8 8 0 1 0 0 5" /><span class="visually-hidden">{move || t("重试清理", "Retry cleanup")}</span></button></Show></span>
                        <button class="secondary session-tool session-fullscreen" type="button" aria-label=move || if fullscreen.get() { t("退出全屏", "Exit fullscreen") } else { t("全屏", "Fullscreen") } title=move || if fullscreen.get() { t("退出全屏", "Exit fullscreen") } else { t("全屏", "Fullscreen") } on:click=toggle_fullscreen>
                            <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d=move || if fullscreen.get() { "M3 9h6V3 M21 9h-6V3 M3 15h6v6 M21 15h-6v6" } else { "M9 3H3v6 M15 3h6v6 M3 15v6h6 M21 15v6h-6" } /></svg>
                            <span class="session-caption">{move || if fullscreen.get() { t("退出全屏", "Exit fullscreen") } else { t("全屏", "Fullscreen") }}</span>
                        </button>
                        <button hidden=move || !picture.get() class="secondary session-tool session-shortcut" type="button"
                            aria-label=move || t("键盘快捷键", "Keyboard shortcuts") title=move || t("键盘快捷键", "Keyboard shortcuts")
                            on:click=move |_| open_tool("remote-shortcuts-title")><Glyph icon=Icon::Keyboard /><span class="session-caption" aria-hidden="true">{move || t("快捷键", "Keys")}</span></button>
                        <button hidden=move || !picture.get() class="secondary session-tool session-shortcut session-extra" type="button"
                            aria-label=move || t("剪贴板", "Clipboard") title=move || t("剪贴板", "Clipboard")
                            on:click=move |_| open_tool("remote-clipboard-title")><Glyph icon=Icon::Copy /><span class="session-caption" aria-hidden="true">{move || t("剪贴板", "Clipboard")}</span></button>
                        <button hidden=move || !picture.get() class="secondary session-tool session-shortcut" type="button"
                            aria-label=move || t("文件传输", "File transfer") title=move || t("文件传输", "File transfer")
                            on:click=move |_| open_tool("remote-files-title")><Glyph icon=Icon::Folder /><span class="session-caption" aria-hidden="true">{move || t("文件", "Files")}</span></button>
                        <button hidden=move || !picture.get() class="secondary session-tool session-shortcut session-extra" type="button"
                            aria-label=move || t("画质", "Quality") title=move || t("画质", "Quality")
                            on:click=move |_| open_tool("remote-video-quality")><SessionGlyph path="M4 18a8 8 0 1 1 16 0m-8-2 4-6" /><span class="session-caption" aria-hidden="true">{move || t("画质", "Quality")}</span></button>
                        <button hidden=files_only node_ref=tools_toggle class="secondary session-tool session-more" type="button" title=move || t("会话工具", "Session tools") aria-haspopup="dialog" aria-expanded=move || tools_open.get().to_string() aria-controls="remote-operation-center" on:click=move |_| { current_tool.set(""); tools_open.update(|open| *open = !*open); }><Glyph icon=Icon::More /><span class="visually-hidden">{move || t("会话工具", "Session tools")}</span><span class="session-caption" aria-hidden="true">{move || t("更多", "More")}</span></button>
                        <button class="danger session-disconnect" type="button"
                            on:click=stop disabled=move || !active.get() && !wake.pending.get()>
                            <SessionGlyph path="M12 2v10 M7 4.6a9 9 0 1 0 10 0" />
                            <span class="session-end-text">{move || if picture.get() || files_only() && data_ready.get() { t("断开", "Disconnect") } else { t("取消连接", "Cancel connection") }}</span>
                        </button>
                        <button class="secondary session-tool session-dismiss" type="button" title=move || t("关闭", "Close") on:click=close><SessionGlyph path="M6 6l12 12 M18 6 6 18" /><span class="visually-hidden">{move || t("关闭", "Close")}</span></button>
                    </div>
                </header>
                <div class="remote-progress-slot">
                    <ol class="remote-progress" aria-label=move || t("连接进度", "Connection progress")>
                        <li class:current={move || progress_phase() == Some(0)} class:done={move || progress_phase().is_some_and(|step| step > 0)} aria-current={move || (progress_phase() == Some(0)).then_some("step")}>{move || t("请求批准", "Request access")}</li>
                        <li class:current={move || progress_phase() == Some(1)} class:done={move || progress_phase().is_some_and(|step| step > 1)} aria-current={move || (progress_phase() == Some(1)).then_some("step")}>{move || if files_only() { t("准备文件", "Prepare files") } else { t("准备屏幕", "Prepare screen") }}</li>
                        <li class:current={move || progress_phase() == Some(2)} class:done={move || progress_phase().is_some_and(|step| step > 2)} aria-current={move || (progress_phase() == Some(2)).then_some("step")}>{move || t("建立连接", "Connect")}</li>
                        <li class:current={move || progress_phase() == Some(3)} aria-current={move || (progress_phase() == Some(3)).then_some("step")}>{move || t("远程会话", "Remote session")}</li>
                    </ol>
                </div>
                <div class="remote-session-body">
                <Show when=connecting>
                    <section class="connection-card" aria-label=move || t("正在连接", "Connecting")>
                        <div class="connection-art"><ScreenArt /></div>
                        <h2>{move || {
                            let name = target.get().map(|host| host.name).unwrap_or_default();
                            localized_format!("正在连接 {}", "Connecting to {}", name)
                        }}</h2>
                        <p role="status">{move || {
                            if playback_blocked.get() {
                                t("浏览器需要你手动开始播放", "Your browser requires you to start playback").to_owned()
                            } else {
                                status.get()
                            }
                        }}</p>
                        <ol class="connection-steps" aria-label=move || t("连接进度", "Connection progress")>
                            {[("验证访问", "Verify access"), ("建立加密通道", "Secure channel"), ("加载画面", "First frame")].into_iter().enumerate().map(|(index, (zh, en))| view! {
                                <li class:reached={move || usize::from(phase.get()) >= index}
                                    aria-current=move || (usize::from(phase.get()) == index).then_some("step")>
                                    <i></i>{move || t(zh, en)}
                                </li>
                            }).collect_view()}
                        </ol>
                        <time>{move || { let seconds = connection_seconds.get(); let path = if using_relay() { t("中转", "Relay") } else { "P2P" }; format!("{path} · {:02}:{:02}", seconds / 60, seconds % 60) }}</time>
                        <div class="connection-card-actions">
                            <button type="button" class="secondary" on:click=close>{move || t("取消", "Cancel")}</button>
                            <button type="button" class="secondary switch-route" aria-haspopup="dialog" disabled=move || !can_switch() on:click=ask_to_switch>{switch_label}</button>
                            <Show when=move || playback_blocked.get()>
                                <button class="primary" type="button" on:click=move |_| play()>{move || t("开始播放", "Start playback")}</button>
                            </Show>
                        </div>
                    </section>
                </Show>
                <Show when=move || tools_open.get() && !files_only()>
                    <dialog node_ref=tools_dialog id="remote-operation-center" class="remote-operation-center" data-tool=move || current_tool.get() aria-label=move || t("会话工具", "Session tools")
                        on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); tools_open.set(false); }>
                        <header class="operation-center-head"><h3>{move || t("会话工具", "Session tools")}</h3><button class="text-button" type="button" on:click=move |_| {
                            tools_open.set(false);
                            if let Some(toggle) = tools_toggle.get() { let _ = toggle.focus(); }
                        }>{move || t("关闭", "Close")}</button></header>
                        <section class="operation-section" aria-labelledby="remote-playback-title">
                        <h3 id="remote-playback-title">{move || t("显示与播放", "Display and playback")}</h3>
                        <RemoteDisplaySelector snapshot=displays switching=display_switching active select=select_display />
                        <ResolutionControl choice=resolution quality=quality switching=display_switching />
                        <div class="local-playback-controls">
                            <label>{move || t("画面缩放", "Display scale")}<select prop:value=move || if original_size.get() { "original" } else { "fit" } on:change=move |ev| original_size.set(event_target_value(&ev) == "original")>
                                <option value="fit">{move || t("适应窗口", "Fit to window")}</option>
                                <option value="original">{move || t("原始尺寸", "Original size")}</option>
                            </select></label>
                            <label><input type="checkbox" prop:checked=move || muted.get() disabled=move || !active.get() || !audio_ready.get() on:change=move |ev| set_playback_muted.run(event_target_checked(&ev)) />{move || t("本机静音", "Mute playback")}</label>
                        </div>
                        </section>
                        <section class="operation-section" aria-labelledby="remote-shortcuts-title">
                            <h3 id="remote-shortcuts-title">{move || t("键盘快捷键", "Keyboard shortcuts")}</h3>
                            <div class="host-preference-actions">
                                <button type="button" class="secondary system-keyboard" disabled=move || !can_send_shortcut()
                                    on:click=focus_keyboard><Glyph icon=Icon::Keyboard />{move || t("系统键盘", "System keyboard")}</button>
                                {nestlink_protocol::input::SESSION_SHORTCUTS.into_iter().map(|(name, keys)| view! {
                                    <button class="secondary" type="button" disabled=move || !can_send_shortcut()
                                        on:click=move |_| send_shortcut(keys)>{name}</button>
                                }).collect_view()}
                                <span tabindex="0" title=move || t("Windows 仅允许通过安全通道触发此组合键。", "Windows requires a secure attention channel for this shortcut.")>
                                    <button class="secondary" type="button" disabled>"Ctrl+Alt+Del"</button>
                                </span>
                            </div>
                        </section>
                        <RemoteVideoSettings snapshot=quality submit=submit_video_settings />
                        <RemoteDataPanel owner=owner ready=data_ready />
                        <section class="remote-performance operation-section" aria-labelledby="remote-performance-title">
                            <h3 id="remote-performance-title">{move || t("连接与性能", "Connection and performance")}</h3>
                            <Show when=move || picture.get()>{connection_actions}</Show>
                            {move || statistics.get().map(|stats| {
                                let value = |number: Option<f64>, suffix: &str| number.map(|value| format!("{value:.1} {suffix}")).unwrap_or_else(|| t("未观测", "Not observed").into());
                                let endpoints = stats.sample.endpoints.clone().unwrap_or_default();
                                let path = route.get().map(|path| match path {
                                    SelectedPath::Direct => t("直连", "Direct"),
                                    SelectedPath::Relay => t("中继", "Relay"),
                                    SelectedPath::Mixed => t("混合路径", "Mixed route"),
                                }).unwrap_or_else(|| t("未观测", "Not observed"));
                                view! {
                                    <dl class="performance-grid connection-endpoints">
                                        <div><dt>{move || t("本端 · 控制端", "This controller")}</dt><dd>{endpoint_label(endpoints.local.as_ref())}</dd></div>
                                        <div><dt>{move || t("对端 · 被控端", "Remote host")}</dt><dd>{endpoint_label(endpoints.remote.as_ref())}</dd></div>
                                        <div><dt>{move || t("连接路径", "Route")}</dt><dd>{path}</dd></div>
                                        <div><dt>{move || t("延迟 (往返)", "Latency (round trip)")}</dt><dd>{value(stats.sample.rtt_ms, "ms")}</dd></div>
                                    </dl>
                                    <dl class="performance-grid">
                                        <div><dt>{move || t("接收帧率", "Received frame rate")}</dt><dd>{value(stats.fps, "fps")}</dd></div>
                                        <div><dt>{move || t("视频码率", "Video bitrate")}</dt><dd>{value(stats.kbps, "Kbps")}</dd></div>
                                        <div><dt>{move || t("区间丢包", "Interval packet loss")}</dt><dd>{value(stats.loss_percent, "%")}</dd></div>
                                        <div><dt>{move || t("平均解码", "Mean decode time")}</dt><dd>{value(stats.decode_ms, "ms")}</dd></div>
                                        <div><dt>{move || t("抖动缓冲", "Jitter buffer")}</dt><dd>{value(stats.jitter_buffer_ms, "ms")}</dd></div>
                                        <div><dt>{move || t("实际编码", "Actual codec")}</dt><dd>{stats.sample.codec.unwrap_or_else(|| t("未观测", "Not observed").into())}</dd></div>
                                    </dl>
                                }
                            })}
                            <p class="muted">{move || t("每秒采样浏览器接收统计。网络往返、解码与缓冲是不同口径，不能相加当作端到端输入时延。", "Browser receiver statistics are sampled each second. Round trip, decode and buffering measure different stages and do not sum to input-to-picture latency.")}</p>
                            <button class="secondary" type="button" on:click=move |_| {
                                let snapshot = owner.get_value().map(|run| run.diagnostic_snapshot(statistics.get()))
                                    .or_else(|| last_diagnostic.get_value());
                                if export_media_diagnostic(snapshot).is_err() {
                                    problem.set(t("诊断导出失败，请重试。", "Diagnostic export failed. Retry.").into());
                                }
                            }>{move || t("导出脱敏诊断", "Export redacted diagnostics")}</button>
                        </section>
                    </dialog>
                </Show>
                <Show when=files_only><section class="file-session-stage" aria-label=move || t("仅传文件", "Files only")><RemoteDataPanel owner=owner ready=data_ready files_only=true /></section></Show>
                <div hidden=files_only class="remote-stage" class:original-size=move || original_size.get() && picture.get()
                    on:pointerdown=move |_| unlock_sound.run(()) on:keydown=move |_| unlock_sound.run(())>
                    <video id="remote-view-video" autoplay playsinline prop:muted=move || muted.get()
                        on:loadedmetadata=move |_| play()
                        on:playing=move |_| playback_blocked.set(false)
                        class=move || if picture.get() { "remote-video visible" } else { "remote-video" } aria-label=move || t("远程屏幕", "Remote screen") />
                    <Show when=move || !picture.get() || playback_blocked.get()>
                        <div class="remote-wait"><super::WorkspaceIcon kind=super::Section::Desktop /><h3>{move || {
                            if !active.get() && wake.pending.get() { t("正在恢复连接…", "Resuming connection…") }
                            else if !active.get() { t("会话未连接", "Session disconnected") }
                            else if playback_blocked.get() { t("浏览器需要你手动开始播放", "Your browser requires you to start playback") }
                            else if display_switching.get() { t("正在切换显示器", "Switching displays") }
                            else { match phase.get() {
                                0 => t("正在请求访问", "Requesting access"),
                                1 => t("正在准备远程屏幕", "Preparing the remote screen"),
                                2 => t("正在连接远程屏幕", "Connecting to the remote screen"),
                                _ => t("等待画面", "Waiting for video"),
                            } }
                        }}</h3>
                        <Show when=move || active.get() && playback_blocked.get() && !connecting()>
                            <button class="primary" type="button" on:click=move |_| play()>{move || t("开始播放", "Start playback")}</button>
                        </Show>
                        </div>
                    </Show>
                </div>
                </div>
                <super::TaskDialog open=switch_dialog.into()
                    label=Signal::derive(move || switch_title().to_owned())
                    on_close=Callback::new(move |_| switch_dialog.set(false))>
                    <h2>{switch_title}</h2>
                    <p>{move || if !active.get() && using_relay() {
                        t("将重新申请 P2P 直连，仍需获得对方授权。", "A new P2P request still requires authorization.")
                    } else if route_failed.get() {
                        t("中转会通过服务器转发加密数据，仅用于本次连接。", "A server forwards encrypted traffic for this connection only.")
                    } else {
                        t("切换将先断开当前连接，再重新申请访问。未完成的文件传输会停止。", "This disconnects the current session and requests access again. Pending file transfers will stop.")
                    }}</p>
                    <p hidden=move || !by_code()>{move || t("如果需要，请重新输入密码或请求对方确认。", "If needed, re-enter the password or ask for confirmation.")}</p>
                    <div class="remote-code-actions route-confirm">
                        <button class="secondary" type="button" on:click=move |_| switch_dialog.set(false)>{move || t("取消", "Cancel")}</button>
                        <button class="primary" type="button" disabled=move || !can_switch() on:click=confirm_switch>{switch_label}</button>
                    </div>
                </super::TaskDialog>
                <Show when=move || options.with(|draft| draft.permissions.input && !draft.permissions.files_only) && active.get()>
                    // An IME requires an editable target. Only an explicit keyboard
                    // action focuses it; ordinary taps go directly to the video.
                    <textarea id="remote-ime" node_ref=ime tabindex="-1" autocomplete="off" spellcheck="false"
                        disabled=move || !can_send_shortcut() aria-label=move || t("远程键盘", "Remote keyboard") rows="1"></textarea>
                </Show>
                <super::TaskDialog open=Signal::derive(move || !by_code() && options_open.get())
                    label=Signal::derive(move || t("会话权限", "Session permissions").to_owned())
                    on_close=Callback::new(move |_| options_open.set(false))>
                    <h2>{move || t("会话权限", "Session permissions")}</h2>
                    <div id="remote-permissions" class="remote-permissions">
                        <AccessFields options disabled=Signal::derive(move || active.get() || wake.pending.get()) />
                    </div>
                </super::TaskDialog>
                <footer class="remote-footer">
                    <Show when=move || !picture.get() || files_only()>{connection_actions}</Show>
                    <button class="primary" type="button" on:click=move |_| retry_connection() disabled=move || active.get() || switch_after_cleanup.get().is_some() || pending_cleanup.get() != 0 || !options.with(|draft| draft.permissions.valid())>{move || if route_failed.get() && !using_relay() { t("重试 P2P", "Retry P2P") } else { t("重新连接", "Reconnect") }}</button>
                </footer>
                <div class="remote-error-slot"><Show when=move || !problem.get().is_empty()><p class="error-message remote-error" role="alert" tabindex="0">{move || problem.get()}</p></Show></div>
                </div>
            </dialog>
        </Show>
    }
}

async fn managed_request<T, F>(run: &RemoteRun, future: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, nestlink_sdk::SdkError>>,
{
    // SDK requests are themselves bounded. Keep their result after user stop
    // so a registration or request racing stop can still be revoked.
    future.await.map_err(|problem| {
        run.diagnostics.failure(problem.diagnostic_failure());
        i18n::sdk_error(&problem).into()
    })
}

fn identity_error(run: &RemoteRun, problem: BrowserIdentityError) -> String {
    run.diagnostics.failure(match &problem {
        BrowserIdentityError::Management(problem) => problem.diagnostic_failure(),
        BrowserIdentityError::Storage => ConnectionFailure::IdentityStorageUnavailable,
        BrowserIdentityError::Corrupt => ConnectionFailure::IdentityInvalid,
        BrowserIdentityError::Revoked => ConnectionFailure::AuthorizationRevoked,
        BrowserIdentityError::Mismatch => ConnectionFailure::EndpointMismatch,
    });
    match problem {
                BrowserIdentityError::Management(problem) => i18n::sdk_error(&problem).into(),
                BrowserIdentityError::Storage => t(
                    "此浏览器无法提供受保护的持久身份存储。",
                    "This browser cannot provide protected persistent identity storage.",
                )
                .into(),
                BrowserIdentityError::Corrupt => t(
                    "保存的浏览器身份无法核验。请保留本机记录并检查设备管理页。",
                    "The saved browser identity could not be verified. Keep the local record and check device management.",
                )
                .into(),
                BrowserIdentityError::Revoked => t(
                    "此浏览器控制设备已被撤销。请先检查设备管理页，再重置本机身份。",
                    "This browser controller device was revoked. Review device management before resetting its local identity.",
                )
                .into(),
                BrowserIdentityError::Mismatch => t(
                    "本机保存的浏览器密钥与已登记设备不匹配。",
                    "The saved browser key does not match the enrolled device.",
                )
                .into(),
            }
}

async fn run_session(
    run: Rc<RemoteRun>,
    target: SessionTarget,
    requested: RequestedPermissions,
    path_mode: String,
    ui: SessionUi,
) -> Result<(), String> {
    let mode = PeerPathMode::parse(&path_mode).map_err(|problem| {
        run.diagnostics.failure(problem.diagnostic_failure());
        i18n::peer_error(&problem)
    })?;
    let (identity, binding) = {
        let mut sdk = run.sdk.lock().await;
        let binding = recovery::identity(&sdk)
            .ok_or_else(|| t("请重新登录。", "Sign in again.").to_owned())?;
        let identity = if let Some(intent) = &run.replacement {
            if !intent.valid(js_sys::Date::now() as u64, binding) {
                return Err(t("恢复请求已过期。", "Resume request expired.").into());
            }
            browser_identity::existing_controller(&mut sdk, &intent.controller).await
        } else {
            browser_identity::load_or_register(&mut sdk).await
        };
        let identity = identity.map_err(|problem| identity_error(&run, problem))?;
        let key = identity.identity.browser_resume_key();
        if let Some(intent) = &run.replacement
            && !key
                .as_ref()
                .is_some_and(|key| intent.authentic(recovery::activity_id().as_deref(), key))
        {
            run.diagnostics.failure(ConnectionFailure::IdentityInvalid);
            return Err(t(
                "无法验证上次会话，请重新连接。",
                "Could not verify the previous session. Reconnect manually.",
            )
            .into());
        }
        *run.resume_key.borrow_mut() = key;
        (identity, binding)
    };
    run.diagnostics.mark(ConnectionStage::IdentityReady);
    run.check()?;
    let permissions = requested.scope();
    run.diagnostics.mark(ConnectionStage::RequestSubmitting);
    let access_method = match &target {
        SessionTarget::Device { access, .. } => Some(*access),
        SessionTarget::Code { .. } => None,
    };
    let probing = matches!(
        &target,
        SessionTarget::Code {
            credential: CodeCredential::Trusted,
            ..
        }
    );
    let validating = matches!(
        &target,
        SessionTarget::Code {
            credential: CodeCredential::Password(_),
            ..
        }
    );
    let creation = {
        let sdk = run.sdk.lock().await;
        run.check()?;
        if let Some(intent) = &run.replacement
            && (!recovery::foreground()
                || !window().navigator().on_line()
                || !recovery::identity(&sdk)
                    .is_some_and(|current| intent.valid(js_sys::Date::now() as u64, current)))
        {
            run.cancel();
            return Ok(());
        }
        run.request_created.set(true);
        match target {
            SessionTarget::Code { code, credential } => match credential {
                CodeCredential::Password(password) => {
                    sdk.request_remote_device_code_with_id(
                        &identity,
                        run.id.clone(),
                        code,
                        permissions,
                        path_mode,
                        password,
                    )
                    .await
                }
                CodeCredential::Trusted | CodeCredential::Confirm => {
                    sdk.request_code_access(
                        &identity,
                        run.id.clone(),
                        code,
                        permissions,
                        path_mode,
                        if probing {
                            CodeAccessKind::Trusted
                        } else {
                            CodeAccessKind::Confirm
                        },
                    )
                    .await
                }
            },
            SessionTarget::Device { id, access } => {
                let request = RemoteRequest {
                    id: run.id.clone(),
                    controller_device_id: identity.device_id.clone(),
                    host_device_id: id,
                    permissions,
                    path_mode,
                };
                match access {
                    AccessMethod::TrustedDevice => sdk.create_trusted_remote(request).await,
                    AccessMethod::LocalApproval => sdk.create_remote(request).await,
                }
            }
        }
    };
    let view = match creation {
        Ok(view) => view,
        Err(problem) => {
            run.diagnostics.failure(problem.diagnostic_failure());
            // These management responses are issued before the create
            // transaction commits. Retaining a nonexistent request would make
            // its later DELETE fail with 403 and block every replacement run.
            // A transport/parse failure, 5xx or conflicting ID can still hide
            // a committed resource, so their cleanup ownership is retained.
            if let nestlink_sdk::SdkError::Api(status, _) = &problem {
                if matches!(status.as_u16(), 400 | 401 | 403 | 429)
                    || access_method.is_none() && status.as_u16() == 404
                {
                    run.request_created.set(false);
                }
                if mode == PeerPathMode::RelayOnly
                    && access_method.is_some()
                    && status.as_u16() == 403
                {
                    return Err(t("未获准中转。请检查访问权限和中转策略，或切回 P2P。", "Relay request denied. Check access and relay policies or switch back to P2P.").into());
                }
                if probing && status.as_u16() == 403 {
                    run.prompt_after_cleanup.set(true);
                    return Err(String::new());
                }
                if validating && matches!(status.as_u16(), 401 | 403) {
                    run.prompt_after_cleanup.set(true);
                    return Err(t(
                        "无法验证设备识别码和临时密码。请检查后重试。",
                        "Couldn't verify the device code and temporary password. Check both and try again.",
                    ).into());
                }
            }
            return Err(i18n::sdk_error(&problem).into());
        }
    };
    run.diagnostics.mark(ConnectionStage::RequestSubmitted);
    run.check()?;
    run.diagnostics.mark(ConnectionStage::AwaitApproval);
    ui.status(if view.status == "pending" {
        t(
            "正在等待对方确认…",
            "Waiting for the other device to confirm…",
        )
    } else {
        t(
            "正在验证本次访问权限…",
            "Verifying access for this session…",
        )
    });
    let approval_deadline = performance_ms()? + 60_000.0;
    loop {
        run.check()?;
        if performance_ms()? >= approval_deadline {
            run.diagnostics.failure(ConnectionFailure::ApprovalTimeout);
            return Err(t(
                "本次请求等待批准超时，请重新请求。",
                "Approval timed out. Submit a new request.",
            )
            .into());
        }
        let seen = run.approval_change.try_get_untracked();
        let view =
            managed_request(&run, async { run.sdk.lock().await.remote(&run.id).await }).await?;
        run.check()?;
        match view.status.as_str() {
            "approved" => {
                *run.control_attempt.borrow_mut() = ControlAttempt::approved(&view);
                break;
            }
            "pending" => {
                while run.live_connected.try_get_untracked() == Some(true)
                    && run.approval_change.try_get_untracked() == seen
                    && performance_ms()? < approval_deadline
                {
                    TimeoutFuture::new(75).await;
                    run.check()?;
                }
                if run.live_connected.try_get_untracked() != Some(true)
                    && run.approval_change.try_get_untracked() == seen
                {
                    TimeoutFuture::new(400).await;
                }
            }
            _ => {
                run.diagnostics.failure(ConnectionFailure::ApprovalRejected);
                return Err(t(
                    "被控设备未批准本次请求，或请求已撤销。",
                    "The remote device did not approve this request, or the request was revoked.",
                )
                .into());
            }
        }
    }
    run.diagnostics.mark(ConnectionStage::ApprovalGranted);
    let _ = ui.phase.try_set(1);
    ui.status(t(
        "权限已批准，主机正在准备会话…",
        "Access approved. The host is preparing the session…",
    ));
    let preparation_deadline = performance_ms()? + 60_000.0;
    run.diagnostics.mark(ConnectionStage::AwaitHostReadiness);
    loop {
        run.check()?;
        if performance_ms()? >= preparation_deadline {
            run.diagnostics
                .failure(ConnectionFailure::HostReadinessTimeout);
            return Err(t("主机未能完成会话准备，请确认设备在线后重试。", "The host did not finish preparing the session. Check that it is online, then try again.").into());
        }
        let readiness = managed_request(&run, async {
            run.sdk.lock().await.browser_host_readiness(&run.id).await
        })
        .await?;
        if readiness.ready {
            break;
        }
        TimeoutFuture::new(250).await;
    }
    run.diagnostics.mark(ConnectionStage::HostReady);
    let _ = ui.phase.try_set(2);
    let permit =
        managed_request(&run, async { run.sdk.lock().await.permit(&run.id).await }).await?;
    if requested.files_only {
        let granted = &permit.claims().permissions;
        let allowed = requested.scope();
        if nestlink_protocol::files::file_session_permission(granted).is_none()
            || !granted.iter().all(|value| allowed.contains(value))
        {
            run.diagnostics
                .failure(ConnectionFailure::InvalidAuthorization);
            return Err(t(
                "主机授予的权限与文件请求不匹配。",
                "The file grant does not match this request.",
            )
            .into());
        }
    }
    *run.grant.borrow_mut() = Intent::desktop(
        &run.original,
        &identity.device_id,
        binding,
        &permit.claims().permissions,
    );
    run.diagnostics.bind_authority(permit.claims());
    run.diagnostics.mark(ConnectionStage::PermitReceived);
    run.check()?;
    run.diagnostics.mark(ConnectionStage::PeerCreating);
    let setup = permit.claims().is_setup();
    let mut peer = BrowserPeer::new_managed_persistent(run.sdk.clone(), permit, identity, mode)
        .await
        .map_err(|problem| {
            let failure = problem.diagnostic_failure_for_setup(setup);
            run.diagnostics.failure(failure);
            i18n::peer_diagnostic_error(&problem, failure, Some(mode))
        })?;
    run.diagnostics.mark(ConnectionStage::PeerCreated);
    *run.peer.borrow_mut() = Some(peer.cancellation());
    run.check()?;
    let _ = ui.approved_paths.try_set(peer.approved_paths().to_vec());
    let track_run = run.clone();
    peer.on_remote_track(move |track| {
        if requested.files_only || track_run.check().is_err() {
            track.stop();
            return;
        }
        if track.kind() == "audio" && ui.generation.try_get_untracked() == Some(ui.revision) {
            let _ = ui.audio_ready.try_set(true);
        }
        track_run.stream.add_track(&track);
    });
    let network =
        NetworkObserver::attach().map_err(|problem| diagnosed_peer_error(&peer, problem))?;
    ui.status(t(
        "权限已批准，正在与设备协商连接…",
        "Access approved. Negotiating the connection…",
    ));
    peer.begin_negotiation(12_000)
        .await
        .map_err(|problem| diagnosed_connection_error(&peer, problem, mode))?;
    receive_answer(&run, &mut peer).await?;
    let mut path = peer
        .wait_for_verified_path(10_000)
        .await
        .map_err(|problem| diagnosed_connection_error(&peer, problem, mode))?;
    ui.status(t(
        "正在核验双方设备身份…",
        "Verifying both device identities…",
    ));
    peer.complete_endpoint_proof()
        .await
        .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
    if let Some(attempt) = run.control_attempt.borrow_mut().as_mut() {
        match path {
            SelectedPath::Direct => attempt.verified(nestlink_protocol::Path::Direct),
            SelectedPath::Relay => attempt.verified(nestlink_protocol::Path::Relay),
            SelectedPath::Mixed => {}
        }
    }
    let mut selected_display = if requested.files_only {
        None
    } else {
        ui.status(t("正在读取远端显示器…", "Loading remote displays…"));
        let catalog = peer
            .wait_for_display_catalog(5_000)
            .await
            .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
        let initial_source = catalog
            .displays
            .iter()
            .find(|display| {
                display.left <= 0
                    && display.top <= 0
                    && i64::from(display.left) + i64::from(display.width) > 0
                    && i64::from(display.top) + i64::from(display.height) > 0
            })
            .or_else(|| catalog.displays.first())
            .map(|item| item.source)
            .ok_or_else(|| i18n::peer_error(&PeerError::SignalRejected))?;
        let _ = ui.displays.try_set(Some(catalog));
        let _ = ui.display_switching.try_set(true);
        peer.select_display(initial_source)
            .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
        let initial_display = peer
            .wait_for_display_selection(5_000)
            .await
            .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
        let selected_display = initial_display
            .selected
            .clone()
            .ok_or_else(|| i18n::peer_error(&PeerError::SignalRejected))?;
        peer.request_video_settings(QualityOperation::Query);
        let _ = ui.displays.try_set(Some(initial_display));
        let _ = ui.display_switching.try_set(false);
        Some(selected_display)
    };
    let channels = peer
        .data_channels()
        .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
    let rpc = BrowserRpc::new(channels.clone(), peer.connection_generation())
        .map_err(|problem| problem.to_string())?;
    *run.files.borrow_mut() = Some(BrowserFiles::new(rpc.clone()));
    if !requested.files_only {
        *run.clipboard.borrow_mut() = Some(BrowserClipboard::new(rpc));
    }
    if requested.files_only {
        ui.status(t(
            "设备身份已验证，正在打开文件通道…",
            "Device identity verified. Opening the file channel…",
        ));
    } else {
        let _ = ui.data_ready.try_set(true);
        let _ = ui.route.try_set(Some(path));
        ui.status(session_status(path, false, false));
    }
    let needs_input = !requested.files_only && requested.input;
    let mut input_capture = attach_input_capture(&run, &peer, needs_input)?;
    let mut observed_network = network.generation.get();
    let mut last_control_check = performance_ms()?;
    let mut last_media_time = run.video.current_time();
    let mut viewport = resolution::ViewportSync::default();
    let mut previous_media_sample = None;
    loop {
        if ui.generation.try_get_untracked() != Some(ui.revision) {
            return Err(t("连接页面已更换。", "The connection page changed.").into());
        }
        if peer.host_is_offerer()
            && network.generation.get() != observed_network
            && !run.cancelled.get()
        {
            run.diagnostics.mark(ConnectionStage::IceRestart);
            run.wake.suspend(&run);
            return Ok(());
        }
        run.check()?;
        if let Some(operation) = run.quality_request.take() {
            peer.request_video_settings(operation);
        } else if !requested.files_only
            && ui.picture.try_get_untracked() == Some(true)
            && ui.display_switching.try_get_untracked() == Some(false)
        {
            viewport.sync(ui.resolution, &run.video, &peer, performance_ms()? as u64);
        }
        if !requested.files_only {
            let current = peer.video_settings();
            if ui.quality.try_get_untracked() != Some(current) {
                let _ = ui.quality.try_set(current);
            }
        }
        if let Some(source) = run.display_request.take() {
            viewport = resolution::ViewportSync::default();
            peer.reset_video_settings();
            let _ = ui.quality.try_set(QualitySnapshot::default());
            // Drop first: release all old keys/buttons and unregister event
            // listeners before the ordered Select can reach the host.
            drop(input_capture.take());
            if !peer
                .select_display(source)
                .map_err(|problem| diagnosed_peer_error(&peer, problem))?
            {
                input_capture = attach_input_capture(&run, &peer, needs_input)?;
                let _ = ui.display_switching.try_set(false);
            }
        }
        if !requested.files_only {
            let snapshot = peer
                .display_snapshot()
                .map_err(|problem| diagnosed_peer_error(&peer, problem))?
                .ok_or_else(|| i18n::peer_error(&PeerError::SignalRejected))?;
            if snapshot.pending_source.is_some() {
                ui.picture(false);
                let _ = ui.display_switching.try_set(true);
            } else if let Some(selection) = snapshot.selected.as_ref()
                && Some(selection) != selected_display.as_ref()
            {
                drop(input_capture.take());
                input_capture = attach_input_capture(&run, &peer, needs_input)?;
                selected_display = Some(selection.clone());
                peer.request_video_settings(QualityOperation::Query);
                last_media_time = run.video.current_time();
                ui.picture(false);
                let _ = ui.display_switching.try_set(false);
                ui.status(t(
                    "显示器已切换，正在等待新画面…",
                    "Display switched. Waiting for the new picture…",
                ));
            }
            if ui.displays.try_get_untracked().flatten().as_ref() != Some(&snapshot) {
                let _ = ui.displays.try_set(Some(snapshot));
            }
        }
        peer.renew_from_host()
            .await
            .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
        if ui
            .approved_paths
            .try_with_untracked(|paths| paths.as_slice() != peer.approved_paths())
            == Some(true)
        {
            let _ = ui.approved_paths.try_set(peer.approved_paths().to_vec());
        }
        peer.maintain_turn()
            .await
            .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
        let current_network = network.generation.get();
        if current_network != observed_network {
            if peer.host_is_offerer() {
                continue;
            }
            // Consume only the generation used to create this offer. A newer
            // online/offline event during signaling or path verification must
            // remain pending and trigger one follow-up restart.
            peer.reset_video_settings();
            run.quality_request.set(None);
            let _ = ui.quality.try_set(QualitySnapshot::default());
            observed_network = current_network;
            previous_media_sample = None;
            let _ = ui.route.try_set(None);
            let _ = ui.statistics.try_set(None);
            ui.picture(false);
            if requested.files_only {
                let _ = ui.data_ready.try_set(false);
                let _ = ui.phase.try_set(2);
            }
            ui.status(t(
                "网络已变化，正在重新协商连接…",
                "The network changed. Negotiating a new connection…",
            ));
            peer.restart_ice_and_publish_offer(10_000)
                .await
                .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
            receive_answer(&run, &mut peer).await?;
            let verified_path = peer
                .wait_for_verified_path_or_network_change(10_000, || {
                    network.generation.get() != current_network
                })
                .await
                .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
            let Some(verified_path) = verified_path else {
                // The just-answered offer was built for an older route. Keep
                // tracks paused and let the next loop issue a fresh restart.
                continue;
            };
            path = verified_path;
            if !requested.files_only {
                let _ = ui.route.try_set(Some(path));
                peer.request_video_settings(QualityOperation::Query);
                ui.status(session_status(path, false, false));
            }
            last_media_time = run.video.current_time();
        }
        let now = performance_ms()?;
        if requested.files_only
            && !ui.data_ready.try_get_untracked().unwrap_or(false)
            && channels.file_streams_ready()
        {
            let _ = ui.data_ready.try_set(true);
            let _ = ui.phase.try_set(3);
            ui.status(session_status(path, false, true));
            ui.observe_connected.run((path, now));
        }
        if now - last_control_check >= 1_000.0 {
            peer.check_control_status()
                .await
                .map_err(|problem| diagnosed_peer_error(&peer, problem))?;
            run.verified.set(js_sys::Date::now() as u64);
            last_control_check = now;
            // Diagnostics are optional observations. An unavailable statistic
            // cannot extend a lease or turn a healthy session into an error.
            if !requested.files_only
                && let Ok(sample) = peer.media_sample().await
            {
                let stats =
                    MediaStatistics::between(sample.clone(), previous_media_sample.as_ref());
                previous_media_sample = Some(sample);
                let _ = ui.statistics.try_set(Some(stats));
            } else {
                previous_media_sample = None;
                let _ = ui.statistics.try_set(None);
            }
        }
        let media_time = run.video.current_time();
        if !requested.files_only
            && !ui.display_switching.try_get_untracked().unwrap_or(true)
            && media_time > last_media_time
            && run.video.ready_state() >= 2
            && run.video.video_width() > 0
        {
            if let Some(cancel) = run.peer.borrow().as_ref() {
                cancel.observe_video_progress();
            }
            let input_ready =
                input_capture.is_some() && !run.input_paused.get() && peer.input_sender().is_ok();
            if input_ready && let Some(attempt) = run.control_attempt.borrow_mut().as_mut() {
                attempt.interactive_ready = true;
            }
            if ui.shortcuts_ready.try_get_untracked() != Some(input_ready) {
                let _ = ui.shortcuts_ready.try_set(input_ready);
            }
            if ui.picture.try_get_untracked() == Some(false) {
                let _ = ui.phase.try_set(3);
                ui.picture(true);
                ui.status(session_status(path, true, false));
            }
            ui.observe_connected.run((path, now));
            last_media_time = media_time;
        }
        TimeoutFuture::new(150).await;
    }
}

fn attach_input_capture(
    run: &RemoteRun,
    peer: &BrowserPeer,
    requested: bool,
) -> Result<Option<BrowserInputCapture>, String> {
    if !requested {
        return Ok(None);
    }
    let layout = peer
        .input_layout()
        .map_err(|problem| i18n::peer_error(&problem))?
        .ok_or_else(|| {
            t(
                "被控设备没有发布获准的输入布局。",
                "The remote device has not published an approved input layout.",
            )
            .to_owned()
        })?;
    let text = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("remote-ime"))
        .and_then(|element| element.dyn_into::<HtmlTextAreaElement>().ok())
        .ok_or_else(|| t("远程键盘不可用。", "The remote keyboard is unavailable.").to_owned())?;
    let input_layout = BrowserInputLayout {
        left: layout.left,
        top: layout.top,
        width: layout.width,
        height: layout.height,
    };
    let sender = peer
        .input_sender()
        .map_err(|problem| i18n::peer_error(&problem))?;
    *run.shortcut_sender.borrow_mut() = Some(sender.clone());
    let paused = run.input_paused.clone();
    let capture =
        BrowserInputCapture::attach(run.video.clone(), text, input_layout, move |event| {
            if !paused.get() || matches!(&event, BrowserInputEvent::ReleaseAll) {
                let _ = sender.send(event);
            }
        })
        .map_err(str::to_owned)?;
    run.input_paused.set(false);
    Ok(Some(capture))
}

async fn receive_answer(run: &RemoteRun, peer: &mut BrowserPeer) -> Result<(), String> {
    let deadline = performance_ms()? + nestlink_protocol::ice::SETUP_BUDGET_MS as f64;
    loop {
        run.check()?;
        if performance_ms()? >= deadline {
            return Err(diagnosed_peer_error(peer, PeerError::AnswerRequired));
        }
        peer.renew_from_host()
            .await
            .map_err(|problem| diagnosed_peer_error(peer, problem))?;
        match peer.receive_and_apply_answer_with_timeout(1_000).await {
            Ok(()) => return Ok(()),
            Err(PeerError::AnswerRequired) => {
                peer.renew_from_host()
                    .await
                    .map_err(|problem| diagnosed_peer_error(peer, problem))?;
                TimeoutFuture::new(50).await;
            }
            Err(problem) => return Err(diagnosed_peer_error(peer, problem)),
        }
    }
}

fn diagnosed_peer_error(peer: &BrowserPeer, problem: PeerError) -> String {
    let failure = peer.record_failure(&problem);
    i18n::peer_diagnostic_error(&problem, failure, None)
}

fn diagnosed_connection_error(
    peer: &BrowserPeer,
    problem: PeerError,
    mode: PeerPathMode,
) -> String {
    let failure = peer.record_failure(&problem);
    i18n::peer_diagnostic_error(&problem, failure, Some(mode))
}

fn session_status(path: SelectedPath, picture: bool, files_only: bool) -> &'static str {
    if files_only {
        return match path {
            SelectedPath::Direct => t("文件通道已验证 · 直连", "File channel verified · Direct"),
            SelectedPath::Relay => t("文件通道已验证 · 中继", "File channel verified · Relay"),
            SelectedPath::Mixed => t("文件通道已验证", "File channel verified"),
        };
    }
    match (path, picture) {
        (SelectedPath::Direct, true) => t(
            "已连接，正在接收远程画面（直连）。",
            "Connected directly. Receiving the remote screen.",
        ),
        (SelectedPath::Relay, true) => t(
            "已连接，正在接收远程画面（中继）。",
            "Connected through a relay. Receiving the remote screen.",
        ),
        (SelectedPath::Mixed, true) => t(
            "已连接，正在接收远程画面。",
            "Connected. Receiving the remote screen.",
        ),
        _ => t(
            "连接已验证，正在等待远程画面。",
            "Connection verified. Waiting for the remote screen.",
        ),
    }
}

fn candidate_kind(kind: Option<&str>) -> &'static str {
    match kind {
        Some("host") => t("本地网卡", "Local interface"),
        Some("srflx") => t("公网映射", "Public NAT mapping"),
        Some("prflx") => t("对端发现", "Peer reflexive"),
        Some("relay") => t("中继服务器", "Relay server"),
        _ => t("类型未知", "Unknown type"),
    }
}

/// `address:port · UDP · kind` for one side of the selected candidate pair.
fn endpoint_label(endpoint: Option<&CandidateEndpoint>) -> String {
    let Some(endpoint) = endpoint else {
        return t("未观测", "Not observed").into();
    };
    let mut parts = vec![
        endpoint
            .socket()
            .unwrap_or_else(|| t("浏览器未公开地址", "Address withheld by the browser").into()),
    ];
    if let Some(protocol) = &endpoint.protocol {
        parts.push(protocol.to_ascii_uppercase());
    }
    let mut kind = candidate_kind(endpoint.candidate_type.as_deref()).to_owned();
    if let Some(relay) = &endpoint.relay_protocol {
        kind.push_str(&format!(" ({})", relay.to_ascii_uppercase()));
    }
    parts.push(kind);
    parts.join(" · ")
}

/// Tooltip for the toolbar route badge: both addresses and the round trip.
fn connection_summary(stats: Option<&MediaStatistics>) -> String {
    let Some(stats) = stats else {
        return t("查看连接详情", "Connection details").into();
    };
    let endpoints = stats.sample.endpoints.clone().unwrap_or_default();
    let mut lines = vec![
        format!(
            "{}: {}",
            t("本端", "This controller"),
            endpoint_label(endpoints.local.as_ref())
        ),
        format!(
            "{}: {}",
            t("对端", "Remote host"),
            endpoint_label(endpoints.remote.as_ref())
        ),
    ];
    if let Some(ms) = stats.sample.rtt_ms {
        lines.push(format!("{}: {ms:.0} ms", t("延迟", "Latency")));
    }
    lines.push(
        t(
            "点击查看权限和切换线路",
            "Click for access and route options",
        )
        .into(),
    );
    lines.join("\n")
}

fn performance_ms() -> Result<f64, String> {
    let value = web_sys::window()
        .and_then(|window| window.performance())
        .ok_or_else(|| t("浏览器时钟不可用。", "The browser clock is unavailable.").to_owned())?
        .now();
    if !value.is_finite() || value < 0.0 {
        return Err(t("浏览器时钟不可用。", "The browser clock is unavailable.").into());
    }
    Ok(value)
}

struct NetworkObserver {
    generation: Rc<Cell<u64>>,
    targets: Vec<(EventTarget, &'static str)>,
    handler: Closure<dyn FnMut(Event)>,
}

impl NetworkObserver {
    fn attach() -> Result<Self, PeerError> {
        let window = web_sys::window().ok_or(PeerError::BrowserUnavailable)?;
        let generation = Rc::new(Cell::new(0_u64));
        let changes = generation.clone();
        let handler = Closure::wrap(Box::new(move |event: Event| {
            if network_event_requires_ice_restart(event.type_().as_str()) {
                changes.set(changes.get().saturating_add(1));
            }
        }) as Box<dyn FnMut(Event)>);
        let mut observer = Self {
            generation,
            targets: Vec::new(),
            handler,
        };
        observer.listen(window.clone().into(), "online")?;
        observer.listen(window.clone().into(), "offline")?;
        // Network Information is optional; online/offline remain available in
        // Firefox. Capability detection avoids assuming a Chromium-only API.
        let navigator = js_sys::Reflect::get(window.as_ref(), &"navigator".into())
            .map_err(|_| PeerError::BrowserUnavailable)?;
        if let Ok(connection) = js_sys::Reflect::get(&navigator, &"connection".into())
            && let Ok(target) = connection.dyn_into::<EventTarget>()
        {
            observer.listen(target, "change")?;
        }
        Ok(observer)
    }

    fn listen(&mut self, target: EventTarget, event: &'static str) -> Result<(), PeerError> {
        target
            .add_event_listener_with_callback(event, self.handler.as_ref().unchecked_ref())
            .map_err(|_| PeerError::BrowserUnavailable)?;
        self.targets.push((target, event));
        Ok(())
    }
}

impl Drop for NetworkObserver {
    fn drop(&mut self) {
        for (target, event) in &self.targets {
            let _ = target
                .remove_event_listener_with_callback(event, self.handler.as_ref().unchecked_ref());
        }
    }
}
