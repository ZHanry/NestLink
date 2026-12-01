use leptos::prelude::*;
use nestlink_protocol::webrtc::quality::{Operation, VideoQuality, VideoSettings};
use nestlink_web::{
    browser_peer::{QualitySnapshot, QualityStatus},
    i18n::text as t,
};

#[component]
pub(super) fn RemoteVideoSettings(
    snapshot: RwSignal<QualitySnapshot>,
    submit: Callback<Operation>,
) -> impl IntoView {
    let preset = RwSignal::new(VideoQuality::Balanced);
    let requested_fps = RwSignal::new(30_u8);
    let fps = move || {
        let maximum = snapshot.get().maximum_fps.unwrap_or(0);
        [60, 30, 15]
            .into_iter()
            .find(|value| *value <= maximum && *value <= requested_fps.get())
    };
    let disabled = move || snapshot.get().status == QualityStatus::Waiting || fps().is_none();
    view! {
        <div class="remote-performance">
            <h3>{move || t("主机编码设置", "Host encoder settings")}</h3>
            <div class="local-playback-controls">
                <label>{move || t("画质", "Quality")}
                    <select id="remote-video-quality" disabled=disabled prop:value=move || match preset.get() {
                        VideoQuality::Low => "low", VideoQuality::Balanced => "balanced", VideoQuality::High => "high",
                    } on:change=move |ev| preset.set(match event_target_value(&ev).as_str() {
                        "low" => VideoQuality::Low, "high" => VideoQuality::High, _ => VideoQuality::Balanced,
                    })>
                        <option value="low">{move || quality_name(VideoQuality::Low)}</option>
                        <option value="balanced">{move || quality_name(VideoQuality::Balanced)}</option>
                        <option value="high">{move || quality_name(VideoQuality::High)}</option>
                    </select>
                </label>
                <label>{move || t("帧率上限", "Frame rate limit")}
                    <select id="remote-video-fps" disabled=disabled prop:value=move || fps().map(|value| value.to_string()).unwrap_or_default()
                        on:change=move |ev| if let Ok(value) = event_target_value(&ev).parse() { requested_fps.set(value); }>
                        <option value="" hidden=true></option>
                        <option value="15" hidden=move || snapshot.get().maximum_fps.unwrap_or(0) < 15>"15 fps"</option>
                        <option value="30" hidden=move || snapshot.get().maximum_fps.unwrap_or(0) < 30>"30 fps"</option>
                        <option value="60" hidden=move || snapshot.get().maximum_fps.unwrap_or(0) < 60>"60 fps"</option>
                    </select>
                </label>
                <button id="remote-apply-video-settings" type="button" class="secondary" disabled=disabled on:click=move |_| {
                    if let Some(fps) = fps() { submit.run(Operation::Set { settings: VideoSettings { quality: preset.get_untracked(), fps } }); }
                }>{move || t("应用", "Apply")}</button>
            </div>
            <p id="remote-video-settings-status" role="status" aria-live="polite" class="muted">{move || {
                let state = snapshot.get();
                match (state.status, state.confirmed) {
                    (QualityStatus::Applied, Some(settings)) => format!("{} · {} · {} fps", t("主机已应用", "Applied by host"), quality_name(settings.quality), settings.fps),
                    (QualityStatus::Waiting, _) => t("正在等待主机回执…", "Waiting for host confirmation…").into(),
                    (QualityStatus::Rejected, _) => t("主机未接受设置。", "The host rejected the settings.").into(),
                    (QualityStatus::Unconfirmed, _) => t("未收到主机确认。", "Host confirmation was not received.").into(),
                    (QualityStatus::Ready, _) if state.maximum_fps.is_some_and(|value| value < 15) => t("当前采集源帧率低于可选档位。", "This source runs below the available frame rate presets.").into(),
                    (QualityStatus::Ready, _) => t("主机可接受画质设置。", "The host is ready to accept settings.").into(),
                    _ => t("此连接使用主机默认画质。", "This connection uses the host's default video settings.").into(),
                }
            }}</p>
            <Show when=move || matches!(snapshot.get().status, QualityStatus::Unconfirmed | QualityStatus::Rejected) && snapshot.get().maximum_fps.is_none()>
                <button type="button" class="secondary" on:click=move |_| submit.run(Operation::Query)>{move || t("重试查询", "Retry query")}</button>
            </Show>
        </div>
    }
}

fn quality_name(value: VideoQuality) -> &'static str {
    match value {
        VideoQuality::Low => t("流畅", "Low"),
        VideoQuality::Balanced => t("均衡", "Balanced"),
        VideoQuality::High => t("高清", "High"),
    }
}
