use crate::DesktopApp;
use eframe::egui;
use nestlink_app_core::{NativeDisplayState, NativeSessionStatus, Snapshot};
use nestlink_protocol::{
    native_quality::Status,
    webrtc::quality::{VideoQuality, VideoSettings},
};

impl DesktopApp {
    pub(crate) fn native_display_panel(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let Some(_session) = snapshot
            .native_session
            .data
            .as_ref()
            .filter(|s| s.status == NativeSessionStatus::Connected)
        else {
            return;
        };
        let Some(state) = self.bridge.native_displays() else {
            ui.small(self.t("正在准备屏幕…", "Preparing displays…"));
            return;
        };
        if state.catalog.is_none() {
            return;
        }
        if state.is_host {
            ui.label(self.t("本次共享的屏幕", "Screens shared in this session"));
            for display in &state.displays {
                let selected = state
                    .selected
                    .as_ref()
                    .is_some_and(|s| s.source == display.source);
                ui.label(format!(
                    "{}{} · {} × {}",
                    if selected { "● " } else { "" },
                    display.label,
                    display.width,
                    display.height
                ));
            }
            if !state.catalog_acknowledged {
                ui.small(self.t(
                    "正在等待对方确认屏幕列表…",
                    "Waiting for the other device to acknowledge the screen list…",
                ));
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(self.t("远端屏幕", "Remote screen"));
                for display in &state.displays {
                    let selected = state
                        .selected
                        .as_ref()
                        .is_some_and(|s| s.source == display.source);
                    if ui
                        .add_enabled(
                            state.pending.is_none() && state.selected.is_some(),
                            egui::Button::new(format!(
                                "{} · {} × {}",
                                display.label, display.width, display.height
                            ))
                            .selected(selected),
                        )
                        .clicked()
                        && !selected
                        && !self
                            .bridge
                            .select_native_display(snapshot.generation, display.source)
                    {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            self.t(
                                "切屏未能排队，请重试。",
                                "The display switch could not be queued. Try again.",
                            ),
                        );
                    }
                }
                if state.pending.is_some() {
                    ui.spinner();
                    ui.label(self.t("正在切换屏幕…", "Switching display…"));
                }
            });
            self.native_quality_panel(ui, snapshot.generation, &state);
        }
    }

    pub(crate) fn native_quality_panel(
        &self,
        ui: &mut egui::Ui,
        generation: u64,
        state: &NativeDisplayState,
    ) {
        let Some(quality) = state.video_settings.as_ref() else {
            return;
        };
        if !state.catalog_acknowledged
            || state.selected.as_ref() != Some(&quality.selection)
            || !state.approved_sources.contains(&quality.selection.source)
        {
            return;
        }
        ui.add_space(8.);
        ui.strong(self.t("画质与帧率", "Video quality and frame rate"));
        let label = |settings: VideoSettings| {
            let name = match settings.quality {
                VideoQuality::Low => self.t("流畅", "Low"),
                VideoQuality::Balanced => self.t("均衡", "Balanced"),
                VideoQuality::High => self.t("高清", "High"),
            };
            format!("{} · {} fps", name, settings.fps)
        };
        if let Some(confirmed) = quality.confirmed {
            ui.label(format!(
                "{} · {}",
                self.t("主机上次确认", "Last confirmed by host"),
                label(confirmed)
            ));
        }
        let enabled = state.pending.is_none()
            && quality.status != Status::Waiting
            && !quality.options.is_empty();
        let mut selected = None;
        ui.add_enabled_ui(enabled, |ui| {
            ui.menu_button(
                self.t("选择画质与帧率", "Choose video settings"),
                |ui| {
                    for &option in &quality.options {
                        if ui
                            .selectable_label(quality.confirmed == Some(option), label(option))
                            .clicked()
                        {
                            selected = Some(option);
                            ui.close();
                        }
                    }
                },
            );
        });
        if let Some(settings) = selected
            && !self
                .bridge
                .set_native_video_settings(generation, &quality.selection, settings)
        {
            ui.colored_label(
                ui.visuals().error_fg_color,
                self.t(
                    "未能提交画质设置，请重试。",
                    "Could not submit video settings. Try again.",
                ),
            );
        }
        let status = match quality.status {
            Status::Waiting => Some(self.t("正在等待主机确认…", "Waiting for host confirmation…")),
            Status::Rejected => Some(self.t(
                "主机已拒绝本次设置，可重新选择。",
                "The host rejected the change. Choose a setting to retry.",
            )),
            Status::Unconfirmed => Some(self.t(
                "未收到主机确认，可重新选择。",
                "No host confirmation arrived. Choose a setting to retry.",
            )),
            _ if quality.options.is_empty() => Some(self.t(
                "当前屏幕没有可用档位。",
                "No presets are available for this display.",
            )),
            _ => None,
        };
        if let Some(message) = status {
            ui.small(message);
        }
    }
}
