use crate::DesktopApp;
use eframe::egui;
use nestlink_app_core::{NativeDisplayState, NativeSessionStatus, Snapshot};
use nestlink_protocol::{
    native_quality::{Adjustment, Status},
    resolution::Resolution,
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
        let screen_name = |label: &str| match label {
            "Virtual display" => self.t("虚拟屏", "Virtual display").to_owned(),
            "Privacy display" => self.t("隐私屏", "Privacy display").to_owned(),
            other => other.to_owned(),
        };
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
                    screen_name(&display.label),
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
                                screen_name(&display.label),
                                display.width,
                                display.height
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
        }
    }

    pub(crate) fn sync_native_resolution(
        &mut self,
        ui: &egui::Ui,
        generation: u64,
        size: egui::Vec2,
    ) {
        if !self.workspace.follow_controller && self.workspace.viewport_selection.is_none() {
            return;
        }
        let Some(settings) = self
            .bridge
            .native_displays()
            .filter(|s| !s.is_host && s.pending.is_none())
            .and_then(|s| s.video_settings)
        else {
            return;
        };
        let Some(current) = settings.resolution else {
            return;
        };
        if settings.status == Status::Waiting {
            return;
        }
        if self.workspace.viewport_selection.as_ref() != Some(&settings.selection) {
            self.workspace.viewport = Default::default();
            self.workspace.viewport_selection = Some(settings.selection.clone());
        }
        let target = if self.workspace.follow_controller {
            let Some(resolution) = Resolution::viewport(
                size.x.into(),
                size.y.into(),
                ui.ctx().pixels_per_point().into(),
            ) else {
                return;
            };
            resolution
        } else {
            Resolution::Host
        };
        let now = ui.input(|input| (input.time * 1000.) as u64);
        if self.workspace.viewport.due(target, current, now)
            && self.bridge.set_native_video_settings(
                generation,
                &settings.selection,
                Adjustment::Resolution(target),
            )
        {
            self.workspace.viewport.submitted(target);
        }
    }

    pub(crate) fn resolution_panel(&mut self, ui: &mut egui::Ui) {
        let settings = self
            .bridge
            .native_displays()
            .filter(|s| !s.is_host && s.pending.is_none())
            .and_then(|s| s.video_settings);
        let available = settings.as_ref().is_some_and(|s| s.resolution.is_some());
        let status = settings.as_ref().map(|s| s.status);
        let busy = status == Some(Status::Waiting);
        let controller = available && self.workspace.follow_controller;
        ui.add_space(8.);
        ui.horizontal_wrapped(|ui| {
            ui.strong(self.t("分辨率", "Resolution"));
            if let Some((_, w, h)) = self.video_layout {
                ui.small(format!("{}  {w} × {h}", self.t("实际接收", "Receiving")));
            }
        });
        ui.add_space(4.);
        ui.add_enabled_ui(available && !busy, |ui| {
            ui.columns(2, |cols| {
                for (column, mode, label) in [
                    (0, false, self.t("跟随被控端", "Follow host")),
                    (1, true, self.t("跟随控制端", "Follow controller")),
                ] {
                    let ui = &mut cols[column];
                    if ui
                        .add_sized(
                            [ui.available_width(), 32.],
                            egui::Button::new(label).selected(controller == mode),
                        )
                        .clicked()
                    {
                        self.workspace.follow_controller = mode;
                        self.workspace.viewport = Default::default();
                    }
                }
            });
        });
        ui.small(if !available {
            self.t(
                "此连接只支持固定分辨率，可调整本地缩放。",
                "Fixed stream resolution. Local zoom is still available.",
            )
        } else if busy {
            self.t("正在等待被控端确认…", "Waiting for the host…")
        } else if matches!(status, Some(Status::Rejected | Status::Unconfirmed)) {
            self.t("设置未确认，请重试。", "Not confirmed. Please retry.")
        } else if controller {
            self.t(
                "按本机窗口选择最合适的远端分辨率档位。",
                "Choose an approved resolution to fit this window.",
            )
        } else {
            self.t(
                "以远端屏幕尺寸为上限，网络较差时自动降低。",
                "Up to the remote screen size, reduced on slow connections.",
            )
        });
        ui.add_space(12.);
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
