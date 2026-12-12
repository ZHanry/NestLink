//! Remote viewport presentation. Session authority and native resource ownership stay unchanged.
use crate::{
    DesktopApp, NativeSessionStatus, RemoteViewportAction, RouteControl, cleanup_phase, icons,
    widgets,
};
use eframe::egui;

mod toolbar;
use nestlink_app_core::Snapshot;
use std::time::Duration;
use toolbar::{Bar, Tool};

impl DesktopApp {
    pub(crate) fn remote_viewport_contents(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
    ) -> RemoteViewportAction {
        let fullscreen = ui.input(|input| input.viewport().fullscreen.unwrap_or(false));
        let mut fullscreen_change = ui.input_mut(|input| {
            if self.remote_tools_open || self.route_control == RouteControl::Confirm {
                None
            } else if input.consume_key(egui::Modifiers::NONE, egui::Key::F11) {
                Some(!fullscreen)
            } else if fullscreen && input.consume_key(egui::Modifiers::NONE, egui::Key::Escape) {
                Some(false)
            } else {
                None
            }
        });
        let target = self.remote_viewport_target.clone();
        let session = target.as_ref().and_then(|target| {
            snapshot.native_session.data.as_ref().filter(|session| {
                session.request_id == target.request_id
                    && session.connection_generation == target.connection_generation
            })
        });
        let request = session.and_then(|session| {
            crate::remote::native_session_request(
                snapshot,
                &session.request_id,
                session.connection_generation,
            )
        });
        let files_only = request.is_some_and(|request| {
            nestlink_protocol::files::file_session_permission(&request.permissions).is_some()
        });
        let name = request
            .and_then(|request| {
                snapshot
                    .devices
                    .data
                    .as_deref()?
                    .iter()
                    .find(|device| device.device.id == request.host_device_id)
            })
            .map(|device| device.device.name.as_str())
            .unwrap_or(if snapshot.native_offline.is_some() {
                self.t("离线仅直连", "Offline · direct only")
            } else if files_only {
                self.t("文件传输", "File transfer")
            } else {
                self.t("远程桌面", "Remote desktop")
            });
        let mut action = RemoteViewportAction::None;
        if files_only {
            egui::Panel::top("transfer-header")
                .exact_size(54.)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(ui.visuals().window_fill)
                        .inner_margin(egui::Margin::symmetric(18, 7)),
                )
                .show_inside(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        icons::badge(ui, icons::Icon::Files, 34.);
                        ui.add_sized(
                            [(ui.available_width() - 340.).clamp(88., 300.), 32.],
                            egui::Label::new(egui::RichText::new(name).strong()).truncate(),
                        )
                        .on_hover_text(name);
                        self.session_route_button(ui, snapshot);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.session_end_button(ui) {
                                action = RemoteViewportAction::Close;
                            }
                        });
                    })
                });
        }
        if let Some(cleanup) = &self.remote_window_cleanup {
            egui::Panel::bottom("session-control-dock")
                .exact_size(58.)
                .resizable(false)
                .frame(egui::Frame::new().fill(ui.visuals().window_fill).inner_margin(egui::Margin::symmetric(16, 8)))
                .show_inside(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        let message_width = (ui.available_width() - 162.).max(80.);
                        widgets::fixed_region(ui, "session-state", egui::vec2(message_width, 42.), |ui| {
                            let message = cleanup.error.as_deref().unwrap_or(if cleanup.offline {
                                self.t("正在终止原离线授权并清理资源…", "Ending the original offline authority and cleaning up…")
                            } else {
                                self.t("正在结束会话并撤销访问…", "Ending the session and revoking access…")
                            });
                            ui.add(egui::Label::new(message).truncate()).on_hover_text(message);
                            let details = format!("{} {} · {} {}",
                                self.t("本地清理", "Local cleanup"), cleanup_phase(cleanup.stop_status, self.english),
                                if cleanup.offline { self.t("本机授权终止", "Local authority stop") } else { self.t("访问撤销", "Revocation") },
                                cleanup_phase(cleanup.revoke_status, self.english));
                            ui.add(egui::Label::new(egui::RichText::new(&details).small()).truncate()).on_hover_text(details);
                        });
                        if ui.add_enabled(cleanup.error.is_some() && self.connected,
                            egui::Button::new(self.t("重试清理", "Retry cleanup")).min_size(egui::vec2(144., 36.))).clicked() {
                            action = RemoteViewportAction::Retry;
                        }
                    });
                });
        }

        if files_only {
            if let Some(next) = fullscreen_change {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Fullscreen(next));
            }
            egui::CentralPanel::default().show_inside(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("remote-files-only")
                    .show(ui, |ui| {
                        ui.add_space(12.);
                        if self
                            .file_panel
                            .session()
                            .is_none_or(|session| !session.read && !session.write)
                        {
                            ui.heading(self.t("文件传输", "File transfer"));
                            ui.label(
                                self.t("文件通道尚不可用。", "The file channel is unavailable."),
                            );
                        }
                        self.session_files_panel(ui, snapshot);
                    });
            });
            return action;
        }
        let input = self.session_input(snapshot);
        let modal_was_open = self.remote_tools_open || self.route_control == RouteControl::Confirm;
        let network = self.session_network_label(session.map(AsRef::as_ref));
        let bar = Bar {
            name,
            network: &network,
            fullscreen,
            online: session.is_some_and(|s| s.status == NativeSessionStatus::Connected),
            input_ready: self.session_input_ready(input.as_ref()),
        };
        let (toolbar, clicked) = self.session_toolbar(ui, &bar);
        match clicked {
            Some(Tool::Disconnect) => action = RemoteViewportAction::Close,
            Some(Tool::Fullscreen) => fullscreen_change = Some(!fullscreen),
            Some(Tool::Control) => self.toggle_session_input(input.as_ref()),
            Some(Tool::Dialog(tool)) => self.toggle_session_tool(tool),
            None => {}
        }
        if self.remote_tools_open && self.remote_window_cleanup.is_none() {
            self.session_inspector(ui, snapshot, input.as_ref());
        }
        if let Some(next) = fullscreen_change {
            self.release_native_control();
            self.remote_toolbar_hidden = false;
            self.remote_toolbar_activity = None;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Fullscreen(next));
        }
        // Never send a click or keystroke from a modal (including its closing frame) to the PC.
        let allow_input = !modal_was_open && !self.remote_tools_open && clicked.is_none();
        self.video_panel(
            ui,
            snapshot,
            input.as_ref().filter(|_| allow_input),
            toolbar,
        );
        action
    }

    fn session_route_button(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        if self.route_control == RouteControl::Unavailable || self.remote_window_cleanup.is_some() {
            return;
        }
        let Some(session) = snapshot.native_session.data.as_ref().filter(|s| {
            s.status == NativeSessionStatus::Connected
                && snapshot.native_offline.is_none()
                && self.remote_viewport_target.as_ref().is_some_and(|owner| {
                    owner.request_id == s.request_id
                        && owner.connection_generation == s.connection_generation
                })
        }) else {
            return;
        };
        let label = if session.path == Some(2) {
            self.t("中转  ·  切回 P2P", "Relay  ·  Use P2P")
        } else {
            self.t("P2P  ·  改用中转", "P2P  ·  Use relay")
        };
        if ui
            .add(
                egui::Button::new(egui::RichText::new(label).color(egui::Color32::WHITE))
                    .fill(egui::Color32::from_rgb(52, 57, 78))
                    .corner_radius(8),
            )
            .clicked()
        {
            self.release_native_control();
            self.route_control = RouteControl::Confirm;
        }
    }

    fn session_end_button(&self, ui: &mut egui::Ui) -> bool {
        ui.add_enabled(
            self.remote_window_cleanup.is_none(),
            egui::Button::new(
                egui::RichText::new(self.t("断开", "Disconnect"))
                    .strong()
                    .color(egui::Color32::WHITE),
            )
            .fill(egui::Color32::from_rgb(173, 52, 67))
            .corner_radius(9)
            .stroke(egui::Stroke::NONE)
            .min_size(egui::vec2(68., 34.)),
        )
        .clicked()
    }

    fn session_network_label(
        &self,
        session: Option<&nestlink_app_core::NativeSessionView>,
    ) -> String {
        if let Some(session) = session
            && session.is_recovering()
        {
            return self.t("正在恢复连接", "Reconnecting").into();
        }
        let route = match session.and_then(|s| s.path) {
            Some(1) => self.t("P2P 直连", "P2P direct"),
            Some(2) => self.t("中转", "Relay"),
            _ => self.t("正在连接", "Connecting"),
        };
        let mut label = route.to_owned();
        if let Some(rtt) = session
            .and_then(|s| s.quality.as_ref())
            .filter(|q| {
                q.original_binding.as_ref().is_none_or(|b| {
                    session.is_some_and(|s| b.business_generation == s.connection_generation)
                })
            })
            .and_then(|q| q.rtt_us)
        {
            label.push_str(&format!(" · {} ms", rtt.saturating_add(500) / 1_000));
        }
        if let Some(fps) = self
            .video_observation
            .as_ref()
            .filter(|v| v.latest.elapsed() < Duration::from_secs(2))
            .and_then(|v| v.fps)
        {
            label.push_str(&format!(" · {fps:.0} fps"));
        }
        label
    }

    fn session_toolbar(&mut self, ui: &mut egui::Ui, bar: &Bar<'_>) -> (egui::Rect, Option<Tool>) {
        let fullscreen = bar.fullscreen;
        let viewport = ui.available_rect_before_wrap();
        let overlay_id = ui.id().with("floating-toolbar");
        let (now, moved_to_top, active) = ui.input(|input| {
            (
                input.time,
                input.events.iter().any(|event| {
                    matches!(event, egui::Event::PointerMoved(pos)
                        if viewport.contains(*pos) && pos.y < viewport.top() + 20.)
                }),
                input.pointer.hover_pos().is_some_and(|p| {
                    viewport.contains(p) && p.y < viewport.top() + toolbar::HEIGHT + 10.
                }),
            )
        });
        let cleanup = self.remote_window_cleanup.is_some();
        if !fullscreen || cleanup || moved_to_top {
            self.remote_toolbar_hidden = false;
        }
        if !fullscreen || active || self.remote_tools_open || cleanup {
            self.remote_toolbar_activity = Some(now);
        }
        if fullscreen && !self.remote_tools_open && !cleanup && !self.remote_toolbar_hidden {
            let last = *self.remote_toolbar_activity.get_or_insert(now);
            let idle = (now - last).max(0.);
            if idle >= 3. {
                self.remote_toolbar_hidden = true;
            } else {
                ui.ctx()
                    .request_repaint_after(Duration::from_secs_f64(3. - idle));
            }
        }
        let mut clicked = None;
        // Windowed: reserve the strip outside the video, so no remote pixels or
        // controls are covered. Fullscreen: a transient top dock, no layout shift.
        if !fullscreen {
            let strip = egui::Panel::top("session-command-bar")
                .exact_size(toolbar::HEIGHT)
                .resizable(false)
                .frame(egui::Frame::new().fill(ui.visuals().window_fill))
                .show_inside(ui, |ui| clicked = self.draw_bar(ui, bar));
            return (strip.response.rect, clicked);
        }
        if self.remote_toolbar_hidden
            || self.remote_tools_open
            || self.route_control == RouteControl::Confirm
        {
            return (egui::Rect::NOTHING, None);
        }
        let width = (viewport.width() - 20.).clamp(0., 886.);
        let area = egui::Area::new(overlay_id)
            .order(egui::Order::Foreground)
            .pivot(egui::Align2::CENTER_TOP)
            .fixed_pos(egui::pos2(viewport.center().x, viewport.top() + 8.))
            .constrain_to(viewport)
            .show(ui.ctx(), |ui| {
                egui::Frame::new()
                    .fill(ui.visuals().window_fill)
                    .corner_radius(9)
                    .shadow(ui.visuals().popup_shadow)
                    .show(ui, |ui| {
                        ui.set_width(width);
                        clicked = self.draw_bar(ui, bar);
                    });
            });
        (area.response.rect, clicked)
    }

    fn toggle_session_tool(&mut self, tool: usize) {
        self.release_native_control();
        self.remote_tools_open =
            !self.remote_tools_open || self.workspace.remote_session_tool != tool;
        self.workspace.remote_session_tool = tool;
    }

    fn session_inspector(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
        input: Option<&crate::InputLayoutUpdate>,
    ) {
        let tool = self.workspace.remote_session_tool;
        let width: f32 = if tool == 1 { 640. } else { 462. };
        let available = ui.ctx().content_rect().size();
        let dialog = egui::Modal::new(egui::Id::new(("session-command", tool)))
            .frame(widgets::modal_frame(ui.ctx()))
            .show(ui.ctx(), |ui| {
                ui.set_width(width.min(available.x - 88.));
                let title = match self.workspace.remote_session_tool {
                    1 => self.t("文件传输", "File transfer"),
                    2 => self.t("剪贴板", "Clipboard"),
                    3 => self.t("显示器", "Displays"),
                    4 => self.t("键盘快捷键", "Keyboard shortcuts"),
                    6 => self.t("画质", "Video quality"),
                    7 => self.t("连接详情", "Connection details"),
                    _ => self.t("会话设置", "Session settings"),
                };
                widgets::modal_heading(ui, title, self.english);
                egui::ScrollArea::vertical().max_height((available.y - 164.).max(150.))
                    .id_salt(("remote-tools-scroll", tool)).show(ui, |ui| {
                    match self.workspace.remote_session_tool {
                        1 => {
                            if self.file_panel.session().is_none_or(|session| !session.read && !session.write) {
                                ui.label(self.t("本次会话未授权文件传输，或文件通道尚未就绪。", "File transfer is not authorized or the file channel is not ready for this session."));
                            }
                            self.session_files_panel(ui, snapshot);
                        }
                        2 => {
                            ui.small(self.t("仅在本次会话获得剪贴板授权且通道就绪时可用。", "Available when this session authorizes clipboard access and its channel is ready."));
                            self.session_clipboard_panel(ui, snapshot);
                        }
                        3 => { self.native_display_panel(ui, snapshot); self.resolution_panel(ui); },
                        4 => {
                            let ready = self.session_input_ready(input);
                            ui.small(if ready { self.t("快捷键会发送到远程电脑。", "Shortcuts are sent to the remote PC.") }
                                else { self.t("需要键鼠权限和就绪的远程画面。", "Keyboard and mouse access and live video are required.") });
                            ui.add_space(6.);
                            let size = egui::vec2(ui.available_width(), 36.);
                            for (label, keys) in nestlink_protocol::input::SESSION_SHORTCUTS {
                                if ui.add_enabled(ready, egui::Button::new(label).min_size(size)).clicked()
                                    && let Some(input) = input
                                    && self.release_native_inputs_for_text(input.ui_generation, &input.layout.binding)
                                    && !self.bridge.send_native_key_chord(input.ui_generation, &input.layout.binding, keys)
                                {
                                    self.set_message(self.t("快捷键未发送，请重试。", "Shortcut could not be sent. Try again.").into(), crate::MessageTone::Danger);
                                }
                            }
                            ui.add_enabled(false, egui::Button::new("Ctrl+Alt+Del").min_size(size))
                                .on_disabled_hover_text(self.t("Windows 仅允许通过安全通道触发此组合键。", "Windows requires a secure attention channel for this shortcut."));
                        }
                        6 => {
                            if let Some(state) = self.bridge.native_displays() {
                                self.native_quality_panel(ui, snapshot.generation, &state);
                            } else {
                                ui.label(self.t("等待画面就绪…", "Waiting for video…"));
                            }
                        }
                        7 => {
                            self.session_route_button(ui, snapshot);
                            if let Some(session) = snapshot.native_session.data.as_ref() {
                                self.native_path_quality_panel(ui, session);
                            }
                            self.session_diagnostics(ui);
                        }
                        _ => {
                            self.resolution_panel(ui);
                            ui.strong(self.t("画面缩放", "Display scale"));
                            ui.horizontal(|ui| {
                                let fit = self.t("适应窗口", "Fit to window");
                                let original = self.t("原始尺寸", "Original size");
                                ui.selectable_value(&mut self.workspace.original_video_size, false, fit);
                                ui.selectable_value(&mut self.workspace.original_video_size, true, original);
                            });
                            ui.add_space(12.);
                            ui.strong(self.t("音频", "Audio"));
                            let authorized = snapshot.selected_request.data.as_ref()
                                .filter(|request| self.remote_viewport_target.as_ref().is_some_and(|target| target.request_id == request.id))
                                .is_some_and(|request| request.permissions.contains(&(nestlink_protocol::Permission::Audio as i32)));
                            if authorized {
                                ui.label(self.t("使用本机系统音频设备", "Uses the system audio device"));
                            } else {
                                ui.label(self.t("本次会话未授权音频", "Audio is off for this session"));
                            }
                            ui.add_space(12.);
                            if ui.button(self.t("查看连接详情", "Connection details")).clicked() {
                                self.workspace.remote_session_tool = 7;
                            }
                        }
                    }
                });
            });
        if dialog.should_close() || self.route_control == RouteControl::Confirm {
            self.remote_tools_open = false;
        }
    }

    fn session_diagnostics(&mut self, ui: &mut egui::Ui) {
        #[cfg(windows)]
        if self.gpu_video.active() {
            ui.label(format!(
                "GPU blit: {} · submitted: {} · QPC {:?} · scanout unverified",
                self.gpu_video.converted_count,
                self.gpu_video.submitted_count,
                self.gpu_video.last_submitted_qpc
            ));
        }
        #[cfg(windows)]
        if self.gpu_video.has_diagnostics() {
            ui.small(self.t(
                "原生 GPU 接收端诊断；扫描输出未验证",
                "Native GPU receiver diagnostics; scanout unverified",
            ));
            if ui
                .button(self.t("复制脱敏诊断", "Copy redacted diagnostics"))
                .clicked()
                && let Some(report) = self.gpu_video.diagnostics_export()
                && let Ok(text) = serde_json::to_string_pretty(&report)
            {
                ui.ctx().copy_text(text);
            }
        }
        if let Some(observed) = &self.video_observation {
            ui.strong(self.t("连接与性能", "Connection and performance"));
            ui.label(format!(
                "{}: {}",
                self.t("实际编码", "Actual codec"),
                match observed.codec {
                    0 => "VP8",
                    1 => "H.264 Baseline",
                    2 => "HEVC Main8",
                    3 => "HEVC Main10",
                    4 => "VP9 RGB444",
                    _ => self.t("未知", "Unknown"),
                }
            ));
            ui.label(format!(
                "{}: {}",
                self.t("实际解码", "Actual decoder"),
                if observed.hardware {
                    self.t("硬件", "Hardware")
                } else {
                    self.t("软件", "Software")
                }
            ));
            let fps = observed
                .fps
                .filter(|_| observed.latest.elapsed() < Duration::from_secs(2))
                .map(|fps| format!("{fps:.1} fps"))
                .unwrap_or_else(|| self.t("未观测", "Not observed").into());
            ui.label(format!(
                "{}: {fps}",
                self.t("画面上传帧率", "Texture upload rate")
            ));
            ui.label(format!("{} × {}", observed.layout.1, observed.layout.2));
            ui.small(self.t("解码后经 CPU 像素上传呈现；此帧率不代表端到端输入时延。", "Decoded CPU pixels are uploaded for display. This rate does not measure input-to-picture latency."));
            if ui
                .button(self.t("复制脱敏诊断", "Copy redacted diagnostics"))
                .clicked()
            {
                let report = serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "codec": match observed.codec { 0 => "vp8", 1 => "h264-baseline", 2 => "hevc-main8", 3 => "hevc-main10", 4 => "vp9-rgb444", _ => "unknown" }, "hardware_decode_observed": observed.hardware,
                                        "texture_upload_fps": observed.fps.filter(|_| observed.latest.elapsed() < Duration::from_secs(2)), "sample_age_ms": observed.latest.elapsed().as_millis(), "width": observed.layout.1, "height": observed.layout.2,
                                        "presentation": "cpu-bgra-texture-upload", "network_rtt_ms": null, "end_to_end_latency_ms": null});
                if let Ok(text) = serde_json::to_string_pretty(&report) {
                    ui.ctx().copy_text(text);
                }
            }
            ui.separator();
        }
    }
}
