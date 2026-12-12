//! Remote viewport presentation. Session authority and native resource ownership stay unchanged.
use crate::{
    DesktopApp, NativeSessionStatus, RemoteViewportAction, cleanup_phase, icons, theme, widgets,
};
use eframe::egui;
use nestlink_app_core::Snapshot;
use std::time::Duration;

impl DesktopApp {
    pub(crate) fn remote_viewport_contents(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
    ) -> RemoteViewportAction {
        let fullscreen = ui.input(|input| input.viewport().fullscreen.unwrap_or(false));
        let mut fullscreen_change = ui.input_mut(|input| {
            if input.consume_key(egui::Modifiers::NONE, egui::Key::F11) {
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
        if !fullscreen || files_only {
            egui::Panel::top("session-tab")
                .exact_size(38.)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(20, 21, 28))
                        .inner_margin(egui::Margin::symmetric(12, 5)),
                )
                .show_inside(ui, |ui| {
                    // The session strip is 38 px including its margins. Do not
                    // let the workspace's larger form controls expand it.
                    ui.spacing_mut().interact_size.y = 28.;
                    ui.horizontal_centered(|ui| {
                        egui::Frame::new()
                            .fill(egui::Color32::from_rgb(37, 39, 50))
                            .corner_radius(8)
                            .inner_margin(egui::Margin::symmetric(12, 3))
                            .show(ui, |ui| {
                                ui.set_max_width((ui.available_width() - 100.).clamp(80., 290.));
                                ui.horizontal(|ui| {
                                    let connected = session.is_some_and(|s| {
                                        s.status == NativeSessionStatus::Connected
                                    });
                                    let dot = if connected {
                                        egui::Color32::from_rgb(61, 203, 128)
                                    } else {
                                        egui::Color32::from_rgb(154, 160, 173)
                                    };
                                    let (rect, _) = ui.allocate_exact_size(
                                        egui::vec2(8., 8.),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(rect.center(), 3.5, dot);
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(name)
                                                .color(egui::Color32::from_rgb(236, 237, 242)),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(name);
                                });
                            });
                        if files_only {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if self.session_end_button(ui) {
                                        action = RemoteViewportAction::Close;
                                    }
                                },
                            );
                        }
                    });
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
        if self.remote_tools_open && self.remote_window_cleanup.is_none() {
            self.session_inspector(ui, snapshot, input.as_ref());
        }
        let network = self.session_network_label(session.map(AsRef::as_ref));
        let (toolbar, clicked, toggle_fullscreen) = self.session_toolbar(ui, fullscreen, &network);
        if clicked != RemoteViewportAction::None {
            action = clicked;
        }
        if toggle_fullscreen {
            fullscreen_change = Some(!fullscreen);
        }
        if let Some(next) = fullscreen_change {
            self.release_native_control();
            self.remote_toolbar_hidden = false;
            self.remote_toolbar_activity = None;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Fullscreen(next));
        }
        self.video_panel(ui, snapshot, input.as_ref(), toolbar);
        action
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
            Some(1) => self.t("直连", "Direct"),
            Some(2) => self.t("中继", "Relay"),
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

    fn session_toolbar(
        &mut self,
        ui: &mut egui::Ui,
        fullscreen: bool,
        network: &str,
    ) -> (egui::Rect, RemoteViewportAction, bool) {
        let viewport = ui.available_rect_before_wrap();
        let overlay_id = ui.id().with("floating-toolbar");
        let (now, moved_to_top, active) = ui.input(|input| {
            (
                input.time,
                input.events.iter().any(|event| {
                    matches!(event, egui::Event::PointerMoved(pos)
                        if viewport.contains(*pos) && pos.y < viewport.top() + 20.)
                }),
                !input.events.is_empty(),
            )
        });
        let cleanup = self.remote_window_cleanup.is_some();
        if cleanup || (fullscreen && moved_to_top) {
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
        let mut action = RemoteViewportAction::None;
        let mut toggle_fullscreen = false;
        let hidden = self.remote_toolbar_hidden;
        let area = egui::Area::new(overlay_id)
            .order(egui::Order::Foreground)
            .pivot(egui::Align2::CENTER_TOP)
            .fixed_pos(egui::pos2(
                viewport.center().x,
                viewport.top() + if hidden { 0. } else { 14. },
            ))
            .constrain_to(viewport)
            .show(ui.ctx(), |ui| {
                *ui.visuals_mut() = egui::Visuals::dark();
                let backdrop = egui::Color32::from_rgba_unmultiplied(18, 19, 27, 228);
                if hidden {
                    let label = self.t("显示工具栏", "Show toolbar");
                    let handle = ui
                        .add(
                            egui::Button::new("")
                                .fill(backdrop)
                                .min_size(egui::vec2(64., 14.))
                                .corner_radius(8),
                        )
                        .on_hover_text(label);
                    handle.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                    });
                    if handle.clicked() {
                        self.remote_toolbar_hidden = false;
                        self.remote_toolbar_activity = Some(now);
                    }
                    return;
                }
                egui::Frame::new()
                    .fill(backdrop)
                    .corner_radius(14)
                    .stroke(egui::Stroke::new(1., egui::Color32::from_white_alpha(20)))
                    .inner_margin(5.)
                    .shadow(egui::epaint::Shadow {
                        offset: [0, 6],
                        blur: 18,
                        spread: 0,
                        color: egui::Color32::from_black_alpha(110),
                    })
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 2.;
                        ui.spacing_mut().interact_size.y = 34.;
                        ui.horizontal(|ui| {
                            self.session_tool(
                                ui,
                                icons::Icon::Monitor,
                                self.t("选择显示器", "Choose display"),
                                3,
                            );
                            if icons::tool_button(
                                ui,
                                icons::Icon::Fullscreen,
                                if fullscreen {
                                    self.t("退出全屏 (Esc)", "Exit fullscreen (Esc)")
                                } else {
                                    self.t("全屏 (F11)", "Fullscreen (F11)")
                                },
                            )
                            .clicked()
                            {
                                toggle_fullscreen = true;
                            }
                            ui.separator();
                            self.session_tool(
                                ui,
                                icons::Icon::Keyboard,
                                self.t("键盘快捷键", "Keyboard shortcuts"),
                                4,
                            );
                            self.session_tool(
                                ui,
                                icons::Icon::Clipboard,
                                self.t("会话剪贴板", "Session clipboard"),
                                2,
                            );
                            self.session_tool(
                                ui,
                                icons::Icon::Files,
                                self.t("会话文件", "Session files"),
                                1,
                            );
                            let quality = self.t("画质", "Quality");
                            if ui
                                .add_enabled(
                                    !cleanup,
                                    egui::Button::new(quality)
                                        .frame(false)
                                        .min_size(egui::vec2(46., 32.)),
                                )
                                .clicked()
                            {
                                self.toggle_session_tool(6);
                            }
                            if viewport.width() >= 620. {
                                ui.separator();
                                let badge = egui::WidgetText::from(format!("●  {network}"));
                                if ui
                                    .add_enabled(
                                        !cleanup,
                                        egui::Button::new(badge)
                                            .frame(false)
                                            .min_size(egui::vec2(62., 30.)),
                                    )
                                    .on_hover_text(
                                        self.t("查看连接详情", "Show connection details"),
                                    )
                                    .clicked()
                                {
                                    self.toggle_session_tool(7);
                                }
                            }
                            self.session_tool(
                                ui,
                                icons::Icon::More,
                                self.t("会话设置", "Session settings"),
                                0,
                            );
                            let label = self.t("收起工具栏", "Hide toolbar");
                            let enabled = !cleanup && !self.remote_tools_open;
                            if ui
                                .add_enabled_ui(enabled, |ui| {
                                    icons::tool_button(ui, icons::Icon::ChevronUp, label).clicked()
                                })
                                .inner
                            {
                                self.release_native_control();
                                self.remote_toolbar_hidden = true;
                            }
                            if self.session_end_button(ui) {
                                action = RemoteViewportAction::Close;
                            }
                        });
                    });
            });
        (area.response.rect, action, toggle_fullscreen)
    }

    fn session_tool(&mut self, ui: &mut egui::Ui, icon: icons::Icon, label: &str, tool: usize) {
        let selected = self.remote_tools_open && self.workspace.remote_session_tool == tool;
        ui.add_enabled_ui(self.remote_window_cleanup.is_none(), |ui| {
            if icons::selectable_tool_button(ui, icon, label, selected).clicked() {
                self.toggle_session_tool(tool);
            }
        });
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
        let tools_width = (ui.available_width() * 0.32).clamp(260., 360.);
        egui::Panel::right("remote-session-tools").exact_size(tools_width).resizable(false)
            .frame(egui::Frame::new().fill(ui.visuals().window_fill).inner_margin(16.))
            .show_inside(ui, |ui| {
                let title = match self.workspace.remote_session_tool {
                    1 => self.t("文件传输", "File transfer"),
                    2 => self.t("剪贴板", "Clipboard"),
                    3 => self.t("显示器", "Displays"),
                    4 => self.t("键盘快捷键", "Keyboard shortcuts"),
                    6 => self.t("画质", "Video quality"),
                    7 => self.t("连接详情", "Connection details"),
                    _ => self.t("会话设置", "Session settings"),
                };
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 48.).max(1.);
                    ui.add_sized([width, 32.], egui::Label::new(egui::RichText::new(title).font(theme::heading_font(16.))).truncate());
                    if icons::tool_button(ui, icons::Icon::Close, self.t("收起会话面板", "Close session panel")).clicked() { self.remote_tools_open = false; }
                });
                ui.separator();
                egui::ScrollArea::vertical().id_salt(("remote-tools-scroll", self.workspace.remote_session_tool)).show(ui, |ui| {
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
                        3 => self.native_display_panel(ui, snapshot),
                        4 => {
                            let ready = self.session_input_ready(input);
                            let label = if self.native_control_enabled {
                                self.t("停止控制", "Stop control")
                            } else {
                                self.t("启用键鼠控制", "Enable keyboard and mouse")
                            };
                            if ui.add_enabled(self.native_control_enabled || self.session_input_ready(input), egui::Button::new(label)).clicked() {
                                self.toggle_session_input(input);
                            }
                            ui.small(self.t("点击画面后使用键鼠。失去焦点会释放按键。", "Click the screen to use keyboard and mouse. Losing focus releases held inputs."));
                            ui.separator();
                            for (label, keys) in nestlink_protocol::input::SESSION_SHORTCUTS {
                                if ui.add_enabled(ready, egui::Button::new(label)).clicked()
                                    && let Some(input) = input
                                    && self.release_native_inputs_for_text(input.ui_generation, &input.layout.binding)
                                    && !self.bridge.send_native_key_chord(input.ui_generation, &input.layout.binding, keys)
                                {
                                    self.set_message(self.t("快捷键未发送，请重试。", "Shortcut could not be sent. Try again.").into(), crate::MessageTone::Danger);
                                }
                            }
                            ui.add_enabled(false, egui::Button::new("Ctrl+Alt+Del"))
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
                            if let Some(session) = snapshot.native_session.data.as_ref() {
                                self.native_path_quality_panel(ui, session);
                            }
                            self.session_diagnostics(ui);
                        }
                        _ => {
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
                            ui.collapsing(self.t("连接诊断", "Connection diagnostics"), |ui| self.session_diagnostics(ui));
                        }
                    }
                });
            });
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
