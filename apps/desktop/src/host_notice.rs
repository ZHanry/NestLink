//! Independent host indicator: stays visible while the main window is in the tray.
use crate::{DesktopApp, MessageTone, Screen, theme, tray, widgets};
use eframe::egui;
use nestlink_app_core::{Action, BrowserHostStatus, NativeSessionStatus, Snapshot};
use nestlink_app_ipc::wire::Command;
use nestlink_protocol::api::{ApprovalChoice, RemoteView};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

#[derive(Clone, PartialEq, Eq)]
struct NoticeKey {
    id: String,
    connection: u64,
    browser: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Request,
    Preparing,
    Sharing,
    Stopping,
}
#[derive(Clone)]
struct Notice {
    key: NoticeKey,
    phase: Phase,
    request: Option<RemoteView>,
    peer: String,
}
#[derive(Clone, Copy)]
enum Choice {
    Review,
    Reject,
    Disconnect,
}
struct Event {
    generation: u64,
    key: NoticeKey,
    choice: Choice,
}

pub(super) struct HostNoticeState {
    key: Option<NoticeKey>,
    phase: Option<Phase>,
    sharing_since: Option<Instant>,
    sender: mpsc::SyncSender<Event>,
    events: mpsc::Receiver<Event>,
}
impl Default for HostNoticeState {
    fn default() -> Self {
        let (sender, events) = mpsc::sync_channel(8);
        Self {
            key: None,
            phase: None,
            sharing_since: None,
            sender,
            events,
        }
    }
}

fn request<'a>(snapshot: &'a Snapshot, id: &str) -> Option<&'a RemoteView> {
    snapshot
        .requests
        .data
        .as_deref()
        .into_iter()
        .flatten()
        .chain(snapshot.selected_request.data.as_deref())
        .find(|request| request.id == id)
}

fn current_notice(snapshot: &Snapshot) -> Option<Notice> {
    let local = &snapshot.installation.as_ref()?.device_id;
    let active = if let Some(host) = snapshot.browser_host.data.as_deref()
        && matches!(
            host.status,
            BrowserHostStatus::Establishing
                | BrowserHostStatus::Connected
                | BrowserHostStatus::Stopping
        ) {
        Some((
            NoticeKey {
                id: host.request_id.clone(),
                connection: host.connection_generation,
                browser: true,
            },
            match host.status {
                BrowserHostStatus::Connected => Phase::Sharing,
                BrowserHostStatus::Stopping => Phase::Stopping,
                _ => Phase::Preparing,
            },
        ))
    } else if let Some(host) = snapshot.native_session.data.as_deref()
        && (host.host_view_authorized
            || request(snapshot, &host.request_id)
                .is_some_and(|request| &request.host_device_id == local))
        && matches!(
            host.status,
            NativeSessionStatus::Establishing
                | NativeSessionStatus::Connected
                | NativeSessionStatus::Stopping
        )
    {
        Some((
            NoticeKey {
                id: host.request_id.clone(),
                connection: host.connection_generation,
                browser: false,
            },
            match host.status {
                NativeSessionStatus::Connected => Phase::Sharing,
                NativeSessionStatus::Stopping => Phase::Stopping,
                _ => Phase::Preparing,
            },
        ))
    } else {
        None
    };
    let (key, phase) = active.or_else(|| {
        crate::remote::incoming_requests(snapshot)
            .next()
            .map(|request| {
                (
                    NoticeKey {
                        id: request.id.clone(),
                        connection: request.connection_generation,
                        browser: false,
                    },
                    Phase::Request,
                )
            })
    })?;
    let request = request(snapshot, &key.id).cloned();
    let peer = request
        .as_ref()
        .and_then(|request| {
            snapshot
                .devices
                .data
                .as_deref()
                .into_iter()
                .flatten()
                .find(|device| device.device.id == request.controller_device_id)
                .map(|device| device.device.name.clone())
                .or_else(|| Some(request.controller_device_id.chars().take(8).collect()))
        })
        .unwrap_or_default();
    Some(Notice {
        key,
        phase,
        request,
        peer,
    })
}

impl DesktopApp {
    pub(super) fn update_host_notice(
        &mut self,
        context: &egui::Context,
        frame: &eframe::Frame,
        snapshot: &Snapshot,
    ) {
        let id = egui::ViewportId::from_hash_of("nestlink-host-notice");
        let Some(notice) = current_notice(snapshot) else {
            if self.host_notice.key.take().is_some() {
                context.send_viewport_cmd_to(id, egui::ViewportCommand::Close);
            }
            self.host_notice.sharing_since = None;
            self.host_notice.phase = None;
            return;
        };
        let fresh = self.host_notice.key.as_ref() != Some(&notice.key);
        if fresh {
            self.host_notice.key = Some(notice.key.clone());
            self.host_notice.sharing_since = None;
        }
        if notice.phase == Phase::Sharing && self.host_notice.sharing_since.is_none() {
            self.host_notice.sharing_since = Some(Instant::now());
        }
        let events: Vec<_> = self.host_notice.events.try_iter().collect();
        for event in events {
            if event.generation != snapshot.generation || event.key != notice.key {
                continue;
            }
            match event.choice {
                Choice::Review => {
                    self.hidden = false;
                    tray::restore(context);
                    self.screen = Screen::Remote;
                    if notice.phase == Phase::Request {
                        self.remote.selected = Some(notice.key.id.clone());
                        self.action(
                            snapshot,
                            Action::InspectRemote {
                                request_id: notice.key.id.clone(),
                            },
                        );
                    } else {
                        self.remote.browser_host_details = true;
                    }
                }
                Choice::Reject if notice.phase == Phase::Request => {
                    if let Some(request) = &notice.request {
                        let scope = snapshot
                            .selected_request
                            .data
                            .as_deref()
                            .filter(|selected| {
                                selected.id == request.id && selected.nonce == request.nonce
                            })
                            .and(snapshot.selected_media_scope.data.as_deref());
                        let choice = ApprovalChoice {
                            approved: false,
                            permissions: Vec::new(),
                            paths: Vec::new(),
                        };
                        let action = match scope {
                            Some(Some(scope)) => Action::ApproveMediaRemote {
                                request_id: request.id.clone(),
                                expected_nonce: request.nonce.clone(),
                                expected_policy_revision: request.policy_revision,
                                choice,
                                reviewed_scope: scope.clone(),
                            },
                            Some(None) => Action::ApproveRemote {
                                request_id: request.id.clone(),
                                expected_nonce: request.nonce.clone(),
                                expected_policy_revision: request.policy_revision,
                                choice,
                            },
                            None => {
                                self.hidden = false;
                                tray::restore(context);
                                self.screen = Screen::Remote;
                                self.remote.selected = Some(request.id.clone());
                                Action::InspectRemote {
                                    request_id: request.id.clone(),
                                }
                            }
                        };
                        self.action(snapshot, action);
                    }
                }
                Choice::Disconnect
                    if notice.phase != Phase::Request && notice.phase != Phase::Stopping =>
                {
                    let loading = if notice.key.browser {
                        snapshot.browser_host.loading
                    } else {
                        snapshot.native_session.loading
                    };
                    if let Some(operation) = loading {
                        self.send(snapshot, Command::Cancel { operation });
                    } else {
                        self.action(
                            snapshot,
                            if notice.key.browser {
                                Action::StopBrowserHost {
                                    request_id: notice.key.id.clone(),
                                    connection_generation: notice.key.connection,
                                }
                            } else {
                                Action::StopNativeSession {
                                    request_id: notice.key.id.clone(),
                                    connection_generation: notice.key.connection,
                                }
                            },
                        );
                    }
                    self.set_message(
                        self.t(
                            "已请求断开，正在释放远控权限。",
                            "Disconnect requested. Releasing remote access.",
                        )
                        .into(),
                        MessageTone::Warning,
                    );
                }
                _ => {}
            }
        }
        let compact = matches!(notice.phase, Phase::Sharing | Phase::Stopping);
        let width = if compact { 600. } else { 368. };
        let height = if compact { 72. } else { 320. };
        let mut builder = egui::ViewportBuilder::default()
            .with_title(self.t("NestLink 共享提示", "NestLink sharing"))
            .with_inner_size([width, height])
            .with_resizable(false)
            .with_decorations(false)
            .with_close_button(false)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_window_level(egui::WindowLevel::AlwaysOnTop)
            .with_taskbar(false)
            .with_active(false);
        if fresh || self.host_notice.phase != Some(notice.phase) {
            self.host_notice.phase = Some(notice.phase);
            let place = |x: f32, y: f32, w: f32, h: f32| {
                if compact {
                    [x + ((w - width) / 2.).max(12.), y + 12.]
                } else {
                    [
                        x + (w - width - 16.).max(16.),
                        y + (h - height - 80.).max(16.),
                    ]
                }
            };
            if let Some(window) = frame.winit_window()
                && let Some(monitor) = window.current_monitor()
            {
                let scale = window.scale_factor();
                let origin = monitor.position().to_logical::<f32>(scale);
                let size = monitor.size().to_logical::<f32>(scale);
                builder = builder.with_position(place(origin.x, origin.y, size.width, size.height));
            } else {
                let size = context.input(|input| {
                    input
                        .viewport()
                        .monitor_size
                        .unwrap_or(egui::vec2(1200., 800.))
                });
                builder = builder.with_position(place(0., 0., size.x, size.y));
            }
        }
        let english = self.english;
        let elapsed = self
            .host_notice
            .sharing_since
            .map_or(0, |started| started.elapsed().as_secs());
        let generation = snapshot.generation;
        let sender = self.host_notice.sender.clone();
        let root = context.clone();
        context.show_viewport_deferred(id, builder, move |popup, _class| {
            if popup.input(|input| input.viewport().close_requested()) {
                popup.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            let choice = notice_ui(popup, &notice, english, elapsed);
            if let Some(choice) = choice {
                let _ = sender.try_send(Event {
                    generation,
                    key: notice.key.clone(),
                    choice,
                });
                root.request_repaint_of(egui::ViewportId::ROOT);
            }
            popup.request_repaint_after(Duration::from_secs(1));
        });
    }
}

fn notice_ui(
    context: &egui::Context,
    notice: &Notice,
    english: bool,
    elapsed: u64,
) -> Option<Choice> {
    let t = |zh, en| if english { en } else { zh };
    let mut choice = None;
    let mut parent = egui::Ui::new(
        context.clone(),
        egui::Id::new("host-notice-root"),
        egui::UiBuilder::new()
            .layer_id(egui::LayerId::background())
            .max_rect(context.content_rect()),
    );
    let visuals = context.global_style().visuals.clone();
    if matches!(notice.phase, Phase::Sharing | Phase::Stopping) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(visuals.panel_fill).inner_margin(12))
            .show_inside(&mut parent, |ui| {
                ui.horizontal_centered(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(18., 18.), egui::Sense::hover());
                    ui.painter().circle_filled(
                        dot.center(),
                        4.,
                        egui::Color32::from_rgb(229, 72, 77),
                    );
                    let peer = if notice.peer.is_empty() {
                        t("远端设备", "Remote device")
                    } else {
                        &notice.peer
                    };
                    let title = if notice.phase == Phase::Stopping {
                        t("正在结束远程控制", "Ending remote access").into()
                    } else if english {
                        format!("{peer} is controlling this PC")
                    } else {
                        format!("{peer} 正在控制此电脑")
                    };
                    let reserved = 235.;
                    let title = ui.add_sized(
                        [((ui.available_width() - reserved).max(48.)), 32.],
                        egui::Label::new(egui::RichText::new(title).strong())
                            .truncate()
                            .sense(egui::Sense::drag()),
                    );
                    if title.drag_started() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    ui.monospace(format!(
                        "{:02}:{:02}:{:02}",
                        elapsed / 3600,
                        elapsed / 60 % 60,
                        elapsed % 60
                    ));
                    if ui.button(t("查看会话", "Show session")).clicked() {
                        choice = Some(Choice::Review);
                    }
                    if ui
                        .add_enabled(
                            notice.phase == Phase::Sharing,
                            egui::Button::new(
                                egui::RichText::new(t("断开连接", "Disconnect"))
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(theme::color("#B42336")),
                        )
                        .clicked()
                    {
                        choice = Some(Choice::Disconnect);
                    }
                });
            });
        return choice;
    }
    egui::Panel::top("host-notice-heading")
        .exact_size(94.)
        .resizable(false)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(visuals.window_fill)
                .inner_margin(16),
        )
        .show_inside(&mut parent, |ui| {
            let color = visuals.text_color();
            let peer = if notice.peer.is_empty() {
                t("远端设备", "Remote device")
            } else {
                &notice.peer
            };
            let heading = if notice.phase == Phase::Preparing {
                t("正在准备远程连接", "Preparing remote access").to_owned()
            } else if english {
                format!("{peer} requests remote access")
            } else {
                format!("{peer} 请求远程控制")
            };
            ui.add_sized(
                egui::vec2(ui.available_width(), 30.),
                egui::Label::new(egui::RichText::new(heading).size(19.).strong().color(color))
                    .truncate(),
            );
            if let Some(request) = &notice.request {
                let device = t("设备 ID", "Device ID");
                ui.add(
                    egui::Label::new(format!("{device} · {}", request.controller_device_id))
                        .truncate(),
                )
                .on_hover_text(&request.controller_device_id);
            }
        });
    // Actions have their own fixed panel. Peer names, permissions, path and
    // elapsed text can never push a button outside this small host window.
    egui::Panel::bottom("host-notice-actions")
        .exact_size(64.)
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(visuals.window_fill)
                .inner_margin(12),
        )
        .show_inside(&mut parent, |ui| {
            let width = (ui.available_width() - ui.spacing().item_spacing.x) / 2.;
            ui.horizontal(|ui| {
                if ui
                    .add_sized(
                        egui::vec2(width, 40.),
                        egui::Button::new(if notice.phase == Phase::Request {
                            t("查看并批准", "Review access")
                        } else {
                            t("查看会话", "Show session")
                        }),
                    )
                    .clicked()
                {
                    choice = Some(Choice::Review);
                }
                let label = if notice.phase == Phase::Request {
                    t("拒绝", "Deny")
                } else {
                    t("断开连接", "Disconnect")
                };
                if ui
                    .add_enabled_ui(notice.phase != Phase::Stopping, |ui| {
                        ui.add_sized(
                            egui::vec2(width, 40.),
                            egui::Button::new(
                                egui::RichText::new(label).color(egui::Color32::WHITE),
                            )
                            .fill(theme::color("#B42336")),
                        )
                    })
                    .inner
                    .on_hover_text(t("立即停止此设备的访问", "Stop this device's access"))
                    .clicked()
                {
                    choice = Some(if notice.phase == Phase::Request {
                        Choice::Reject
                    } else {
                        Choice::Disconnect
                    });
                }
            });
        });
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(visuals.panel_fill).inner_margin(16))
        .show_inside(&mut parent, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("host-notice-peer")
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if let Some(request) = &notice.request {
                        ui.strong(t("请求的权限", "Requested access"));
                        ui.horizontal_wrapped(|ui| {
                            for permission in &request.permissions {
                                let chip = egui::Frame::new()
                                    .fill(visuals.window_fill)
                                    .corner_radius(9.)
                                    .inner_margin(egui::Margin::symmetric(8, 3));
                                chip.show(ui, |ui| {
                                    ui.small(widgets::permissions(&[*permission], english));
                                });
                            }
                        });
                        if notice.phase == Phase::Request
                            && let Ok(now) =
                                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        {
                            let ms = request
                                .expires_at_unix_ms
                                .saturating_sub(now.as_millis() as u64);
                            let seconds = ms.div_ceil(1000);
                            ui.small(if english {
                                format!("Request expires in {seconds}s")
                            } else {
                                format!("请求将在 {seconds} 秒后过期")
                            });
                        }
                    }
                    ui.small(match notice.phase {
                        Phase::Request => t(
                            "查看权限后批准，也可以直接拒绝。",
                            "Review the requested access or deny it.",
                        ),
                        _ => t(
                            "主窗口收起后，此提示仍保留。",
                            "This notice stays visible when the main window is hidden.",
                        ),
                    });
                });
        });
    choice
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_app_core::{BrowserHostView, Section};
    use std::sync::Arc;

    #[test]
    fn disconnect_stays_clickable_across_phase_changes_and_long_peer_text() {
        let context = egui::Context::default();
        context.enable_accesskit();
        let tokens = theme::tokens().unwrap_or_else(|error| panic!("tokens: {error}"));
        theme::apply(&context, &tokens, false);
        let mut notice = Notice {
            key: NoticeKey {
                id: "request".into(),
                connection: 1,
                browser: true,
            },
            phase: Phase::Preparing,
            request: None,
            peer: "HL".into(),
        };
        let mut nodes = std::collections::HashMap::new();
        let mut draw = |notice: &Notice, events: Vec<egui::Event>| {
            let mut choice = None;
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(368., 320.),
                    )),
                    events,
                    ..Default::default()
                },
                |_| choice = notice_ui(&context, notice, false, 99_999),
            );
            if let Some(update) = output.platform_output.accesskit_update {
                nodes.extend(update.nodes);
            }
            let rect = nodes
                .values()
                .find(|node| node.label() == Some("断开连接"))
                .and_then(|node| node.bounds())
                .unwrap_or_else(|| panic!("disconnect not accessible"));
            (
                egui::Rect::from_min_max(
                    egui::pos2(rect.x0 as f32, rect.y0 as f32),
                    egui::pos2(rect.x1 as f32, rect.y1 as f32),
                ),
                choice,
            )
        };
        let (baseline, _) = draw(&notice, Vec::new());
        assert!(
            egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(368., 320.))
                .contains_rect(baseline)
        );
        let position = baseline.center();
        draw(
            &notice,
            vec![
                egui::Event::PointerMoved(position),
                egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: Default::default(),
                },
            ],
        );
        notice.peer = "很长的远端设备名称 Long remote name ".repeat(100);
        let (actual, _) = draw(&notice, Vec::new());
        assert_eq!(actual, baseline, "host metadata moved disconnect");
        let (_, choice) = draw(
            &notice,
            vec![egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            }],
        );
        assert!(
            matches!(choice, Some(Choice::Disconnect)),
            "phase refresh swallowed disconnect click"
        );
    }

    #[test]
    fn browser_host_notice_survives_without_request_metadata_and_disappears_after_stop() {
        let mut snapshot = Snapshot {
            installation: Some(nestlink_app_core::InstallationView {
                device_id: "local".into(),
                public_key_sha256: [0; 32],
            }),
            browser_host: Section {
                data: Some(Arc::new(BrowserHostView {
                    request_id: "session".into(),
                    connection_generation: 2,
                    lease_sequence: 1,
                    status: BrowserHostStatus::Connected,
                    host_view_authorized: true,
                    host_permissions: Vec::new(),
                    binding: None,
                    displays: Default::default(),
                    data: Default::default(),
                    path: Some(1),
                    stop_reason: None,
                    stop_effects: None,
                    cleanup: None,
                    failure: None,
                })),
                ..Default::default()
            },
            ..Default::default()
        };
        let notice = current_notice(&snapshot).unwrap_or_else(|| panic!("host notice missing"));
        assert!(notice.phase == Phase::Sharing && notice.key.browser);
        let mut host = snapshot
            .browser_host
            .data
            .as_deref()
            .cloned()
            .unwrap_or_else(|| panic!("host missing"));
        host.status = BrowserHostStatus::Stopped;
        snapshot.browser_host.data = Some(Arc::new(host));
        assert!(current_notice(&snapshot).is_none());
    }
}
