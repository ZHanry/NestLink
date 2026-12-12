//! Native presentation of one controller session handed off by the workspace.
use crate::{
    DesktopApp, MessageTone, RemoteViewportAction, RemoteViewportTarget, RouteControl, remote,
    theme, widgets,
};
use eframe::egui;
use nestlink_app_core::{Authentication, NativeSessionStatus, Snapshot};
use nestlink_desktop_bridge::Bridge;
use nestlink_local_ipc::maintenance;
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub struct Session {
    pub request_id: String,
    pub connection_generation: u64,
    pub ui_generation: u64,
    pub runtime: String,
}

impl Session {
    fn target(&self, snapshot: &Snapshot) -> Option<RemoteViewportTarget> {
        let session = snapshot.native_session.data.as_ref()?;
        if session.request_id != self.request_id
            || session.status != NativeSessionStatus::Connected
            || (session.connection_generation != self.connection_generation
                && session.recovery_chain_origin_generation != Some(self.connection_generation))
        {
            return None;
        }
        let request = remote::native_session_request(
            snapshot,
            &self.request_id,
            session.connection_generation,
        )?;
        if request.controller_device_id != snapshot.installation.as_ref()?.device_id {
            return None;
        }
        Some(RemoteViewportTarget {
            request_id: self.request_id.clone(),
            connection_generation: session.connection_generation,
        })
    }
}

struct Viewer {
    desktop: DesktopApp,
    session: Session,
    attached: Arc<AtomicBool>,
    deadline: Instant,
    switch_confirmed: bool,
}

impl Viewer {
    fn route_dialog(&mut self, context: &egui::Context, snapshot: &Snapshot) {
        if self.desktop.route_control != RouteControl::Confirm {
            return;
        }
        self.desktop.release_native_control();
        if self.session.target(snapshot).is_none() || self.desktop.remote_window_cleanup.is_some() {
            self.desktop.route_control = RouteControl::Unavailable;
            return;
        }
        let relay = snapshot
            .native_session
            .data
            .as_ref()
            .is_some_and(|s| s.path == Some(2));
        let title = if relay {
            self.desktop.t("切回 P2P 直连？", "Switch back to P2P?")
        } else {
            self.desktop.t("改用中转连接？", "Switch to a relay?")
        };
        let mut cancel = false;
        let mut switch = false;
        let response = egui::Modal::new(egui::Id::new("switch-route"))
            .frame(widgets::modal_frame(context)).show(context, |ui| {
                ui.set_width(390.);
                cancel = widgets::modal_heading(ui, title, self.desktop.english);
                ui.add_space(12.);
                ui.label(self.desktop.t("切换线路会断开当前连接并重新申请访问。未完成的文件传输会停止，可能需要重新输入密码。",
                    "Switching disconnects this session and requests access again. File transfers will stop and you may need to re-enter the password."));
                ui.add_space(18.);
                ui.horizontal(|ui| {
                    cancel |= ui.button(self.desktop.t("取消", "Cancel")).clicked();
                    switch = ui.button(if relay { self.desktop.t("切回 P2P", "Use P2P") }
                        else { self.desktop.t("改用中转", "Use relay") }).clicked();
                });
            });
        if cancel || response.should_close() {
            self.desktop.route_control = RouteControl::Available;
        } else if switch {
            self.desktop.route_control = RouteControl::Unavailable;
            self.switch_confirmed = true;
            self.desktop.begin_remote_viewport_close(snapshot);
        }
    }

    fn close(&mut self, context: &egui::Context) {
        self.desktop.clear_private_view(context);
        self.desktop.bridge.set_video_interest(false);
        self.desktop.bridge.set_input_interest(false);
        self.desktop.exit_confirmed = true;
        context.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

impl eframe::App for Viewer {
    fn logic(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        self.desktop.poll_gpu_cleanup(context);
        if maintenance::requested(&self.desktop.directory).unwrap_or(true) {
            self.close(context);
            return;
        }
        let snapshot = self.desktop.notices(context);
        let attached = self.attached.load(Ordering::Acquire);
        let current = self.desktop.connected
            && self.desktop.bridge.runtime_id().as_deref() == Some(self.session.runtime.as_str())
            && snapshot.authentication == Authentication::SignedIn
            && snapshot.generation == self.session.ui_generation;
        if !attached {
            if current && let Some(target) = self.session.target(&snapshot) {
                self.desktop.open_remote_viewport(&snapshot, target);
                self.desktop.route_control = RouteControl::Available;
                self.attached.store(true, Ordering::Release);
                // The launching workspace owns the read end of this pipe.
                let mut output = io::stdout().lock();
                let _ = writeln!(output, "ready").and_then(|()| output.flush());
            } else if Instant::now() >= self.deadline {
                self.close(context);
                return;
            }
        } else if !current || !self.desktop.remote_viewport_open {
            self.close(context);
            return;
        }
        if self.desktop.remote_viewport_open {
            self.desktop.follow_recovered_viewport(&snapshot);
            if context.input(|input| input.viewport().close_requested()) {
                self.switch_confirmed = false;
                context.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.desktop.begin_remote_viewport_close(&snapshot);
            }
            let awaiting_cleanup = self.desktop.remote_window_cleanup.is_some();
            self.desktop
                .update_remote_viewport_cleanup(&snapshot, context);
            // Only this transition proves stop, input release, allocation
            // cleanup and revocation. No signal on ordinary close or a crash.
            if self.switch_confirmed && awaiting_cleanup && !self.desktop.remote_viewport_open {
                self.switch_confirmed = false;
                let mut output = io::stdout().lock();
                let _ = writeln!(output, "switch").and_then(|()| output.flush());
            }
        }
        context.request_repaint_after(Duration::from_millis(125));
    }

    fn ui(&mut self, parent: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let context = parent.ctx().clone();
        if self.desktop.workspace.preferences.follow_system {
            self.desktop.dark = context.system_theme() == Some(egui::Theme::Dark);
        }
        theme::apply(&context, &self.desktop.tokens, self.desktop.dark);
        let snapshot = self.desktop.bridge.snapshot();
        if self.desktop.remote_viewport_open {
            let (visible, focused) = context.input(|input| {
                let info = input.viewport();
                (
                    info.visible().unwrap_or(true) && !info.minimized.unwrap_or(false),
                    input.focused,
                )
            });
            self.desktop.update_video(
                &context,
                &snapshot,
                visible,
                focused,
                egui::ViewportClass::Root,
            );
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(parent, |ui| {
                    match self.desktop.remote_viewport_contents(ui, &snapshot) {
                        RemoteViewportAction::Close => {
                            self.desktop.begin_remote_viewport_close(&snapshot)
                        }
                        RemoteViewportAction::Retry => {
                            self.desktop.retry_remote_viewport_close(&snapshot)
                        }
                        RemoteViewportAction::None => {}
                    }
                });
            self.desktop.confirmations(&context, &snapshot);
            self.route_dialog(&context, &snapshot);
        } else {
            egui::CentralPanel::default().show_inside(parent, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.label(self.desktop.t("正在打开会话…", "Opening the session…"));
                });
            });
        }
    }
}

pub fn run(
    directory: PathBuf,
    session: Session,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tokens = theme::tokens()?;
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1040., 760.])
        .with_min_inner_size([720., 520.])
        .with_icon(Arc::new(theme::icon(64)?));
    let attached = Arc::new(AtomicBool::new(false));
    let ready = attached.clone();
    eframe::run_native(
        "NestLink",
        eframe::NativeOptions {
            viewport,
            ..Default::default()
        },
        Box::new(move |creation| {
            let _ = theme::fonts(&creation.egui_ctx)?;
            let context = creation.egui_ctx.clone();
            let bridge = Bridge::attach(
                directory.clone(),
                Arc::new(move || context.request_repaint()),
            );
            Ok(Box::new(Viewer {
                desktop: DesktopApp::from_parts(
                    directory,
                    tokens,
                    bridge,
                    None,
                    None,
                    MessageTone::Neutral,
                ),
                session,
                attached: ready,
                switch_confirmed: false,
                deadline: Instant::now() + Duration::from_secs(8),
            }))
        }),
    )
    .map_err(|error| io::Error::other(error.to_string()))?;
    if attached.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(io::Error::other("the approved controller session could not be attached").into())
    }
}
