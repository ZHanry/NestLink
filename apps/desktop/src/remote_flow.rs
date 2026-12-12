//! The controller's explicit Connect action continues through approval and proof.
use crate::{
    DesktopApp, MessageTone, RemoteViewportTarget, Screen,
    icons::{self, Icon},
    widgets,
};
use eframe::egui;
use nestlink_app_core::{
    Authentication, NativeSessionStatus, OperationResult, Page, RemoteAccess, Snapshot,
};
pub(crate) use nestlink_desktop_bridge::connection::ConnectionFlow;
use nestlink_desktop_bridge::connection::{ConnectionError, ConnectionOptions, Stage};
use std::time::{Duration, Instant};

impl DesktopApp {
    pub(crate) fn remote_flow_rejected(&mut self, submission: Option<u64>, message: &str) {
        if let (Some(flow), Some(submission)) = (&mut self.remote.flow, submission) {
            flow.reject(submission, Some(message.to_owned()));
        }
    }

    pub(crate) fn connect_remote_device(&mut self, snapshot: &Snapshot) {
        if self
            .remote
            .flow
            .as_ref()
            .is_some_and(ConnectionFlow::is_busy)
        {
            return;
        }
        let Some(host_device_id) = self.remote.host_device_id.clone() else {
            return;
        };
        self.load_remote_permissions();
        let host = snapshot
            .devices
            .data
            .as_ref()
            .and_then(|devices| devices.iter().find(|view| view.device.id == host_device_id));
        let Some(permissions) = self.remote.request_permissions(host) else {
            return;
        };
        if !self
            .remote
            .relay_selection_valid(self.remote.path != "direct_only")
        {
            self.set_message(
                self.t("请输入规范的中继节点 UUID；仅直连不能指定中继。", "Enter a canonical relay node UUID. Direct-only connections cannot select a relay.").into(),
                MessageTone::Danger,
            );
            return;
        }
        let flow = ConnectionFlow::start(
            &self.bridge,
            snapshot,
            ConnectionOptions {
                device_id: host_device_id.clone(),
                permissions,
                path_mode: self.remote.path.clone(),
                access: RemoteAccess::LocalApproval,
                relay_node_id: self.remote.relay_node_id(),
            },
        );
        // A manual relay choice is scoped to one request, not the next host.
        self.remote.path = "direct_only".into();
        self.remote.relay_node.clear();
        if flow.is_busy() {
            self.remember_remote_permissions(host_device_id);
        }
        self.remote.flow = Some(flow);
    }

    pub(crate) fn remote_flow_completed(
        &mut self,
        submission: Option<u64>,
        result: &OperationResult,
    ) -> bool {
        let (Some(flow), Some(submission)) = (&mut self.remote.flow, submission) else {
            return false;
        };
        flow.complete(submission, result)
    }

    pub(crate) fn advance_remote_flow(&mut self, snapshot: &Snapshot) {
        if !self.connected || snapshot.authentication != Authentication::SignedIn {
            return;
        }
        let now = Instant::now();
        let updates = snapshot.management_updates;
        let request_changed = updates.requests_changed != self.remote.requests_read;
        if snapshot.requests.loading.is_none()
            && (request_changed
                || (!updates.connected || snapshot.requests.error.is_some())
                    && now >= self.remote.next_inbox_poll)
        {
            self.remote.requests_read = updates.requests_changed;
            self.remote.next_inbox_poll = now + Duration::from_secs(3);
            self.load(snapshot, Page::Requests);
        }
        let devices_changed = updates.devices_changed != self.remote.devices_read;
        if self.screen == Screen::Remote
            && snapshot.devices.loading.is_none()
            && (devices_changed
                || (!updates.connected || snapshot.devices.error.is_some())
                    && now >= self.remote.next_devices_poll)
        {
            self.remote.devices_read = updates.devices_changed;
            self.remote.next_devices_poll = now + Duration::from_secs(5);
            self.load(snapshot, Page::Devices);
        }
        if let Some(ready) = self
            .remote
            .flow
            .as_mut()
            .and_then(|flow| flow.advance(&self.bridge, snapshot))
        {
            self.open_remote_viewport(
                snapshot,
                RemoteViewportTarget {
                    request_id: ready.request_id,
                    connection_generation: ready.connection_generation,
                },
            );
        }
    }

    pub(crate) fn connection_can_cancel(&self) -> bool {
        self.remote
            .flow
            .as_ref()
            .is_some_and(|flow| flow.is_busy() && flow.request_id().is_some())
    }

    pub(crate) fn cancel_remote_connection(&mut self, snapshot: &Snapshot) {
        if self
            .remote
            .flow
            .as_ref()
            .is_some_and(|flow| flow.cancel(&self.bridge, snapshot))
        {
            self.remote.flow = None;
        }
    }

    fn connection_error(&self, error: &ConnectionError) -> String {
        match error {
            ConnectionError::Operation(result) => widgets::operation_message(result, self.english),
            ConnectionError::Session(error) => widgets::failure(error, self.english),
            ConnectionError::ActionRejected(Some(reason)) => reason.clone(),
            ConnectionError::QueueUnavailable => self.t("连接操作未送出，请检查本机服务并重试。", "The connection operation could not be queued. Check the local service and retry.").into(),
            ConnectionError::TimedOut => self.t("连接超时。请确认被控端在线并重试。", "The connection timed out. Keep the host online and try again.").into(),
            ConnectionError::AccessEnded => self.t("访问已拒绝、撤销或过期，请重新申请。", "Access was denied, revoked or expired. Request access again.").into(),
            ConnectionError::MissingRequest | ConnectionError::ActionRejected(None) => self.t("连接请求未完成。", "The connection request could not be completed.").into(),
        }
    }
    pub(crate) fn connection_progress(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let Some(flow) = &self.remote.flow else {
            return;
        };
        let stage = flow.stage();
        let active = flow.is_busy();
        let error = flow.error().map(|error| self.connection_error(error));
        let recovering = stage == Stage::Connected
            && snapshot
                .native_session
                .data
                .as_ref()
                .is_some_and(|session| {
                    Some(session.request_id.as_str()) == flow.request_id()
                        && session.is_recovering()
                });
        ui.add_space(12.);
        egui::Frame::group(ui.style()).inner_margin(18).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if active || recovering { ui.spinner(); }
                ui.strong(if recovering {
                    self.t("会话正在恢复", "Recovering session")
                } else { self.t(match stage {
                    Stage::Requesting => "正在申请访问", Stage::Approval => "等待被控端批准", Stage::Permit => "正在获取会话许可",
                    Stage::Connecting => "正在连接设备", Stage::Connected => "会话已建立", Stage::Ended => "会话已结束", Stage::Failed => "连接未完成",
                }, match stage {
                    Stage::Requesting => "Requesting access", Stage::Approval => "Waiting for host approval", Stage::Permit => "Authorizing session",
                    Stage::Connecting => "Connecting to device", Stage::Connected => "Session established", Stage::Ended => "Session ended", Stage::Failed => "Connection incomplete",
                }) });
            });
            ui.horizontal_wrapped(|ui| {
                for (index, (zh, en)) in [("申请访问", "Request"), ("授权", "Approval"), ("建立连接", "Connect"), ("远程画面", "Screen")].into_iter().enumerate() {
                    let reached = match stage { Stage::Requesting => 0, Stage::Approval | Stage::Permit => 1, Stage::Connecting => 2, Stage::Connected | Stage::Ended => 3, Stage::Failed => 0 };
                    ui.label(egui::RichText::new(self.t(zh, en)).color(if index <= reached { ui.visuals().hyperlink_color } else { ui.visuals().weak_text_color() }));
                    if index < 3 { ui.small("/"); }
                }
            });
            if stage == Stage::Approval {
                ui.small(self.t("请在被控端批准，或在连接详情中使用该设备已设置的访问密码。获准后自动连接。", "Approve on the host or use its configured access password in connection details. Connection continues automatically."));
            }
            if let Some(error) = error { ui.colored_label(ui.visuals().error_fg_color, error); }
            if stage == Stage::Connected && snapshot.native_session.data.as_ref().is_some_and(|session| session.status == NativeSessionStatus::Connected && !session.host_view_authorized)
                && icons::button(ui, Icon::Monitor, self.t("打开远程画面", "Open remote screen")).clicked()
                && let Some(session) = snapshot.native_session.data.as_ref()
            {
                self.open_remote_viewport(snapshot, RemoteViewportTarget { request_id: session.request_id.clone(), connection_generation: session.connection_generation });
            }
        });
    }
}
