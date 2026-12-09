use crate::{
    DesktopApp,
    icons::{self, Icon},
    theme, widgets,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use eframe::egui;
use nestlink_app_core::{Action, BrowserHostStatus, NativeSessionStatus, Page, Snapshot};
use nestlink_app_ipc::wire::Command;
use nestlink_protocol::Permission;
use nestlink_protocol::api::{
    ApprovalChoice, CandidateKind, DeviceView, RemoteView, Transport, TrustChoice,
};
use nestlink_protocol::permissions::PermissionSet;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum RemoteTab {
    #[default]
    Devices,
    Sessions,
    Host,
    Files,
}

pub(crate) struct RemoteForm {
    tab: RemoteTab,
    pub selected: Option<String>,
    pub(super) host_device_id: Option<String>,
    pub(super) flow: Option<crate::remote_flow::ConnectionFlow>,
    pub(super) next_inbox_poll: std::time::Instant,
    pub(super) next_devices_poll: std::time::Instant,
    pub(super) devices_read: u64,
    pub(super) requests_read: u64,
    search: String,
    device_review: bool,
    device_list: bool,
    device_filter: usize,
    inspector_tab: usize,
    pub(super) permissions: PermissionSet,
    permission_device: Option<String>,
    file_directions: [bool; 2],
    pub(super) path: String,
    pub(super) relay_node: String,
    pub(super) trusted: bool,
    approval: Option<ApprovalDraft>,
    host_password: Zeroizing<String>,
    host_password_confirm: Zeroizing<String>,
    host_password_permissions: PermissionSet,
    host_password_paths: [bool; 2],
    host_password_days: u8,
    one_time_password: Zeroizing<String>,
    one_time_password_context: Option<OneTimePasswordContext>,
    pub(super) browser_host_details: bool,
    #[cfg(test)]
    pub(super) entry_clip: Option<egui::Rect>,
}
impl Default for RemoteForm {
    fn default() -> Self {
        Self {
            tab: RemoteTab::Devices,
            selected: None,
            host_device_id: None,
            flow: None,
            next_inbox_poll: std::time::Instant::now(),
            next_devices_poll: std::time::Instant::now(),
            devices_read: 0,
            requests_read: 0,
            search: String::new(),
            device_review: false,
            device_list: false,
            device_filter: 0,
            inspector_tab: 0,
            permissions: PermissionSet::DESKTOP,
            permission_device: None,
            file_directions: [true, false],
            path: "direct_preferred".into(),
            relay_node: String::new(),
            trusted: false,
            approval: None,
            host_password: Zeroizing::default(),
            host_password_confirm: Zeroizing::default(),
            host_password_permissions: PermissionSet::VIEW_ONLY,
            host_password_paths: [true, true],
            host_password_days: 1,
            one_time_password: Zeroizing::default(),
            one_time_password_context: None,
            browser_host_details: false,
            #[cfg(test)]
            entry_clip: None,
        }
    }
}
impl RemoteForm {
    pub(super) fn request_permissions(&self, host: Option<&DeviceView>) -> Option<Vec<i32>> {
        if self.tab != RemoteTab::Files {
            return Some(self.permissions.wire());
        }
        let host = host?;
        if host.revoked
            || !host
                .device
                .capabilities
                .iter()
                .any(|value| value == nestlink_protocol::files::FILE_SESSION_CAPABILITY)
        {
            return None;
        }
        let [read, write] = self.file_directions;
        let permissions = PermissionSet {
            file_read: read,
            file_write: write,
            ..PermissionSet::default()
        }
        .wire();
        (!permissions.is_empty()).then_some(permissions)
    }

    pub(super) fn relay_node_id(&self) -> Option<String> {
        let node = self.relay_node.trim();
        (!node.is_empty()).then(|| node.to_owned())
    }

    pub(super) fn relay_selection_valid(&self, relay_allowed: bool) -> bool {
        self.relay_node_id()
            .as_ref()
            .is_none_or(|id| relay_allowed && nestlink_protocol::valid_id(id))
    }

    fn reconcile_one_time_password_context(&mut self, snapshot: &Snapshot) {
        let password_context = one_time_password_context(snapshot, self.selected.as_deref());
        if self.one_time_password_context != password_context {
            self.one_time_password = Zeroizing::default();
            self.one_time_password_context = password_context;
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct OneTimePasswordContext {
    request_id: String,
    request_nonce: String,
    policy_revision: u64,
    connection_generation: u64,
    password_revision: u64,
}
impl OneTimePasswordContext {
    fn matches_request(&self, request: &RemoteView) -> bool {
        self.request_id == request.id
            && self.request_nonce == request.nonce
            && self.policy_revision == request.policy_revision
            && self.connection_generation == request.connection_generation
    }
}
struct ApprovalDraft {
    id: String,
    nonce: String,
    policy_revision: u64,
    permissions: PermissionSet,
    paths: Vec<i32>,
}
impl DesktopApp {
    pub(super) fn load_remote_permissions(&mut self) {
        if self.remote.permission_device != self.remote.host_device_id {
            self.remote
                .permission_device
                .clone_from(&self.remote.host_device_id);
            self.remote.permissions = self
                .remote
                .host_device_id
                .as_ref()
                .and_then(|id| {
                    self.workspace
                        .preferences
                        .remote_permissions
                        .get(id)
                        .copied()
                })
                .filter(|stored| stored.view)
                .unwrap_or(PermissionSet::DESKTOP);
        }
    }

    pub(super) fn remember_remote_permissions(&mut self, device_id: String) {
        if self.remote.tab == RemoteTab::Files || !nestlink_protocol::valid_id(&device_id) {
            return;
        }
        let permissions = self.remote.permissions;
        let remembered = &mut self.workspace.preferences.remote_permissions;
        if remembered.get(&device_id) == Some(&permissions) {
            return;
        }
        if !remembered.contains_key(&device_id) && remembered.len() >= 256 {
            remembered.pop_first();
        }
        remembered.insert(device_id, permissions);
        self.save_appearance();
    }

    pub(crate) fn advance_local_enrollment(&mut self, snapshot: &Snapshot) {
        if !self.connected
            || self.exiting
            || snapshot.authentication != nestlink_app_core::Authentication::SignedIn
            || self.registration_generation == Some(snapshot.generation)
        {
            return;
        }
        let Some(local) = &snapshot.installation else {
            return;
        };
        if snapshot.devices.error.is_some() || snapshot.devices.loading.is_some() {
            return;
        }
        let Some(devices) = &snapshot.devices.data else {
            self.load(snapshot, Page::Devices);
            return;
        };
        // A revoked identity must not silently re-enroll or create a new key.
        self.registration_generation = Some(snapshot.generation);
        if !local_enrollment_missing(snapshot, Some(devices), local.device_id.as_str()) {
            return;
        }
        self.action(
            snapshot,
            Action::EnrollLocalDevice {
                name: local_computer_name(),
                platform: super::management::local_platform().into(),
                capabilities: super::management::local_capabilities(),
                path_mode: "direct_preferred".into(),
            },
        );
    }

    fn remote_device_picker(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let local_id = snapshot
            .installation
            .as_ref()
            .map(|local| local.device_id.as_str());
        let devices = snapshot
            .devices
            .data
            .as_deref()
            .filter(|_| snapshot.devices.error.is_none())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let local = devices
            .iter()
            .find(|device| Some(device.device.id.as_str()) == local_id && !device.revoked);
        let mut hosts: Vec<_> = devices
            .iter()
            .filter(|view| is_eligible_host(view, local_id))
            .collect();
        hosts.sort_by_key(|view| !view.online);
        let query = self.remote.search.trim().to_lowercase();
        let target = hosts
            .iter()
            .copied()
            .find(|view| view.device.id.eq_ignore_ascii_case(&query))
            .or_else(|| {
                hosts
                    .iter()
                    .copied()
                    .find(|view| view.device.name.eq_ignore_ascii_case(&query))
            })
            .or_else(|| {
                let mut matches = hosts.iter().copied().filter(|view| {
                    !query.is_empty() && view.device.name.to_lowercase().contains(&query)
                });
                let only = matches.next()?;
                matches.next().is_none().then_some(only)
            });
        let mut picked = None;
        let mut change_host_settings = false;
        egui::ScrollArea::vertical()
            .id_salt("remote-home")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let width = (ui.available_width() - 16.) / 2.;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.;
                    widgets::fixed_region(ui, "this-pc-card", egui::vec2(width, 218.), |ui| {
                        let rect = ui.max_rect();
                        crate::reference_art::gradient(
                            ui.painter(),
                            rect,
                            14.,
                            theme::color("#6A4BD6"),
                            theme::color("#3B2A96"),
                        );
                        egui::Frame::new().inner_margin(18).show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 7.;
                            ui.spacing_mut().interact_size.y = 24.;
                            ui.visuals_mut().override_text_color = Some(egui::Color32::WHITE);
                            ui.horizontal(|ui| {
                                let (icon, _) = ui.allocate_exact_size(
                                    egui::vec2(20., 20.),
                                    egui::Sense::hover(),
                                );
                                icons::paint(
                                    ui,
                                    Icon::Monitor,
                                    icon.center(),
                                    16.,
                                    egui::Color32::WHITE,
                                );
                                ui.label(
                                    egui::RichText::new(self.t("这台电脑", "This PC"))
                                        .strong()
                                        .color(egui::Color32::WHITE),
                                );
                                if let Some(local) = local {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let state = if local.online {
                                                self.t("在线", "Online")
                                            } else {
                                                self.t("离线", "Offline")
                                            };
                                            let badge = egui::Frame::new()
                                                .fill(egui::Color32::from_white_alpha(36))
                                                .corner_radius(12.)
                                                .inner_margin(egui::Margin::symmetric(10, 4));
                                            badge.show(ui, |ui| {
                                                ui.small(state);
                                            });
                                        },
                                    );
                                }
                            });
                            let name = local
                                .map(|view| view.device.name.clone())
                                .unwrap_or_else(local_computer_name);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&name).font(theme::heading_font(23.)),
                                )
                                .truncate(),
                            )
                            .on_hover_text(name);
                            ui.small(self.t("设备识别码", "Device ID"));
                            if let Some(id) = local_id {
                                ui.horizontal(|ui| {
                                    let id_width = (ui.available_width() - 86.).max(64.);
                                    ui.add_sized(
                                        [id_width, 24.],
                                        egui::Label::new(egui::RichText::new(id).monospace())
                                            .truncate(),
                                    )
                                    .on_hover_text(id);
                                    if ui
                                        .add(
                                            egui::Button::new(self.t("复制 ID", "Copy ID"))
                                                .frame(false),
                                        )
                                        .clicked()
                                    {
                                        ui.ctx().copy_text(id.to_owned());
                                    }
                                });
                            }
                            ui.add_space(9.);
                            ui.separator();
                            ui.horizontal(|ui| {
                                if local.is_none()
                                    && snapshot.devices.loading.is_none()
                                    && ui
                                        .add(
                                            egui::Button::new(self.t("重新登记", "Enroll"))
                                                .frame(false),
                                        )
                                        .clicked()
                                {
                                    self.action(
                                        snapshot,
                                        Action::EnrollLocalDevice {
                                            name: local_computer_name(),
                                            platform: super::management::local_platform().into(),
                                            capabilities: super::management::local_capabilities(),
                                            path_mode: "direct_preferred".into(),
                                        },
                                    );
                                }
                                change_host_settings = ui
                                    .add(
                                        egui::Button::new(self.t("本机访问", "Host access"))
                                            .frame(false),
                                    )
                                    .clicked();
                            });
                        });
                    });
                    widgets::fixed_region(ui, "connect-card", egui::vec2(width, 218.), |ui| {
                        let rect = ui.max_rect();
                        let painter = ui.painter();
                        painter.rect_filled(rect, 14., ui.visuals().window_fill);
                        painter.rect_stroke(
                            rect,
                            14.,
                            ui.visuals().window_stroke,
                            egui::StrokeKind::Inside,
                        );
                        egui::Frame::new().inner_margin(18).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 8.;
                            ui.label(
                                egui::RichText::new(self.t("远程控制设备", "Control a device"))
                                    .font(theme::heading_font(19.)),
                            );
                            let hint = self.t("输入设备识别码或名称", "Enter a device ID or name");
                            let search = ui
                                .horizontal(|ui| {
                                    let has_query = !self.remote.search.is_empty();
                                    let width =
                                        ui.available_width() - if has_query { 44. } else { 0. };
                                    let search = ui.add_sized(
                                        [width.max(110.), 39.],
                                        egui::TextEdit::singleline(&mut self.remote.search)
                                            .margin(egui::Margin {
                                                left: 34,
                                                right: 10,
                                                top: 8,
                                                bottom: 8,
                                            })
                                            .hint_text(hint)
                                            .char_limit(128),
                                    );
                                    if has_query
                                        && icons::tool_button(
                                            ui,
                                            Icon::Close,
                                            self.t("清除搜索", "Clear search"),
                                        )
                                        .clicked()
                                    {
                                        self.remote.search.clear();
                                        search.request_focus();
                                    }
                                    search
                                })
                                .inner;
                            icons::paint(
                                ui,
                                Icon::Search,
                                search.rect.left_center() + egui::vec2(17., 0.),
                                16.,
                                ui.visuals().weak_text_color(),
                            );
                            if ui.ctx().memory(|memory| memory.top_modal_layer().is_none())
                                && ui.input_mut(|input| {
                                    input.consume_key(egui::Modifiers::CTRL, egui::Key::F)
                                })
                            {
                                search.request_focus();
                            }
                            let enter = search.lost_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter));
                            ui.horizontal_wrapped(|ui| {
                                for (tab, zh, en) in [
                                    (RemoteTab::Devices, "远程桌面", "Desktop"),
                                    (RemoteTab::Files, "文件传输", "File transfer"),
                                ] {
                                    if widgets::tab(ui, self.remote.tab == tab, self.t(zh, en))
                                        .clicked()
                                    {
                                        self.remote.tab = tab;
                                        self.remote.inspector_tab = 0;
                                    }
                                }
                            });
                            if (widgets::primary_button(
                                ui,
                                self.t("连接", "Connect"),
                                target.is_some(),
                            )
                            .clicked()
                                || enter)
                                && let Some(host) = target
                            {
                                picked = Some(host.device.id.clone());
                            }
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(self.t(
                                        "按设备名称或识别码搜索",
                                        "Search by device name or ID",
                                    ))
                                    .small()
                                    .weak(),
                                )
                                .truncate(),
                            );
                        });
                    });
                });
                ui.add_space(16.);
                let online = hosts.iter().filter(|device| device.online).count();
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(self.t("我的设备", "My devices"))
                            .font(theme::heading_font(18.)),
                    );
                    for (index, label) in [
                        self.t("全部", "All").to_owned(),
                        format!("{} {online}", self.t("在线", "Online")),
                        format!("{} {}", self.t("离线", "Offline"), hosts.len() - online),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if ui
                            .selectable_label(self.remote.device_filter == index, label)
                            .clicked()
                        {
                            self.remote.device_filter = index;
                        }
                    }
                    let view = if self.remote.device_list {
                        self.t("卡片", "Cards")
                    } else {
                        self.t("列表", "List")
                    };
                    if ui.button(view).clicked() {
                        self.remote.device_list = !self.remote.device_list;
                    }
                    if ui
                        .add_enabled(
                            snapshot.devices.loading.is_none(),
                            egui::Button::new(self.t("刷新", "Refresh")),
                        )
                        .clicked()
                    {
                        self.load(snapshot, Page::Devices);
                    }
                });
                if let Some(error) = &snapshot.devices.error {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        widgets::failure(error, self.english),
                    );
                }
                hosts.retain(|view| {
                    (self.remote.device_filter == 0
                        || view.online == (self.remote.device_filter == 1))
                        && (query.is_empty()
                            || view.device.name.to_lowercase().contains(&query)
                            || view.device.id.to_lowercase().contains(&query))
                });
                if hosts.is_empty() && !query.is_empty() {
                    ui.small(self.t("没有匹配的设备", "No matching devices"));
                }
                let width = ui.available_width();
                let columns = if self.remote.device_list {
                    1
                } else if width >= 880. {
                    4
                } else if width >= 640. {
                    3
                } else {
                    2
                };
                let card_width = (width - 12. * (columns - 1) as f32) / columns as f32;
                let preview = if self.remote.device_list {
                    0.
                } else {
                    (card_width * 0.56).clamp(70., 155.)
                };
                let slots = hosts.len() + 1;
                for row in (0..slots).step_by(columns) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.;
                        for index in row..(row + columns).min(slots) {
                            let (rect, response) = ui.allocate_exact_size(
                                egui::vec2(card_width, preview + 66.),
                                egui::Sense::click(),
                            );
                            let stroke = if response.hovered() || response.has_focus() {
                                egui::Stroke::new(1.5, ui.visuals().hyperlink_color)
                            } else {
                                ui.visuals().window_stroke
                            };
                            let painter = ui.painter();
                            painter.rect_filled(rect, 14., ui.visuals().window_fill);
                            painter.rect_stroke(rect, 14., stroke, egui::StrokeKind::Inside);
                            if let Some(host) = hosts.get(index) {
                                let name = &host.device.name;
                                let status = self.device_presence(host);
                                response.widget_info(|| {
                                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, name)
                                });
                                let response = response.on_hover_text(format!(
                                    "{}\n{}\n{}",
                                    name, status, host.device.id
                                ));
                                if preview > 0. {
                                    let image = egui::Rect::from_min_size(
                                        rect.min + egui::vec2(6., 6.),
                                        egui::vec2(card_width - 12., preview),
                                    );
                                    let palette = host.device.id.bytes().map(usize::from).sum();
                                    crate::reference_art::screen(
                                        painter,
                                        image,
                                        palette,
                                        host.online,
                                    );
                                    icons::paint(
                                        ui,
                                        Icon::Monitor,
                                        image.center(),
                                        26.,
                                        egui::Color32::WHITE,
                                    );
                                }
                                let text =
                                    painter.with_clip_rect(rect.shrink2(egui::vec2(12., 1.)));
                                text.text(
                                    rect.left_bottom() + egui::vec2(12., -39.),
                                    egui::Align2::LEFT_CENTER,
                                    name,
                                    theme::heading_font(15.),
                                    ui.visuals().text_color(),
                                );
                                let position = rect.left_bottom() + egui::vec2(15., -19.);
                                text.circle_filled(
                                    position,
                                    3.,
                                    self.presence_color(ui, host.online),
                                );
                                text.text(
                                    position + egui::vec2(9., 0.),
                                    egui::Align2::LEFT_CENTER,
                                    format!("{status} · {}", host.device.platform),
                                    egui::FontId::proportional(11.),
                                    ui.visuals().weak_text_color(),
                                );
                                if response.clicked() {
                                    picked = Some(host.device.id.clone());
                                }
                            } else {
                                let add = self.t("＋ 添加设备", "＋ Add device");
                                response.widget_info(|| {
                                    egui::WidgetInfo::labeled(egui::WidgetType::Link, true, add)
                                });
                                painter.text(
                                    rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    add,
                                    theme::heading_font(15.),
                                    ui.visuals().hyperlink_color,
                                );
                                if response
                                    .on_hover_text(self.t(
                                        "在另一台电脑安装 NestLink 并登录",
                                        "Install NestLink and sign in on another computer",
                                    ))
                                    .clicked()
                                {
                                    ui.ctx().open_url(egui::OpenUrl::new_tab(
                                        "https://github.com/ZHanry/NestLink/releases",
                                    ));
                                }
                            }
                        }
                    });
                }
            });
        if change_host_settings {
            self.remote.tab = RemoteTab::Host;
        }
        if let Some(id) = picked {
            self.review_remote_device(id);
        }
        let connecting = self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy());
        if self.remote.device_review && self.remote.host_device_id.is_some() && !connecting {
            let ctx = ui.ctx().clone();
            let modal = egui::Modal::new(egui::Id::new("device-review")).show(&ctx, |ui| {
                let title = self.t("连接选项", "Connection options");
                let close = ui
                    .horizontal(|ui| {
                        ui.label(egui::RichText::new(title).font(theme::heading_font(18.)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            icons::tool_button(ui, Icon::Close, self.t("关闭", "Close")).clicked()
                        })
                        .inner
                    })
                    .inner;
                let bounds = ctx.content_rect().size() - egui::vec2(96., 110.);
                widgets::fixed_region(
                    ui,
                    "connection-review",
                    bounds.min(egui::vec2(630., 510.)),
                    |ui| {
                        self.remote_connection_options(ui, snapshot, local.is_some());
                    },
                );
                close
            });
            if modal.inner
                || modal.should_close()
                || self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy())
            {
                self.remote.device_review = false;
            }
        }
    }

    fn remote_connection_options(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
        enrolled: bool,
    ) {
        self.load_remote_permissions();
        let selected = snapshot
            .devices
            .data
            .as_deref()
            .filter(|_| snapshot.devices.error.is_none())
            .into_iter()
            .flatten()
            .find(|view| self.remote.host_device_id.as_deref() == Some(view.device.id.as_str()));
        let session = snapshot.native_session.data.as_deref().filter(|session| {
            snapshot
                .requests
                .data
                .as_deref()
                .into_iter()
                .flatten()
                .chain(snapshot.selected_request.data.as_deref())
                .any(|request| {
                    request.id == session.request_id
                        && request.connection_generation == session.connection_generation
                        && Some(request.controller_device_id.as_str())
                            == snapshot
                                .installation
                                .as_ref()
                                .map(|local| local.device_id.as_str())
                        && Some(request.host_device_id.as_str())
                            == self.remote.host_device_id.as_deref()
                })
        });
        let live = snapshot
            .native_session
            .data
            .as_ref()
            .is_some_and(|session| {
                matches!(
                    session.status,
                    NativeSessionStatus::Establishing
                        | NativeSessionStatus::Connected
                        | NativeSessionStatus::Stopping
                )
            });
        let ready = enrolled
            && selected.is_some()
            && self.remote.request_permissions(selected).is_some()
            && !live
            && !self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy())
            && snapshot.devices.loading.is_none()
            && snapshot.devices.error.is_none();
        let target = session
            .filter(|session| {
                !session.host_view_authorized
                    && matches!(
                        session.status,
                        NativeSessionStatus::Establishing | NativeSessionStatus::Connected
                    )
            })
            .map(|session| crate::RemoteViewportTarget {
                request_id: session.request_id.clone(),
                connection_generation: session.connection_generation,
            });
        let spacious =
            ui.ctx().content_rect().width() >= 1000. && ui.ctx().content_rect().height() >= 700.;
        let approval = if selected.is_some_and(|view| !view.online) {
            self.t(
                "设备似乎离线，仍要尝试连接吗？",
                "Device appears offline. Try connecting anyway?",
            )
        } else if self.remote.trusted {
            self.t("使用已有受信授权", "Use existing device trust")
        } else {
            self.t("由对方批准本次请求", "Host approval required")
        };
        egui::Frame::new()
            .inner_margin(if spacious { 26 } else { 14 })
            .show(ui, |ui| {
                if !spacious {
                    egui::Panel::bottom("remote-connection-actions")
                        .exact_size(56.)
                        .resizable(false)
                        .show_separator_line(true)
                        .frame(egui::Frame::new().fill(ui.visuals().window_fill).inner_margin(egui::Margin {
                            top: 7, ..egui::Margin::ZERO
                        }))
                        .show_inside(ui, |ui| {
                            ui.horizontal(|ui| {
                                let hint_width = (ui.available_width() - 156.).max(0.);
                                widgets::fixed_region(ui, "remote-approval-footer", egui::vec2(hint_width, 42.), |ui| {
                                    if hint_width > 130. && target.is_none() {
                                        ui.add(egui::Label::new(approval).truncate()).on_hover_text(approval);
                                    }
                                });
                                ui.allocate_ui_with_layout(
                                    egui::vec2(140., 42.),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| self.remote_connection_action(ui, snapshot, target.as_ref(), ready),
                                );
                            });
                        });
                }
                egui::Panel::top("remote-device-heading")
                    .exact_size(if spacious { 118. } else { 58. })
                    .resizable(false)
                    .show_separator_line(false)
                    .frame(egui::Frame::new())
                    .show_inside(ui, |ui| {
                        let state = session.map(|session| session.status);
                        let presence = selected.map(|view| self.device_presence(view));
                        let status = match state {
                            Some(NativeSessionStatus::Connected) => {
                                match session.and_then(|session| session.path) {
                                    Some(1) => self.t("已连接 · 直连", "Connected · Direct"),
                                    Some(2) => self.t("已连接 · 中继", "Connected · Relay"),
                                    _ => self.t("已连接 · 路径待确认", "Connected · Checking path"),
                                }
                            }
                            Some(NativeSessionStatus::Establishing) => {
                                if session.is_some_and(|session| session.is_recovering()) {
                                    self.t("正在恢复连接", "Recovering connection")
                                } else {
                                    self.t("正在建立连接", "Establishing connection")
                                }
                            }
                            Some(NativeSessionStatus::Stopping) => {
                                self.t("正在断开连接", "Disconnecting")
                            }
                            Some(NativeSessionStatus::Failed) => self.t(
                                "连接失败，查看会话记录",
                                "Connection failed; see session details",
                            ),
                            _ => presence.as_deref().unwrap_or(self.t("等待选择设备", "Awaiting a device")),
                        };
                        let status_color = match state {
                            Some(NativeSessionStatus::Connected) => theme::color(if self.dark {
                                &self.tokens.state.success.dark
                            } else {
                                &self.tokens.state.success.light
                            }),
                            Some(NativeSessionStatus::Establishing | NativeSessionStatus::Stopping) => ui.visuals().warn_fg_color,
                            Some(NativeSessionStatus::Failed) => ui.visuals().error_fg_color,
                            _ => self.presence_color(ui, selected.is_some_and(|view| view.online)),
                        };
                        ui.spacing_mut().item_spacing.y = 3.;
                        ui.horizontal_top(|ui| {
                            let header_icon = if self.remote.tab == RemoteTab::Files { Icon::Files } else { Icon::Monitor };
                            icons::badge(ui, header_icon, if spacious { 52. } else { 38. });
                            let identity = |ui: &mut egui::Ui| {
                                ui.spacing_mut().interact_size.y = 16.;
                                let name = selected.map(|view| view.device.name.as_str())
                                    .unwrap_or(self.t("选择一台电脑", "Select a computer"));
                                ui.add(egui::Label::new(egui::RichText::new(name).font(theme::heading_font(20.))).truncate())
                                    .on_hover_text(name);
                                if spacious {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.;
                                        ui.add(egui::Label::new(egui::RichText::new(status).small().color(status_color)).truncate())
                                            .on_hover_text(status);
                                        if let Some(view) = selected && ui.available_width() > 45. {
                                            ui.small("·");
                                            ui.add(egui::Label::new(egui::RichText::new(&view.device.platform).small().weak()).truncate())
                                                .on_hover_text(&view.device.platform);
                                        }
                                    });
                                } else {
                                    let detail = selected.map_or_else(|| status.to_owned(), |view|
                                        format!("{} · {status}", view.device.platform));
                                    ui.add(egui::Label::new(egui::RichText::new(&detail).small().color(status_color)).truncate())
                                        .on_hover_text(detail);
                                }
                            };
                            if spacious {
                                let action_width = 152.;
                                let width = (ui.available_width() - action_width - ui.spacing().item_spacing.x).max(0.);
                                widgets::fixed_region(ui, "selected-device-name", egui::vec2(width, 62.), identity);
                                widgets::fixed_region(ui, "selected-device-action", egui::vec2(action_width, 62.), |ui| {
                                    self.remote_connection_action(ui, snapshot, target.as_ref(), ready);
                                    if target.is_none() {
                                        ui.add(egui::Label::new(egui::RichText::new(approval).small().weak()).truncate()).on_hover_text(approval);
                                    }
                                });
                            } else {
                                ui.vertical(identity);
                            }
                        });
                        if spacious {
                            ui.horizontal(|ui| {
                                let tabs: &[(usize, &str, &str)] = if self.remote.tab == RemoteTab::Files {
                                    &[(0, "文件访问", "File access"), (1, "设备信息", "Device details")]
                                } else {
                                    &[(0, "远程连接", "Connection"), (1, "设备信息", "Device details"), (2, "访问权限", "Access permissions")]
                                };
                                let current = if self.remote.inspector_tab < tabs.len() { self.remote.inspector_tab } else { 0 };
                                for &(index, zh, en) in tabs {
                                    if widgets::tab(ui, current == index, self.t(zh, en)).clicked() { self.remote.inspector_tab = index; }
                                }
                            });
                        }
                        ui.separator();
                    });
                egui::ScrollArea::vertical()
                    .id_salt("remote-connection-options")
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(if spacious {
                        egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded
                    } else {
                        egui::scroll_area::ScrollBarVisibility::AlwaysVisible
                    })
                    .show(ui, |ui| {
                        if !spacious {
                            ui.spacing_mut().item_spacing.y = 4.;
                        }
                        if spacious && self.remote.inspector_tab == 1 {
                            if let Some(view) = selected {
                                ui.strong(self.t("设备信息", "Device details"));
                                ui.label(&view.device.name);
                                ui.small(self.t("设备标识", "Device ID"));
                                ui.monospace(&view.device.id);
                                ui.small(self.t("平台", "Platform"));
                                ui.label(&view.device.platform);
                                ui.small(self.device_presence(view));
                            } else { ui.label(self.t("从左侧设备列表选择一台电脑。", "Choose a computer from the list.")); }
                            return;
                        }
                        if self.remote.tab == RemoteTab::Files {
                            ui.strong(self.t("传输方向", "Transfer directions"));
                            let supported = selected.is_some_and(|host| host.device.capabilities.iter().any(|value| value == nestlink_protocol::files::FILE_SESSION_CAPABILITY));
                            ui.label(if !supported && selected.is_some() {
                                self.t("请先升级主机以启用独立文件会话。", "Update this host to enable independent file sessions.")
                            } else {
                                self.t("选择上传或下载，无需共享屏幕。", "Select upload or download access without sharing the screen.")
                            });
                            let download = self.t("下载文件", "Download files");
                            let upload = self.t("上传文件", "Upload files");
                            ui.add_enabled_ui(supported, |ui| {
                                for (index, icon, label) in [
                                    (0, Icon::Files, download),
                                    (1, Icon::Share, upload),
                                ] {
                                    let requested = &mut self.remote.file_directions[index];
                                    if widgets::capability_option(ui, icon, label, *requested).clicked() {
                                        *requested = !*requested;
                                    }
                                }
                            });
                        } else if spacious && self.remote.inspector_tab == 0 {
                            ui.label(egui::RichText::new(self.t("会话权限", "Session access")).font(theme::heading_font(17.)));
                            ui.columns(2, |columns| {
                                if widgets::capability_option(&mut columns[0], Icon::Monitor, if self.english { "View only" } else { "仅查看" }, self.remote.permissions == PermissionSet::VIEW_ONLY).clicked() {
                                    self.remote.permissions = PermissionSet::VIEW_ONLY;
                                }
                                if widgets::capability_option(&mut columns[1], Icon::Keyboard, if self.english { "Control" } else { "控制键鼠" }, self.remote.permissions.input).clicked() {
                                    self.remote.permissions.input = !self.remote.permissions.input;
                                }
                                if widgets::capability_option(&mut columns[0], Icon::Audio, if self.english { "System audio" } else { "系统声音" }, self.remote.permissions.audio).clicked() {
                                    self.remote.permissions.audio = !self.remote.permissions.audio;
                                }
                                if widgets::capability_option(&mut columns[1], Icon::Clipboard, if self.english { "Clipboard sync" } else { "剪贴板同步" }, self.remote.permissions.clipboard_read || self.remote.permissions.clipboard_write).clicked() {
                                    self.remote.inspector_tab = 2;
                                }
                            });
                            ui.add_space(6.);
                        } else {
                        ui.small(self.t("本次连接的权限", "Permissions for this connection"));
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(
                                    self.remote.permissions == PermissionSet::VIEW_ONLY,
                                    self.t("仅查看", "View only"),
                                )
                                .clicked()
                            {
                                self.remote.permissions = PermissionSet::VIEW_ONLY;
                            }
                            if ui
                                .selectable_label(
                                    self.remote.permissions.input,
                                    self.t("控制键鼠", "Control"),
                                )
                                .clicked()
                            {
                                self.remote.permissions.input = true;
                            }
                        });
                        ui.checkbox(
                            &mut self.remote.permissions.audio,
                            if self.english {
                                "System audio"
                            } else {
                                "系统声音"
                            },
                        );
                        let label = self.t("文件与剪贴板", "Files and clipboard");
                        let permissions = self.remote.permissions;
                        let count = [permissions.file_read, permissions.file_write, permissions.clipboard_read, permissions.clipboard_write].into_iter().filter(|enabled| *enabled).count();
                        let directions = |ui: &mut egui::Ui| {
                            ui.set_min_width(ui.available_width());
                            ui.columns(2, |columns| {
                                for (column, choices) in [(0, [Permission::FileRead, Permission::FileWrite]), (1, [Permission::ClipboardRead, Permission::ClipboardWrite])] {
                                    for permission in choices {
                                        if let Some(enabled) = self.remote.permissions.enabled_mut(permission) {
                                            columns[column].checkbox(enabled, widgets::permissions(&[permission as i32], self.english));
                                        }
                                    }
                                }
                            });
                        };
                        if spacious {
                            ui.strong(label);
                            ui.vertical(directions);
                        } else {
                            let summary = if count == 0 { label.to_owned() } else { format!("{label} ({count})") };
                            egui::CollapsingHeader::new(summary).id_salt("compact-transfer-permissions").show(ui, directions);
                        }
                        }
                        egui::CollapsingHeader::new(self.t("连接选项", "Connection options")).show(
                            ui,
                            |ui| {
                                ui.checkbox(
                                    &mut self.remote.trusted,
                                    if self.english {
                                        "Use existing device trust"
                                    } else {
                                        "使用已有受信授权"
                                    },
                                );
                                if !self.remote.trusted {
                                    ui.small(self.t(
                                        "由被控电脑批准本次访问。",
                                        "The host approves this request.",
                                    ));
                                }
                                ui.label(self.t("连接方式", "Connection route"));
                                egui::ComboBox::from_id_salt("request-path")
                                    .width(ui.available_width())
                                    .selected_text(path_label(&self.remote.path, self.english))
                                    .show_ui(ui, |ui| {
                                        for path in
                                            ["direct_preferred", "direct_only", "relay_only"]
                                        {
                                            ui.selectable_value(
                                                &mut self.remote.path,
                                                path.into(),
                                                path_label(path, self.english),
                                            );
                                        }
                                    });
                                ui.label(self.t("指定中继节点（可选）", "Selected relay node (optional)"));
                                let relay_hint = self.t("留空自动选择；填写节点 UUID", "Blank selects automatically; enter a node UUID");
                                ui.add(egui::TextEdit::singleline(&mut self.remote.relay_node).char_limit(36).hint_text(relay_hint));
                                ui.small(self.t(
                                    "指定节点只用于本次会话及其恢复。节点不可用或未获授权时连接失败；不会改用其他中继。允许直连时仍可直连。",
                                    "The selected node applies to this session and its recovery. An unavailable or unauthorized node fails the connection; another relay is not substituted. Direct connections remain allowed when authorized.",
                                ));
                                if !self.remote.relay_selection_valid(self.remote.path != "direct_only") {
                                    ui.colored_label(ui.visuals().error_fg_color, self.t(
                                        "请输入规范的中继节点 UUID；仅直连不能指定中继。",
                                        "Enter a canonical relay node UUID. Direct-only connections cannot select a relay.",
                                    ));
                                }
                            },
                        );
                        if let Some(session) = session.filter(|session| {
                            matches!(
                                session.status,
                                NativeSessionStatus::Establishing | NativeSessionStatus::Connected
                            )
                        }) && ui.button(self.t("断开连接", "Disconnect")).clicked()
                        {
                            self.action(
                                snapshot,
                                Action::StopNativeSession {
                                    request_id: session.request_id.clone(),
                                    connection_generation: session.connection_generation,
                                },
                            );
                        }
                    });
            });
    }

    fn presence_color(&self, ui: &egui::Ui, online: bool) -> egui::Color32 {
        if online {
            theme::color(if self.dark {
                &self.tokens.state.success.dark
            } else {
                &self.tokens.state.success.light
            })
        } else {
            ui.visuals().weak_text_color()
        }
    }

    fn device_presence(&self, device: &DeviceView) -> String {
        if device.online {
            return self.t("在线", "Online").into();
        }
        let Some(last_seen) = device.last_seen_unix_ms else {
            return self.t("离线", "Offline").into();
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        let minutes = now.saturating_sub(last_seen) / 60_000;
        let (time, zh, en) = match minutes {
            0 => return self.t("离线 · 刚刚在线", "Offline · seen just now").into(),
            1..60 => (minutes, "分钟", "min"),
            60..1440 => (minutes / 60, "小时", "h"),
            _ => (minutes / 1440, "天", "d"),
        };
        if self.english {
            format!("Offline · seen {time} {en} ago")
        } else {
            format!("离线 · {time} {zh}前在线")
        }
    }

    fn remote_connection_action(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
        target: Option<&crate::RemoteViewportTarget>,
        ready: bool,
    ) {
        #[cfg(test)]
        {
            self.remote.entry_clip = Some(ui.clip_rect());
        }
        if let Some(target) = target {
            let available = self.remote_window_cleanup.is_none();
            let label = self.t("显示远控窗口", "Show remote window");
            if widgets::primary_button(ui, label, available).clicked() {
                self.open_remote_viewport(snapshot, target.clone());
            }
        } else {
            let label = if self.remote.tab == RemoteTab::Files {
                self.t("请求文件传输", "Request files")
            } else {
                self.t("发起连接", "Request connection")
            };
            if widgets::primary_button(ui, label, ready).clicked() {
                self.connect_remote_device(snapshot);
            }
        }
    }

    pub(crate) fn reconcile_remote_password_context(&mut self, snapshot: &Snapshot) {
        self.remote.reconcile_one_time_password_context(snapshot);
    }

    pub(crate) fn show_remote_requests(&mut self) {
        self.remote.tab = RemoteTab::Sessions;
    }
    pub(crate) fn remote_requests_selected(&self) -> bool {
        self.remote.tab == RemoteTab::Sessions
    }
    pub(crate) fn show_remote_home(&mut self) {
        self.remote.tab = RemoteTab::Devices;
        self.remote.device_review = false;
    }
    pub(crate) fn review_remote_device(&mut self, id: String) {
        self.remote.host_device_id = Some(id);
        self.remote.inspector_tab = 0;
        self.remote.device_review = true;
    }
    pub(crate) fn remote_host_settings(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        self.remote_password_host_panel(ui, snapshot);
        if let Some(command) =
            self.privileged_panel
                .show(ui, snapshot, self.english, self.connected)
        {
            let submission = self.bridge.submit_tracked(snapshot.generation, command);
            self.privileged_panel.submitted(submission);
        }
    }
    pub(crate) fn remote_page(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        reconcile_host_selection(&mut self.remote, snapshot);
        ui.horizontal_wrapped(|ui| {
            if !matches!(self.remote.tab, RemoteTab::Devices | RemoteTab::Files)
                && ui.button(self.t("返回设备", "Back to devices")).clicked()
            {
                self.remote.tab = RemoteTab::Devices;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(self.t("本机被控", "Local sessions")).clicked() {
                    self.remote.browser_host_details = true;
                }
                let waiting = incoming_requests(snapshot).next();
                if ui
                    .add_enabled(
                        waiting.is_some(),
                        egui::Button::new(self.t("查看并批准", "Review request")),
                    )
                    .clicked()
                    && let Some(request) = waiting
                {
                    self.remote.selected = Some(request.id.clone());
                    self.remote.approval = None;
                    self.action(
                        snapshot,
                        Action::InspectRemote {
                            request_id: request.id.clone(),
                        },
                    );
                }
            });
        });
        if self.remote.browser_host_details {
            let mut open = true;
            let mut close_clicked = false;
            let window = crate::local_session_window::show(
                ui.ctx(),
                self.t("本机被控", "Local sessions"),
                &mut open,
                |ui| {
                    let content = crate::local_session_window::bounds(ui);
                    let sizing_pass = ui.is_sizing_pass();
                    crate::local_session_window::body(ui, |ui| {
                        self.browser_host_panel(ui, snapshot);
                        let local = snapshot
                            .installation
                            .as_ref()
                            .map(|local| local.device_id.as_str());
                        if snapshot
                            .native_session
                            .data
                            .as_ref()
                            .is_some_and(|session| {
                                session.host_view_authorized
                                    || snapshot
                                        .requests
                                        .data
                                        .as_deref()
                                        .into_iter()
                                        .flatten()
                                        .chain(snapshot.selected_request.data.as_deref())
                                        .any(|request| {
                                            request.id == session.request_id
                                                && request.connection_generation
                                                    == session.connection_generation
                                                && Some(request.host_device_id.as_str()) == local
                                        })
                            })
                        {
                            self.native_session_panel(ui, snapshot);
                        }
                    });
                    let (close, stop) = crate::local_session_window::footer(ui, |ui| {
                        let close = ui.put(
                            crate::local_session_window::action_rect(ui, true),
                            egui::Button::new(self.t("关闭", "Close"))
                                .min_size(egui::vec2(84., 40.)),
                        );
                        let stop = self.browser_host_stop_button(ui, snapshot);
                        (close, stop)
                    });
                    close_clicked = close.clicked();
                    self.layout_diagnostics.buttons(ui.ctx(), &close, &stop);
                    crate::layout_diagnostics::Geometry {
                        content,
                        close: close.rect,
                        stop: stop.rect,
                        sizing_pass,
                    }
                },
            );
            if let Some(window) = window
                && let Some(geometry) = window.inner
            {
                self.layout_diagnostics.record(
                    &self.directory,
                    ui.ctx(),
                    window.response.rect,
                    geometry,
                );
            }
            self.remote.browser_host_details = open && !close_clicked;
        }
        match self.remote.tab {
            RemoteTab::Devices => self.remote_device_picker(ui, snapshot),
            RemoteTab::Files => {
                if self
                    .file_panel
                    .session()
                    .is_some_and(|session| session.read || session.write)
                {
                    egui::ScrollArea::vertical()
                        .id_salt("remote-workspace-files")
                        .show(ui, |ui| {
                            self.session_files_panel(ui, snapshot);
                        });
                } else {
                    self.remote_device_picker(ui, snapshot);
                }
            }
            RemoteTab::Sessions => {
                egui::ScrollArea::vertical()
                    .id_salt("remote-session-records")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.native_session_panel(ui, snapshot);
                        self.remote_request_history(ui, snapshot);
                        self.transfer_panels(ui, snapshot);
                    });
            }
            RemoteTab::Host => {
                egui::ScrollArea::vertical().id_salt("remote-host-access").auto_shrink([false, false]).show(ui, |ui| {
                    ui.heading(self.t("访问这台电脑", "Access this computer"));
                    ui.label(self.t("远控请求由你首次批准。已授予的画面权限直接用于本次会话。", "Approve the initial remote request. The granted screen permission applies to that session."));
                    self.remote_password_host_panel(ui, snapshot);
                    if let Some(command) = self.privileged_panel.show(ui, snapshot, self.english, self.connected) {
                        let submission = self.bridge.submit_tracked(snapshot.generation, command);
                        self.privileged_panel.submitted(submission);
                    }
                });
            }
        }
    }

    fn remote_request_history(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.add_space(14.);
        ui.heading(self.t("连接请求", "Connection requests"));
        widgets::section(ui, &snapshot.requests, self.english);
        if let Some(requests) = &snapshot.requests.data {
            if requests.is_empty() {
                ui.label(self.t("暂时没有连接记录。连接设备后，在这里查看授权和会话详情。", "No connection records yet. Connect to a computer to view its authorization and session details here."));
            }
            for request in requests.iter().rev() {
                ui.push_id(&request.id, |ui| {
                    egui::Frame::new()
                        .fill(ui.visuals().window_fill)
                        .inner_margin(12)
                        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                        .corner_radius(6)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button(self.t("查看详情", "View details")).clicked()
                                        {
                                            if self.remote.selected.as_deref()
                                                != Some(request.id.as_str())
                                            {
                                                self.remote.one_time_password =
                                                    Zeroizing::default();
                                            }
                                            self.remote.selected = Some(request.id.clone());
                                            self.remote.approval = None;
                                            self.action(
                                                snapshot,
                                                Action::InspectRemote {
                                                    request_id: request.id.clone(),
                                                },
                                            );
                                        }
                                        let status = match request.status.as_str() {
                                            "pending" => self.t("等待批准", "Awaiting approval"),
                                            "approved" => self.t("访问已批准", "Access approved"),
                                            "denied" => self.t("访问已拒绝", "Access denied"),
                                            "revoked" => self.t("访问已撤销", "Access revoked"),
                                            _ => self.t("访问已结束", "Access ended"),
                                        };
                                        ui.label(status);
                                        let name = |id: &str| {
                                            snapshot
                                                .devices
                                                .data
                                                .as_deref()
                                                .into_iter()
                                                .flatten()
                                                .find(|device| device.device.id == id)
                                                .map(|device| device.device.name.clone())
                                                .unwrap_or_else(|| id.to_owned())
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(format!(
                                                    "{} → {}",
                                                    name(&request.controller_device_id),
                                                    name(&request.host_device_id)
                                                ))
                                                .strong(),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );
                            });
                            ui.small(widgets::permissions(&request.permissions, self.english));
                        });
                });
            }
        }
    }

    pub(crate) fn show_connection_task(&mut self, context: &egui::Context, snapshot: &Snapshot) {
        let busy = self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy());
        let requested = self.screen == crate::Screen::Remote
            && self.connected
            && !self.exiting
            && snapshot.authentication == nestlink_app_core::Authentication::SignedIn
            && snapshot
                .server
                .as_ref()
                .is_some_and(|server| server.verified_health.is_some())
            && (busy
                || snapshot
                    .selected_request
                    .data
                    .as_ref()
                    .is_some_and(|request| {
                        self.remote.selected.as_deref() == Some(request.id.as_str())
                    }));
        self.layout_diagnostics.request_task_requested(requested);
        if !requested {
            return;
        }
        let modal = crate::request_task_dialog::show(
            context,
            self.t("连接与授权", "Connection and approval"),
            |ui| {
                let content = crate::request_task_dialog::bounds(ui);
                let sizing_pass = ui.is_sizing_pass();
                crate::request_task_dialog::body(ui, |ui| {
                    self.connection_progress(ui, snapshot);
                    if let Some(request) = &snapshot.selected_request.data
                        && self.remote.selected.as_deref() == Some(request.id.as_str())
                    {
                        self.request_details(ui, snapshot, request);
                    }
                });
                let (cancel, close) = crate::request_task_dialog::footer(ui, |ui| {
                    crate::request_task_dialog::actions(
                        ui,
                        self.connection_can_cancel(),
                        !busy,
                        |ui, rect| {
                            icons::button_at(
                                ui,
                                rect,
                                Icon::Close,
                                self.t("取消连接", "Cancel connection"),
                            )
                        },
                        |ui, rect| {
                            ui.put(rect, egui::Button::new(self.t("关闭详情", "Close details")))
                        },
                    )
                });
                let geometry = crate::layout_diagnostics::Geometry {
                    content,
                    close: close.rect,
                    stop: cancel.rect,
                    sizing_pass,
                };
                (geometry, close, cancel)
            },
        );
        let (geometry, close, cancel) = modal.inner;
        let surface = crate::layout_diagnostics::Surface::RequestTask;
        self.layout_diagnostics
            .buttons_for(surface, context, &close, &cancel);
        self.layout_diagnostics.record_for(
            surface,
            &self.directory,
            context,
            modal.response.rect,
            geometry,
        );
        if cancel.clicked() {
            self.cancel_remote_connection(snapshot);
        }
        if cancel.clicked()
            || close.clicked()
            || (!busy
                && self.pending_confirmation.is_none()
                && modal.is_top_modal
                && !modal.any_popup_open
                && context.input(|i| i.key_pressed(egui::Key::Escape)))
        {
            self.remote.selected = None;
        }
    }

    pub(super) fn native_session_panel(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        widgets::section(ui, &snapshot.native_session, self.english);
        let Some(session) = snapshot.native_session.data.as_ref() else {
            return;
        };
        ui.add_space(8.);
        widgets::surface(ui).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(self.t("当前会话", "Current session")).strong());
                ui.label(match session.status {
                    NativeSessionStatus::Establishing if session.is_recovering() => {
                        self.t("正在恢复连接", "Recovering connection")
                    }
                    NativeSessionStatus::Establishing => self.t("正在建立", "Establishing"),
                    NativeSessionStatus::Connected => self.t("已连接", "Connected"),
                    NativeSessionStatus::Stopping => self.t("正在停止", "Stopping"),
                    NativeSessionStatus::Stopped => self.t("已停止", "Stopped"),
                    NativeSessionStatus::Failed => self.t("建立失败", "Failed"),
                });
            });
            if let Some(path) = session.path {
                ui.label(match path {
                    1 => self.t("直连", "Direct connection"),
                    2 => self.t("中继连接", "Relay connection"),
                    _ => self.t("未知路径", "Unknown path"),
                });
            }
            if session.status == NativeSessionStatus::Connected {
                self.native_path_quality_panel(ui, session);
            }
            egui::CollapsingHeader::new(self.t("连接诊断", "Connection diagnostics")).show(
                ui,
                |ui| {
                    ui.monospace(&session.request_id);
                    ui.label(format!(
                        "{} {} · {} {}",
                        self.t("连接代次", "Connection generation"),
                        session.connection_generation,
                        self.t("许可序号", "Permit sequence"),
                        session.lease_sequence
                    ));
                    if let Some(path) = session.path {
                        ui.label(if path == 1 {
                            self.t("直连", "Direct")
                        } else if path == 2 {
                            self.t("中继", "Relay")
                        } else {
                            self.t("未知路径", "Unknown path")
                        });
                    }
                    if let Some(quality) = &session.quality {
                        ui.label(format!(
                            "{}: {}",
                            self.t("候选网络代次", "Candidate network generation"),
                            quality.network_generation
                        ));
                        if let Some(binding) = &quality.original_binding {
                            ui.small(self.t(
                                "原始授权绑定摘要（SHA-256 / base64url）",
                                "Original admission binding digests (SHA-256 / base64url)",
                            ));
                            ui.monospace(format!(
                                "business: {}",
                                URL_SAFE_NO_PAD.encode(binding.business_grant_sha256)
                            ));
                            if let Some(id) = &binding.path_grant_id {
                                ui.label(format!("PathGrant: {id}"));
                            }
                            if let Some(group) = binding.transport_group {
                                ui.monospace(format!(
                                    "transport group: {}",
                                    URL_SAFE_NO_PAD.encode(group)
                                ));
                            }
                            if let Some(route) = binding.route_binding {
                                ui.monospace(format!("route: {}", URL_SAFE_NO_PAD.encode(route)));
                            }
                        }
                    }
                    if let Some(reason) = session.stop_reason {
                        ui.label(format!("{}: {reason:?}", self.t("停止原因", "Stop reason")));
                    }
                    if let Some(cleanup) = session.cleanup {
                        ui.label(format!(
                            "{}: {cleanup:?}",
                            self.t("清理结果", "Cleanup result")
                        ));
                    }
                    if let Some(effects) = session.stop_effects {
                        ui.small(format!(
                            "{}: channels={} · inputs={} · queues={} · allocations={}",
                            self.t("停止效果", "Stop effects"),
                            effects.cancel_channels,
                            effects.release_inputs,
                            effects.discard_queues,
                            effects.close_allocations
                        ));
                    }
                },
            );
            let file_request = native_session_request(snapshot, &session.request_id, session.connection_generation)
                .filter(|request| nestlink_protocol::files::file_session_permission(&request.permissions).is_some());
            if file_request.is_some() {
                ui.label(self.t("独立文件会话", "File transfer session"));
            } else {
                self.native_display_panel(ui, snapshot);
            }
            let file_host = file_request.is_some_and(|request| snapshot.installation.as_ref().is_some_and(|local| local.device_id == request.host_device_id));
            if !file_host && !session.host_view_authorized
                && matches!(
                    session.status,
                    NativeSessionStatus::Establishing | NativeSessionStatus::Connected
                )
                && ui
                    .add_enabled(
                        self.remote_window_cleanup.is_none(),
                        egui::Button::new(if file_request.is_some() { self.t("打开文件会话窗口", "Open file session window") } else { self.t("打开独立远控窗口", "Open remote control window") }),
                    )
                    .clicked()
            {
                self.open_remote_viewport(
                    snapshot,
                    crate::RemoteViewportTarget {
                        request_id: session.request_id.clone(),
                        connection_generation: session.connection_generation,
                    },
                );
            }
            match session.status {
                NativeSessionStatus::Establishing => {
                    if session.is_recovering() {
                        ui.small(self.t(
                            "旧会话已清理，正在原授权期限内重新证明。恢复后请重新确认显示器和控制。",
                            "The old session is cleaned up. Reproving within the original authorization; confirm the display and control again after recovery.",
                        ));
                        if ui.button(self.t("停止恢复", "Stop recovery")).clicked() {
                            self.action(snapshot, Action::StopNativeSession {
                                request_id: session.request_id.clone(),
                                connection_generation: session.connection_generation,
                            });
                        }
                    } else if let Some(operation) = snapshot.native_session.loading
                        && ui.button(self.t("取消连接", "Cancel connection")).clicked()
                    {
                        self.send(snapshot, Command::Cancel { operation });
                    }
                }
                NativeSessionStatus::Connected => {
                    let stop_label = if snapshot.native_offline.is_some() {
                        self.t("结束离线授权", "End offline authority")
                    } else {
                        self.t("停止会话", "Stop session")
                    };
                    if ui.button(stop_label).clicked() {
                        self.action(
                            snapshot,
                            Action::StopNativeSession {
                                request_id: session.request_id.clone(),
                                connection_generation: session.connection_generation,
                            },
                        );
                    }
                }
                NativeSessionStatus::Stopping
                | NativeSessionStatus::Stopped
                | NativeSessionStatus::Failed => {}
            }
        });
    }

    pub(crate) fn native_path_quality_panel(
        &self,
        ui: &mut egui::Ui,
        session: &nestlink_app_core::NativeSessionView,
    ) {
        let unknown = self.t("未知", "Unknown");
        let Some(quality) = session.quality.as_ref().filter(|quality| {
            quality
                .original_binding
                .as_ref()
                .is_none_or(|binding| binding.business_generation == session.connection_generation)
        }) else {
            ui.label(format!(
                "{}: {unknown} · RTT: {unknown}",
                self.t("承载质量", "Path quality")
            ));
            return;
        };
        let transport = match quality.transport {
            Transport::Quic if quality.bilateral_ice => "QUIC / ICE",
            Transport::Quic => "QUIC",
            Transport::Tls => "TLS / TCP",
            Transport::Wss => "WSS / TLS / TCP",
            Transport::WebRtc => "WebRTC",
        };
        let candidate = match quality.candidate_kind {
            CandidateKind::Lan => self.t("局域网候选", "LAN candidate"),
            CandidateKind::Ipv6 => self.t("IPv6 候选", "IPv6 candidate"),
            CandidateKind::Reflexive => self.t("NAT 反射候选", "Reflexive candidate"),
            CandidateKind::Relay => self.t("中继候选", "Relay candidate"),
        };
        ui.label(format!("{transport} · {candidate}"));
        let latency = |value: Option<u64>| {
            value.map_or_else(
                || unknown.to_owned(),
                |us| format!("{}.{:03} ms", us / 1_000, us % 1_000),
            )
        };
        ui.label(format!("RTT: {} · {}: {}", latency(quality.rtt_us),
            self.t("平滑 RTT 变化", "Smoothed RTT change"), latency(quality.smoothed_rtt_change_us)))
            .on_hover_text(self.t("相邻本地平滑 RTT 观测的绝对变化，不是单向抖动。未测或过期时显示未知。",
                "Absolute change between consecutive local smoothed RTT observations, not one-way jitter. Unmeasured or expired values are unknown."));
        let packets = quality.packet_window.map_or_else(
            || unknown.to_owned(),
            |window| {
                if self.english {
                    format!(
                        "{} sent · {} newly declared lost / {} ms",
                        window.sent_packets, window.newly_declared_lost_packets, window.duration_ms
                    )
                } else {
                    format!(
                        "发送 {} 包 · 新声明丢失 {} 包 / {} ms",
                        window.sent_packets, window.newly_declared_lost_packets, window.duration_ms
                    )
                }
            },
        );
        ui.label(format!("{}: {packets}", self.t("包计数窗口", "Packet counter window")))
            .on_hover_text(self.t("新声明丢失的包可能在更早的窗口发送，这两个计数不构成丢包概率。",
                "Newly declared losses may refer to packets sent in an earlier window; these counters do not define a loss probability."));
        let business_tx = quality.business_tx.map_or_else(
            || unknown.to_owned(),
            |window| {
                let rate = window
                    .bytes_per_second
                    .map_or_else(|| unknown.to_owned(), |rate| format!("{rate} B/s"));
                format!(
                    "{rate} · {} B / {} ms",
                    window.payload_bytes, window.duration_ms
                )
            },
        );
        ui.label(format!("{}: {business_tx}", self.t("本地业务发送", "Local business TX")))
            .on_hover_text(self.t("原承载接受的完整业务数据，不包含凭据、续租和重传；不代表送达速率或可用带宽。",
                "Complete business payload accepted by the original local transport, excluding proof, renewal and retransmission; not delivered rate or available capacity."));
        let capacity = quality
            .available_bytes_per_second
            .map_or_else(|| unknown.to_owned(), |rate| format!("{rate} B/s"));
        let cost = quality
            .cost
            .map_or_else(|| unknown.to_owned(), |cost| cost.to_string());
        ui.small(format!(
            "{}: {capacity} · {}: {cost}",
            self.t("可用带宽", "Available capacity"),
            self.t("费用", "Cost")
        ));
    }

    fn browser_host_panel(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let status = if let Some(error) = &snapshot.browser_host.error {
            egui::RichText::new(widgets::failure(error, self.english))
                .color(ui.visuals().error_fg_color)
        } else if snapshot.browser_host.loading.is_some() {
            egui::RichText::new(self.t("正在更新会话状态…", "Updating session status…"))
        } else {
            egui::RichText::new("")
        };
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 32.),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_height(32.);
                ui.add(egui::Label::new(status.clone()).truncate())
                    .on_hover_text(status);
            },
        );
        let Some(host) = snapshot.browser_host.data.as_ref() else {
            ui.label(self.t(
                "当前没有浏览器共享会话。",
                "There is no browser sharing session.",
            ));
            return;
        };
        self.browser_data_panel.reconcile(
            host.binding.clone(),
            snapshot.generation,
            (host.status == BrowserHostStatus::Connected).then_some(&host.data),
        );
        ui.add_space(8.);
        ui.push_id(("browser-host-session", &host.request_id, host.connection_generation), |ui| {
        widgets::surface(ui).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(self.t("浏览器查看会话", "Browser viewing session"))
                        .strong(),
                );
                ui.label(match host.status {
                    BrowserHostStatus::Establishing => self.t(
                        if host.lease_sequence == 0 { "正在准备屏幕" } else { "正在协商连接" },
                        if host.lease_sequence == 0 { "Preparing displays" } else { "Negotiating connection" }),
                    BrowserHostStatus::Connected => self.t("已连接", "Connected"),
                    BrowserHostStatus::Stopping => self.t("正在停止", "Stopping"),
                    BrowserHostStatus::Stopped => self.t("已停止", "Stopped"),
                    BrowserHostStatus::Failed => self.t("远控发生错误", "Remote session error"),
                });
            });
            egui::CollapsingHeader::new(self.t("连接诊断", "Connection diagnostics")).show(ui, |ui| {
            ui.monospace(&host.request_id);
            ui.label(format!(
                "{} {} · {} {}",
                self.t("连接代次", "Connection generation"),
                host.connection_generation,
                self.t("许可序号", "Permit sequence"),
                host.lease_sequence
            ));
            if let Some(path) = host.path {
                ui.label(if path == 1 {
                    self.t("直连", "Direct")
                } else if path == 2 {
                    self.t("中继", "Relay")
                } else {
                    self.t("未知路径", "Unknown path")
                });
            }
            if let Some(reason) = host.stop_reason {
                ui.label(format!("{}: {reason:?}", self.t("停止原因", "Stop reason")));
            }
            if let Some(cleanup) = host.cleanup {
                ui.label(format!("{}: {cleanup:?}", self.t("清理结果", "Cleanup result")));
            }
            if let Some(effects) = host.stop_effects {
                ui.small(format!(
                    "{}: channels={} · inputs={} · queues={} · allocations={}",
                    self.t("停止效果", "Stop effects"),
                    effects.cancel_channels,
                    effects.release_inputs,
                    effects.discard_queues,
                    effects.close_allocations
                ));
            }
            });
            self.browser_display_panel(ui, snapshot);
            ui.small(self.t(
                "浏览器宿主支持屏幕查看、文件共享和剪贴板。Windows/Linux 还支持输入和系统音频；Wayland 当前不提供浏览器剪贴板授权。",
                "Browser hosting supports screen viewing, file sharing and clipboard. Windows/Linux also support input and system audio; browser clipboard approval is unavailable on Wayland.",
            ));
            if host.status == BrowserHostStatus::Connected
                    && let Some(action) = self.browser_data_panel.show(ui, self.english, &host.data)
                        && let Some(binding) = host.binding.clone()
                    {
                        let submission = if self.connected {
                            self.bridge.submit_tracked(
                                snapshot.generation,
                                Command::BrowserHostData {
                                    binding,
                                    action,
                                },
                            )
                        } else { None };
                        if let Some(submission_id) = submission {
                            self.browser_data_submission = Some(submission_id);
                            self.browser_data_panel.submitted(submission_id);
                        } else {
                            self.browser_data_submission = None;
                            self.browser_data_panel.rejected_before_submit(self.t(
                                "本机批准操作未送出，请检查守护进程连接。",
                                "The local approval was not sent. Check the daemon connection.",
                            ));
                        }
            }
        });
        });
    }

    fn browser_host_stop_button(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
    ) -> egui::Response {
        let host = snapshot.browser_host.data.as_ref();
        let establishing = host.is_some_and(|host| host.status == BrowserHostStatus::Establishing);
        let enabled = host.is_some_and(|host| host.status == BrowserHostStatus::Connected)
            || (establishing && snapshot.browser_host.loading.is_some());
        let rect = crate::local_session_window::action_rect(ui, false);
        let response = ui
            .add_enabled_ui(enabled, |ui| {
                ui.put(
                    rect,
                    egui::Button::new(self.t(
                        if establishing {
                            "取消连接"
                        } else {
                            "停止会话"
                        },
                        if establishing {
                            "Cancel connection"
                        } else {
                            "Stop session"
                        },
                    ))
                    .min_size(egui::vec2(120., 40.)),
                )
            })
            .inner;
        if response.clicked() {
            if establishing {
                if let Some(operation) = snapshot.browser_host.loading {
                    self.send(snapshot, Command::Cancel { operation });
                }
            } else if let Some(host) = host {
                self.action(
                    snapshot,
                    Action::StopBrowserHost {
                        request_id: host.request_id.clone(),
                        connection_generation: host.connection_generation,
                    },
                );
            }
        }
        response
    }
    fn remote_password_host_panel(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        use nestlink_protocol::api::RemotePasswordSettings;

        let local_id = snapshot
            .installation
            .as_ref()
            .map(|installation| installation.device_id.as_str());
        let enrolled_host = local_id.is_some_and(|id| {
            snapshot.devices.data.as_ref().is_some_and(|devices| {
                devices.iter().any(|device| {
                    !device.revoked
                        && device.device.id == id
                        && device
                            .device
                            .capabilities
                            .iter()
                            .any(|capability| capability == "host")
                })
            })
        });
        let current = local_id.and_then(|id| {
            snapshot
                .remote_password
                .data
                .as_deref()
                .filter(|entry| entry.host_device_id == id)
        });
        let mut action = None;
        let mut revoke_confirmation = false;
        let mut configuration_error = None;
        let english = self.english;

        egui::CollapsingHeader::new(self.t("本机一次性密码授权", "One-time password access for this host"))
            .show(ui, |ui| {
                widgets::section(ui, &snapshot.remote_password, english);
                ui.label(self.t(
                    "此密码只用于批准单次访问，不会建立受信关系。设置的权限、路径和截止时间会限制每个请求。",
                    "This password authorizes one access request and never creates device trust. Its permissions, paths and expiry limit each request.",
                ));
                if !enrolled_host {
                    ui.label(self.t(
                        "当前安装尚未登记为 host 设备。请先登记本机 host 能力，再配置一次性密码。",
                        "This installation is not enrolled as a host device. Enroll its host capability before configuring a one-time password.",
                    ));
                    return;
                }
                let Some(local_id) = local_id else {
                    return;
                };
                let loaded = current.is_some() && snapshot.remote_password.error.is_none();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            snapshot.remote_password.loading.is_none(),
                            egui::Button::new(if loaded {
                                self.t("刷新配置", "Refresh configuration")
                            } else {
                                self.t("读取当前配置", "Load current configuration")
                            }),
                        )
                        .clicked()
                    {
                        action = Some(Action::LoadRemotePassword {
                            host_device_id: local_id.to_owned(),
                        });
                    }
                });
                if let Some(current) = current {
                    let settings = &current.settings;
                    ui.label(format!(
                        "{} {} · {} · {} UTC ms",
                        self.t("版本", "Revision"),
                        settings.revision,
                        if settings.active {
                            self.t("已启用", "Active")
                        } else {
                            self.t("未启用", "Inactive")
                        },
                        settings.expires_at_unix_ms
                    ));
                    if settings.active {
                        ui.label(format!(
                            "{}: {} · {}",
                            self.t("有效范围", "Scope"),
                            widgets::permissions(&settings.permissions, english),
                            remote_paths(&settings.paths, english)
                        ));
                        if ui
                            .add_enabled(
                                snapshot.remote_password.loading.is_none(),
                                egui::Button::new(
                                    egui::RichText::new(self.t(
                                        "撤销密码并关闭其会话",
                                        "Revoke password and close its sessions",
                                    ))
                                    .color(theme::color(if self.dark {
                                        &self.tokens.state.danger_action_text.dark
                                    } else {
                                        &self.tokens.state.danger_action_text.light
                                    })),
                                )
                                .fill(theme::color(if self.dark {
                                    &self.tokens.state.danger_action.dark
                                } else {
                                    &self.tokens.state.danger_action.light
                                })),
                            )
                            .clicked()
                        {
                            revoke_confirmation = true;
                        }
                    }
                } else if snapshot.remote_password.loading.is_none() {
                    ui.small(self.t(
                        "先读取当前配置，确认版本后再设置或轮换。",
                        "Load the current revision before setting or rotating the password.",
                    ));
                }
                let Some(current) = current else {
                    return;
                };
                ui.separator();
                ui.label(self.t("允许的权限", "Allowed permissions"));
                ui.horizontal_wrapped(|ui| {
                    for (permission, value) in self.remote.host_password_permissions.choices_mut() {
                        ui.checkbox(value, widgets::permissions(&[permission as i32], english));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut self.remote.host_password_paths[0],
                        if english { "Direct" } else { "直连" },
                    );
                    ui.checkbox(
                        &mut self.remote.host_password_paths[1],
                        if english { "Relay" } else { "中继" },
                    );
                });
                egui::ComboBox::from_id_salt("host-password-expiry")
                    .selected_text(format!("{} {}", self.remote.host_password_days, self.t("天后到期", "day expiry")))
                    .show_ui(ui, |ui| {
                        for days in [1_u8, 7, 30] {
                            ui.selectable_value(
                                &mut self.remote.host_password_days,
                                days,
                                format!("{} {}", days, if english { "days" } else { "天" }),
                            );
                        }
                    });
                widgets::secret_field(
                    ui,
                    self.t("新密码（12–1024 字节）", "New password (12–1024 bytes)"),
                    &mut self.remote.host_password,
                    "remote-password-host",
                    snapshot.generation,
                    1024,
                );
                widgets::secret_field(
                    ui,
                    self.t("再次输入密码", "Confirm password"),
                    &mut self.remote.host_password_confirm,
                    "remote-password-host-confirm",
                    snapshot.generation,
                    1024,
                );
                let password_len = self.remote.host_password.len();
                let password_valid = (12..=1024).contains(&password_len)
                    && self.remote.host_password.as_str()
                        == self.remote.host_password_confirm.as_str();
                let paths = selected_paths(&self.remote.host_password_paths);
                if password_len > 0 && self.remote.host_password.as_str()
                    != self.remote.host_password_confirm.as_str()
                {
                    ui.small(self.t("两次输入不一致。", "The passwords do not match."));
                }
                if ui
                    .add_enabled(
                        snapshot.remote_password.loading.is_none()
                            && loaded
                            && (self.remote.host_password_permissions.view || nestlink_protocol::files::file_session_permission(&self.remote.host_password_permissions.wire()).is_some())
                            && !paths.is_empty()
                            && password_valid,
                        egui::Button::new(if current.settings.active {
                            self.t("轮换并立即撤销旧授权", "Rotate and revoke old access now")
                        } else {
                            self.t("启用一次性密码", "Enable one-time password")
                        }),
                    )
                    .clicked()
                {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
                    if let Some(expires_at_unix_ms) = now_ms.and_then(|now| {
                        now.checked_add(u64::from(self.remote.host_password_days) * 86_400_000)
                    }) {
                        action = Some(Action::ConfigureRemotePassword {
                            settings: RemotePasswordSettings {
                                expected_revision: current.settings.revision,
                                permissions: self.remote.host_password_permissions.wire(),
                                paths,
                                expires_at_unix_ms,
                            },
                            password: widgets::take_secret(&mut self.remote.host_password),
                        });
                        self.remote.host_password_confirm = Zeroizing::default();
                    } else {
                        configuration_error = Some(self.t("系统时间不可用，未提交。", "System time is unavailable; nothing was submitted."));
                    }
                }
                if let Some(error) = configuration_error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
            });

        if let Some(action) = action {
            self.action(snapshot, action);
        }
        if revoke_confirmation && let Some(current) = current {
            self.pending_confirmation = Some((
                self.t(
                    "撤销会关闭所有通过此密码授权的会话。",
                    "Revocation closes every session authorized with this password.",
                )
                .into(),
                nestlink_app_ipc::wire::Command::Submit {
                    action: Action::RevokeRemotePassword {
                        expected_revision: current.settings.revision,
                    },
                },
            ));
        }
    }

    fn remote_password_offer_panel(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &Snapshot,
        request: &RemoteView,
        busy: bool,
    ) {
        let request_is_current =
            selected_request_is_current(snapshot, self.remote.selected.as_deref(), request);
        let current_context = one_time_password_context(snapshot, self.remote.selected.as_deref());
        let offer_ready = request_is_current
            && current_context.as_ref().is_some_and(|context| {
                self.remote.one_time_password_context.as_ref() == Some(context)
                    && context.matches_request(request)
            });
        let offer = snapshot
            .remote_password_offer
            .data
            .as_deref()
            .filter(|offer| offer_ready && offer.request_id == request.id);
        let mut load_offer = false;
        let mut authorize = None;
        ui.separator();
        ui.label(
            egui::RichText::new(self.t("单次密码授权", "One-time password authorization")).strong(),
        );
        widgets::section(ui, &snapshot.remote_password_offer, self.english);
        ui.label(self.t(
            "可用被控设备的明确密码批准本次请求。此操作不会保存密码或建立受信设备关系。",
            "Use the host's explicit password grant for this request. The password is not saved and no trusted-device relationship is created.",
        ));
        if let Some(offer) = offer {
            let settings = &offer.settings;
            if settings.active {
                ui.label(format!(
                    "{}: revision {} · {} · {} · {} UTC ms",
                    self.t("被控设备允许的范围", "Host-authorized scope"),
                    settings.revision,
                    widgets::permissions(&settings.permissions, self.english),
                    remote_paths(&settings.paths, self.english),
                    settings.expires_at_unix_ms
                ));
                widgets::secret_field(
                    ui,
                    self.t("一次性授权密码", "One-time authorization password"),
                    &mut self.remote.one_time_password,
                    "remote-password-attempt",
                    snapshot.generation,
                    1024,
                );
                let password_len = self.remote.one_time_password.len();
                if ui
                    .add_enabled(
                        !busy && offer_ready && (12..=1024).contains(&password_len),
                        egui::Button::new(self.t("仅批准本次请求", "Authorize this request only")),
                    )
                    .clicked()
                {
                    authorize = Some(Action::AuthorizeRemotePassword {
                        request_id: request.id.clone(),
                        expected_revision: settings.revision,
                        password: widgets::take_secret(&mut self.remote.one_time_password),
                    });
                }
            } else {
                ui.small(self.t(
                    "被控设备当前没有可用的一次性密码配置。",
                    "The host has no active one-time password configuration.",
                ));
            }
        } else {
            ui.small(self.t(
                "读取被控设备当前一次性授权范围后再输入密码。",
                "Load the host's current one-time authorization scope before entering a password.",
            ));
        }
        ui.add_enabled_ui(
            !busy && request_is_current && snapshot.remote_password_offer.loading.is_none(),
            |ui| {
                if ui
                    .button(if offer.is_some() {
                        self.t("刷新授权范围", "Refresh authorization scope")
                    } else {
                        self.t("查看一次性授权范围", "View one-time authorization scope")
                    })
                    .clicked()
                {
                    self.remote.one_time_password = Zeroizing::default();
                    load_offer = true;
                }
            },
        );
        if load_offer {
            self.action(
                snapshot,
                Action::LoadRemotePasswordOffer {
                    request_id: request.id.clone(),
                },
            );
        }
        if let Some(action) = authorize {
            self.action(snapshot, action);
        }
    }

    fn request_details(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot, request: &RemoteView) {
        ui.separator();
        ui.label(egui::RichText::new(self.t("请求详情", "Request details")).strong());
        ui.label(self.t(
            match request.status.as_str() {
                "pending" => "等待批准",
                "approved" => "访问已批准",
                "denied" => "访问已拒绝",
                "revoked" => "访问已撤销",
                _ => "访问已结束",
            },
            match request.status.as_str() {
                "pending" => "Awaiting approval",
                "approved" => "Access approved",
                "denied" => "Access denied",
                "revoked" => "Access revoked",
                _ => "Access ended",
            },
        ));
        ui.label(widgets::permissions(&request.permissions, self.english));
        egui::CollapsingHeader::new(self.t("请求诊断", "Request diagnostics")).show(ui, |ui| {
            ui.monospace(&request.id);
            ui.label(format!(
                "{} → {}",
                request.controller_device_id, request.host_device_id
            ));
            ui.label(format!(
                "{} · policy {} · connection {} · lease {}",
                request.status,
                request.policy_revision,
                request.connection_generation,
                request.lease_sequence
            ));
            ui.label(widgets::permissions(&request.permissions, self.english));
            ui.small(format!("{} UTC ms", request.expires_at_unix_ms));
        });
        let local = snapshot
            .installation
            .as_ref()
            .map(|installation| installation.device_id.as_str());
        let is_host = local == Some(request.host_device_id.as_str());
        let is_controller = local == Some(request.controller_device_id.as_str());
        let request_is_current =
            selected_request_is_current(snapshot, self.remote.selected.as_deref(), request);
        let busy = snapshot.selected_request.loading.is_some()
            || snapshot.native_session.loading.is_some()
            || snapshot.browser_host.loading.is_some();
        if is_controller && request.status == "pending" && request_is_current {
            self.remote_password_offer_panel(ui, snapshot, request, busy);
        }
        if is_host && request.status == "pending" && request_is_current {
            let files_only =
                nestlink_protocol::files::file_session_permission(&request.permissions).is_some();
            let scope_loaded = files_only || snapshot.selected_media_scope.data.is_some();
            if !files_only
                && let Some(Some(scope)) = snapshot.selected_media_scope.data.as_deref()
                && let Ok(formats) = scope.validate()
            {
                for f in formats.formats() {
                    ui.label(format!(
                        "H.264 · {} × {} · {:.2} fps",
                        f.width,
                        f.height,
                        f64::from(f.frame_rate.numerator) / f64::from(f.frame_rate.denominator)
                    ));
                }
            }
            if !scope_loaded {
                ui.label(if self.english {
                    "Refresh the request to review video formats."
                } else {
                    "请刷新请求以查看视频格式。"
                });
            }
            if self.remote.approval.as_ref().is_none_or(|draft| {
                draft.id != request.id
                    || draft.nonce != request.nonce
                    || draft.policy_revision != request.policy_revision
            }) {
                let permissions = PermissionSet {
                    view: request.permissions.contains(&(Permission::View as i32)),
                    ..PermissionSet::default()
                };
                self.remote.approval = Some(ApprovalDraft {
                    id: request.id.clone(),
                    nonce: request.nonce.clone(),
                    policy_revision: request.policy_revision,
                    permissions,
                    paths: request.paths.clone(),
                });
            }
            let mut choice = None;
            if let Some(draft) = &mut self.remote.approval {
                ui.horizontal_wrapped(|ui| {
                    for value in &request.permissions {
                        if let Ok(permission) = Permission::try_from(*value)
                            && let Some(enabled) = draft.permissions.enabled_mut(permission)
                        {
                            ui.checkbox(enabled, widgets::permissions(&[*value], self.english));
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    for path in &request.paths {
                        let mut enabled = draft.paths.contains(path);
                        if ui
                            .checkbox(
                                &mut enabled,
                                if *path == 1 {
                                    if self.english { "Direct" } else { "直连" }
                                } else if self.english {
                                    "Relay"
                                } else {
                                    "中继"
                                },
                            )
                            .changed()
                        {
                            if enabled {
                                draft.paths.push(*path);
                            } else {
                                draft.paths.retain(|existing| existing != path);
                            }
                        }
                    }
                });
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !busy
                                && scope_loaded
                                && (draft.permissions.view
                                    || (files_only
                                        && (draft.permissions.file_read
                                            || draft.permissions.file_write)))
                                && !draft.paths.is_empty(),
                            egui::Button::new(if self.english {
                                "Approve selected permissions"
                            } else {
                                "批准所选权限"
                            }),
                        )
                        .clicked()
                    {
                        choice = Some(true);
                    }
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(if self.english { "Deny" } else { "拒绝" }),
                        )
                        .clicked()
                    {
                        choice = Some(false);
                    }
                });
                if let Some(approved) = choice {
                    let choice = ApprovalChoice {
                        approved,
                        permissions: if approved {
                            draft.permissions.wire()
                        } else {
                            Vec::new()
                        },
                        paths: if approved {
                            draft.paths.clone()
                        } else {
                            Vec::new()
                        },
                    };
                    let action = match snapshot.selected_media_scope.data.as_deref() {
                        Some(Some(scope)) => Action::ApproveMediaRemote {
                            request_id: draft.id.clone(),
                            expected_nonce: draft.nonce.clone(),
                            expected_policy_revision: draft.policy_revision,
                            choice,
                            reviewed_scope: scope.clone(),
                        },
                        Some(None) => Action::ApproveRemote {
                            request_id: draft.id.clone(),
                            expected_nonce: draft.nonce.clone(),
                            expected_policy_revision: draft.policy_revision,
                            choice,
                        },
                        None => return,
                    };
                    self.action(snapshot, action);
                }
            }
        }
        if is_controller
            && request.status == "approved"
            && request.lease_sequence == 0
            && !self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy())
            && ui
                .add_enabled(
                    !busy,
                    egui::Button::new(
                        self.t("领取初始会话许可", "Issue the initial session permit"),
                    ),
                )
                .clicked()
        {
            self.action(
                snapshot,
                Action::IssueRemotePermit {
                    request_id: request.id.clone(),
                },
            );
        }
        if is_controller
            && request.status == "approved"
            && request.lease_sequence > 0
            && !self.remote.flow.as_ref().is_some_and(|flow| flow.is_busy())
            && snapshot.native_session.data.as_ref().is_none_or(|session| {
                session.request_id != request.id
                    || !matches!(
                        session.status,
                        NativeSessionStatus::Establishing
                            | NativeSessionStatus::Connected
                            | NativeSessionStatus::Stopping
                    )
            })
            && ui
                .add_enabled(
                    !busy
                        && self.remote.relay_selection_valid(
                            request
                                .paths
                                .contains(&(nestlink_protocol::Path::Relay as i32)),
                        ),
                    egui::Button::new(self.t("建立原生会话", "Establish native session")),
                )
                .clicked()
        {
            self.action(
                snapshot,
                Action::StartNativeSession {
                    request_id: request.id.clone(),
                    relay_node_id: self.remote.relay_node_id(),
                },
            );
        }
        let browser_permissions_supported = browser_permissions_supported(&request.permissions);
        if is_host
            && request.status == "approved"
            && snapshot.browser_host.data.as_ref().is_none_or(|host| {
                host.request_id != request.id
                    || !matches!(
                        host.status,
                        BrowserHostStatus::Establishing
                            | BrowserHostStatus::Connected
                            | BrowserHostStatus::Stopping
                    )
            })
            && ui
                .add_enabled(
                    !busy && browser_permissions_supported,
                    egui::Button::new(self.t("重试浏览器共享", "Retry browser sharing")),
                )
                .clicked()
        {
            self.action(
                snapshot,
                Action::StartBrowserHost {
                    request_id: request.id.clone(),
                },
            );
        }
        if is_host && request.status == "approved" && !browser_permissions_supported {
            ui.small(self.t(
                "此请求包含当前浏览器宿主不支持的权限，无法启动浏览器会话。",
                "This request includes permissions unsupported by the browser host, so a browser session cannot start.",
            ));
        }
        if (is_host || is_controller)
            && !matches!(request.status.as_str(), "revoked" | "denied" | "expired")
            && ui
                .add_enabled(
                    !busy,
                    egui::Button::new(self.t("撤销此访问", "Revoke access")),
                )
                .clicked()
        {
            self.pending_confirmation = Some((
                self.t(
                    "撤销此访问的许可与现有连接。",
                    "Revoke this access permit and its current connections.",
                )
                .into(),
                Command::Submit {
                    action: Action::RevokeRemote {
                        request_id: request.id.clone(),
                    },
                },
            ));
        }
        if is_host && request.lease_sequence > 0 && request.status == "approved" {
            ui.separator();
            if ui
                .button(self.t("查看本机受信设备", "Trusted devices for this host"))
                .clicked()
            {
                self.action(
                    snapshot,
                    Action::LoadTrustedDevices {
                        host_device_id: request.host_device_id.clone(),
                    },
                );
            }
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(self.t(
                        "将此控制端设为受信设备（1 小时）",
                        "Trust this controller for one hour",
                    )),
                )
                .clicked()
            {
                let revision = snapshot
                    .trusted_devices
                    .data
                    .as_ref()
                    .filter(|value| value.host_device_id == request.host_device_id)
                    .and_then(|value| {
                        value.devices.iter().find(|entry| {
                            entry.controller_device_id == request.controller_device_id
                        })
                    })
                    .map_or(0, |entry| entry.revision);
                if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH)
                    && let Ok(now) = u64::try_from(now.as_millis())
                    && let Some(expires_at_unix_ms) = now.checked_add(3_600_000)
                {
                    self.pending_confirmation=Some((self.t("此控制端在一小时内可按所选权限申请受信访问。", "This controller may request trusted access with these permissions for one hour.").into(),Command::Submit{action:Action::TrustRemote{request_id:request.id.clone(),choice:TrustChoice{expected_revision:revision,expires_at_unix_ms}}}));
                }
            }
        }
        widgets::section(ui, &snapshot.trusted_devices, self.english);
        if let Some(trusted) = &snapshot.trusted_devices.data {
            for entry in &trusted.devices {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(&entry.controller_device_id);
                    ui.small(format!("revision {} · {}", entry.revision, entry.active));
                    if local == Some(trusted.host_device_id.as_str())
                        && entry.active
                        && ui.button(self.t("撤销受信", "Revoke trust")).clicked()
                    {
                        self.pending_confirmation = Some((
                            self.t(
                                "撤销这台设备的受信权限。",
                                "Revoke this device's trusted access.",
                            )
                            .into(),
                            Command::Submit {
                                action: Action::RevokeDeviceTrust {
                                    host_device_id: trusted.host_device_id.clone(),
                                    controller_device_id: entry.controller_device_id.clone(),
                                    expected_revision: entry.revision,
                                },
                            },
                        ));
                    }
                });
            }
        }
    }
}

pub(super) fn native_session_request<'a>(
    snapshot: &'a Snapshot,
    id: &str,
    generation: u64,
) -> Option<&'a RemoteView> {
    let local = &snapshot.installation.as_ref()?.device_id;
    snapshot
        .selected_request
        .data
        .as_deref()
        .into_iter()
        .chain(snapshot.requests.data.as_deref().into_iter().flatten())
        .find(|request| request.id == id && request.connection_generation == generation)
        .filter(|request| {
            request.status == "approved"
                && (local == &request.host_device_id || local == &request.controller_device_id)
        })
}

pub(super) fn incoming_requests(snapshot: &Snapshot) -> impl Iterator<Item = &RemoteView> {
    let local = snapshot
        .installation
        .as_ref()
        .map(|installation| installation.device_id.as_str());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
        .unwrap_or(u64::MAX);
    snapshot
        .requests
        .data
        .as_deref()
        .into_iter()
        .flatten()
        .filter(move |request| {
            Some(request.host_device_id.as_str()) == local
                && request.status == "pending"
                && request.expires_at_unix_ms > now
        })
}

fn path_label(path: &str, english: bool) -> &str {
    match (path, english) {
        ("direct_preferred", false) => "自动连接（直连优先，允许中继）",
        ("relay_only", false) => "仅中继",
        ("direct_only", false) => "仅直连",
        ("direct_preferred", true) => "Automatic (direct and relay)",
        ("relay_only", true) => "Relay only",
        _ => "Direct only",
    }
}

pub(crate) fn is_eligible_host(device: &DeviceView, local_device_id: Option<&str>) -> bool {
    !device.revoked
        && nestlink_protocol::valid_id(&device.device.id)
        && local_device_id != Some(device.device.id.as_str())
        && device
            .device
            .capabilities
            .iter()
            .any(|capability| capability == "host")
}

fn selected_request_is_current(
    snapshot: &Snapshot,
    selected_id: Option<&str>,
    request: &RemoteView,
) -> bool {
    selected_id == Some(request.id.as_str())
        && snapshot.requests.loading.is_none()
        && snapshot.requests.error.is_none()
        && snapshot.selected_request.loading.is_none()
        && snapshot.selected_request.error.is_none()
        && request.status == "pending"
        && snapshot
            .selected_request
            .data
            .as_deref()
            .is_some_and(|current| {
                current.id == request.id
                    && current.nonce == request.nonce
                    && current.policy_revision == request.policy_revision
                    && current.connection_generation == request.connection_generation
                    && current.status == "pending"
            })
}

fn one_time_password_context(
    snapshot: &Snapshot,
    selected_id: Option<&str>,
) -> Option<OneTimePasswordContext> {
    if snapshot.remote_password_offer.loading.is_some()
        || snapshot.remote_password_offer.error.is_some()
    {
        return None;
    }
    let request = snapshot.selected_request.data.as_deref()?;
    if !selected_request_is_current(snapshot, selected_id, request) {
        return None;
    }
    let offer = snapshot.remote_password_offer.data.as_deref()?;
    if offer.request_id != request.id || !offer.settings.active {
        return None;
    }
    Some(OneTimePasswordContext {
        request_id: request.id.clone(),
        request_nonce: request.nonce.clone(),
        policy_revision: request.policy_revision,
        connection_generation: request.connection_generation,
        password_revision: offer.settings.revision,
    })
}

fn reconcile_host_selection(form: &mut RemoteForm, snapshot: &Snapshot) {
    let local_device_id = snapshot
        .installation
        .as_ref()
        .map(|installation| installation.device_id.as_str());
    reconcile_host_id(
        form,
        snapshot.devices.loading.is_some(),
        snapshot.devices.error.is_some(),
        snapshot.devices.data.as_deref().map(Vec::as_slice),
        local_device_id,
    );
}

fn reconcile_host_id(
    form: &mut RemoteForm,
    loading: bool,
    failed: bool,
    devices: Option<&[DeviceView]>,
    local_device_id: Option<&str>,
) {
    if loading {
        return;
    }
    let still_eligible = !failed
        && form.host_device_id.as_deref().is_some_and(|selected_id| {
            devices.is_some_and(|devices| {
                devices.iter().any(|device| {
                    is_eligible_host(device, local_device_id) && device.device.id == selected_id
                })
            })
        });
    if !still_eligible {
        form.host_device_id = None;
    }
}

fn browser_permissions_supported(permissions: &[i32]) -> bool {
    let supports_input_audio = cfg!(any(windows, target_os = "linux"));
    let supports_files = cfg!(any(windows, target_os = "linux"));
    let supports_clipboard = cfg!(windows)
        || (cfg!(target_os = "linux")
            && std::env::var_os("WAYLAND_DISPLAY").is_none()
            && std::env::var_os("DISPLAY").is_some());
    (permissions.contains(&(Permission::View as i32))
        || (supports_files
            && nestlink_protocol::files::file_session_permission(permissions).is_some()))
        && permissions.iter().all(|permission| {
            *permission == Permission::View as i32
                || (supports_input_audio
                    && matches!(
                        Permission::try_from(*permission),
                        Ok(Permission::Input | Permission::Audio)
                    ))
                || (supports_files
                    && matches!(
                        Permission::try_from(*permission),
                        Ok(Permission::FileRead | Permission::FileWrite)
                    ))
                || (supports_clipboard
                    && matches!(
                        Permission::try_from(*permission),
                        Ok(Permission::ClipboardRead | Permission::ClipboardWrite)
                    ))
        })
}

fn selected_paths(values: &[bool; 2]) -> Vec<i32> {
    values
        .iter()
        .enumerate()
        .filter_map(|(index, enabled)| enabled.then_some((index + 1) as i32))
        .collect()
}

pub(super) fn remote_paths(paths: &[i32], english: bool) -> String {
    let labels: Vec<_> = paths
        .iter()
        .filter_map(|path| match *path {
            1 => Some(if english { "direct" } else { "直连" }),
            2 => Some(if english { "relay" } else { "中继" }),
            _ => None,
        })
        .collect();
    if labels.is_empty() {
        if english { "none" } else { "无" }.into()
    } else {
        labels.join(if english { ", " } else { "、" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_defaults_request_control_audio_and_clipboard_without_files() {
        assert_eq!(
            RemoteForm::default().request_permissions(None),
            Some(
                [
                    Permission::View,
                    Permission::Input,
                    Permission::Audio,
                    Permission::ClipboardRead,
                    Permission::ClipboardWrite
                ]
                .map(|permission| permission as i32)
                .to_vec()
            )
        );
    }
    use nestlink_app_core::{Failure, FailureKind, RemotePasswordOffer};
    use nestlink_protocol::api::{DeviceDescriptor, RemotePasswordView};
    use std::sync::Arc;

    const HOST_ID: &str = "00000000-0000-4000-8000-000000000001";
    const REQUEST_ID: &str = "00000000-0000-4000-8000-000000000010";

    fn device(id: &str, capabilities: &[&str], revoked: bool) -> DeviceView {
        DeviceView {
            device: DeviceDescriptor {
                id: id.into(),
                name: format!("Device {id}"),
                platform: "windows".into(),
                public_key: String::new(),
                capabilities: capabilities.iter().map(|value| (*value).into()).collect(),
                path_mode: "direct_preferred".into(),
            },
            revoked,
            online: !revoked,
            last_seen_unix_ms: None,
            connection_code: None,
            thumbnail_unix_ms: None,
        }
    }

    #[test]
    fn file_entry_requires_a_capable_host_and_only_sends_selected_file_permissions() {
        let capable = device(
            HOST_ID,
            &["host", nestlink_protocol::files::FILE_SESSION_CAPABILITY],
            false,
        );
        let mut form = RemoteForm {
            tab: RemoteTab::Files,
            permissions: [true; 7].into(),
            ..RemoteForm::default()
        };
        assert_eq!(form.request_permissions(None), None);
        assert_eq!(
            form.request_permissions(Some(&device(HOST_ID, &["host"], false))),
            None
        );
        assert_eq!(
            form.request_permissions(Some(&capable)),
            Some(vec![Permission::FileRead as i32])
        );
        form.file_directions = [false, true];
        assert_eq!(
            form.request_permissions(Some(&capable)),
            Some(vec![Permission::FileWrite as i32])
        );
        form.file_directions = [false; 2];
        assert_eq!(form.request_permissions(Some(&capable)), None);
    }

    fn request(status: &str) -> RemoteView {
        RemoteView {
            id: REQUEST_ID.into(),
            controller_device_id: "00000000-0000-4000-8000-000000000002".into(),
            host_device_id: HOST_ID.into(),
            permissions: vec![1],
            paths: vec![1],
            nonce: "request-nonce".into(),
            policy_revision: 4,
            expires_at_unix_ms: 100,
            status: status.into(),
            lease_sequence: 0,
            connection_generation: 7,
            trust_revision: None,
            password_revision: Some(3),
        }
    }

    fn password_offer(request_id: &str, revision: u64, active: bool) -> RemotePasswordOffer {
        RemotePasswordOffer {
            request_id: request_id.into(),
            settings: RemotePasswordView {
                revision,
                permissions: vec![1],
                paths: vec![1],
                expires_at_unix_ms: 200,
                active,
            },
        }
    }

    fn snapshot_with_password_offer(status: &str, offer: RemotePasswordOffer) -> Snapshot {
        let request = request(status);
        let mut snapshot = Snapshot::default();
        snapshot.selected_request.data = Some(Arc::new(request));
        snapshot.remote_password_offer.data = Some(Arc::new(offer));
        snapshot
    }

    #[test]
    fn host_choices_exclude_revoked_and_non_host_devices() {
        let devices = [
            device(HOST_ID, &["view", "host"], false),
            device("00000000-0000-4000-8000-000000000002", &["view"], false),
            device("00000000-0000-4000-8000-000000000003", &["host"], true),
        ];
        let hosts: Vec<_> = devices
            .iter()
            .filter(|device| is_eligible_host(device, None))
            .map(|device| device.device.id.as_str())
            .collect();

        assert_eq!(hosts, [HOST_ID]);
    }

    #[test]
    fn host_selection_is_preserved_while_refresh_is_busy_then_revalidated() {
        let active = device(HOST_ID, &["host"], false);
        let mut form = RemoteForm {
            host_device_id: Some(HOST_ID.into()),
            ..RemoteForm::default()
        };

        reconcile_host_id(&mut form, true, false, Some(&[]), None);
        assert_eq!(form.host_device_id.as_deref(), Some(HOST_ID));

        reconcile_host_id(
            &mut form,
            false,
            false,
            Some(std::slice::from_ref(&active)),
            None,
        );
        assert_eq!(form.host_device_id.as_deref(), Some(HOST_ID));

        let revoked = device(HOST_ID, &["host"], true);
        reconcile_host_id(
            &mut form,
            false,
            false,
            Some(std::slice::from_ref(&revoked)),
            None,
        );
        assert_eq!(form.host_device_id, None);

        form.host_device_id = Some(HOST_ID.into());
        let downgraded = device(HOST_ID, &["view"], false);
        reconcile_host_id(
            &mut form,
            false,
            false,
            Some(std::slice::from_ref(&downgraded)),
            None,
        );
        assert_eq!(form.host_device_id, None);
    }

    #[test]
    fn missing_or_failed_device_list_clears_stale_selection() {
        let mut form = RemoteForm {
            host_device_id: Some(HOST_ID.into()),
            ..RemoteForm::default()
        };

        reconcile_host_id(&mut form, false, false, Some(&[]), None);
        assert_eq!(form.host_device_id, None);

        form.host_device_id = Some(HOST_ID.into());
        reconcile_host_id(&mut form, false, true, None, None);
        assert_eq!(form.host_device_id, None);
    }

    #[test]
    fn local_installation_is_not_an_eligible_remote_host() {
        let local = device(HOST_ID, &["host"], false);
        assert!(is_eligible_host(&local, None));
        assert!(!is_eligible_host(&local, Some(HOST_ID)));

        let mut form = RemoteForm {
            host_device_id: Some(HOST_ID.into()),
            ..RemoteForm::default()
        };
        reconcile_host_id(
            &mut form,
            false,
            false,
            Some(std::slice::from_ref(&local)),
            Some(HOST_ID),
        );
        assert_eq!(form.host_device_id, None);
    }

    #[test]
    fn one_time_password_context_tracks_only_a_current_pending_request_offer() {
        let mut snapshot =
            snapshot_with_password_offer("pending", password_offer(REQUEST_ID, 8, true));
        let selected = one_time_password_context(&snapshot, Some(REQUEST_ID));
        assert_eq!(
            selected,
            Some(OneTimePasswordContext {
                request_id: REQUEST_ID.into(),
                request_nonce: "request-nonce".into(),
                policy_revision: 4,
                connection_generation: 7,
                password_revision: 8,
            })
        );

        snapshot.remote_password_offer.data = Some(Arc::new(password_offer(REQUEST_ID, 9, true)));
        assert_ne!(
            selected,
            one_time_password_context(&snapshot, Some(REQUEST_ID))
        );

        snapshot.selected_request.data = Some(Arc::new(request("approved")));
        assert_eq!(one_time_password_context(&snapshot, Some(REQUEST_ID)), None);

        snapshot.selected_request.data = None;
        assert_eq!(one_time_password_context(&snapshot, Some(REQUEST_ID)), None);

        snapshot.selected_request.data = Some(Arc::new(request("pending")));
        assert_eq!(one_time_password_context(&snapshot, None), None);
        assert_eq!(one_time_password_context(&snapshot, Some(HOST_ID)), None);

        snapshot.remote_password_offer.data = Some(Arc::new(password_offer(
            "00000000-0000-4000-8000-000000000011",
            9,
            true,
        )));
        assert_eq!(one_time_password_context(&snapshot, Some(REQUEST_ID)), None);

        snapshot.remote_password_offer.data = Some(Arc::new(password_offer(REQUEST_ID, 9, false)));
        assert_eq!(one_time_password_context(&snapshot, Some(REQUEST_ID)), None);

        snapshot.remote_password_offer.data = Some(Arc::new(password_offer(REQUEST_ID, 9, true)));
        snapshot.remote_password_offer.error = Some(Failure {
            kind: FailureKind::Invalid,
            status: None,
            code: None,
        });
        assert_eq!(one_time_password_context(&snapshot, Some(REQUEST_ID)), None);
    }

    #[test]
    fn request_or_offer_revision_change_zeroizes_the_password() {
        let mut snapshot =
            snapshot_with_password_offer("pending", password_offer(REQUEST_ID, 8, true));
        let context = one_time_password_context(&snapshot, Some(REQUEST_ID));
        let mut form = RemoteForm {
            selected: Some(REQUEST_ID.into()),
            one_time_password: Zeroizing::new("one-time-secret".into()),
            one_time_password_context: context,
            ..RemoteForm::default()
        };

        form.reconcile_one_time_password_context(&snapshot);
        assert_eq!(form.one_time_password.as_str(), "one-time-secret");

        snapshot.remote_password_offer.data = Some(Arc::new(password_offer(REQUEST_ID, 9, true)));
        form.reconcile_one_time_password_context(&snapshot);
        assert!(form.one_time_password.is_empty());
        assert_eq!(
            form.one_time_password_context
                .as_ref()
                .map(|context| context.password_revision),
            Some(9)
        );

        form.one_time_password = Zeroizing::new("stale-secret".into());
        snapshot.selected_request.data = Some(Arc::new(request("approved")));
        form.reconcile_one_time_password_context(&snapshot);
        assert!(form.one_time_password.is_empty());
        assert!(form.one_time_password_context.is_none());
    }
}

fn local_enrollment_missing(
    snapshot: &Snapshot,
    devices: Option<&[DeviceView]>,
    local_id: &str,
) -> bool {
    snapshot.authentication == nestlink_app_core::Authentication::SignedIn
        && snapshot.devices.loading.is_none()
        && snapshot.devices.error.is_none()
        && devices.is_some_and(|devices| !devices.iter().any(|view| view.device.id == local_id))
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;
    use nestlink_app_core::{Authentication, Failure, FailureKind};
    use nestlink_protocol::api::DeviceDescriptor;

    #[test]
    fn enrollment_requires_authenticated_complete_list_and_never_replaces_existing_identity() {
        let mut snapshot = Snapshot {
            authentication: Authentication::SignedIn,
            ..Snapshot::default()
        };
        assert!(!local_enrollment_missing(&snapshot, None, "local"));
        assert!(local_enrollment_missing(&snapshot, Some(&[]), "local"));
        let mut local = DeviceView {
            device: DeviceDescriptor {
                id: "local".into(),
                name: "This computer".into(),
                platform: "windows".into(),
                public_key: String::new(),
                capabilities: vec!["host".into()],
                path_mode: "direct_only".into(),
            },
            revoked: false,
            online: true,
            last_seen_unix_ms: None,
            connection_code: None,
            thumbnail_unix_ms: None,
        };
        assert!(!local_enrollment_missing(
            &snapshot,
            Some(std::slice::from_ref(&local)),
            "local"
        ));
        local.revoked = true;
        assert!(!local_enrollment_missing(
            &snapshot,
            Some(&[local]),
            "local"
        ));
        snapshot.authentication = Authentication::SignedOut;
        assert!(!local_enrollment_missing(&snapshot, Some(&[]), "local"));
        snapshot.authentication = Authentication::SignedIn;
        snapshot.devices.error = Some(Failure {
            kind: FailureKind::Transport,
            status: None,
            code: None,
        });
        assert!(!local_enrollment_missing(&snapshot, Some(&[]), "local"));
    }
}

fn local_computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "My computer".into())
        .chars()
        .take(128)
        .collect()
}
