use crate::{
    DesktopApp, Screen,
    icons::{self, Icon},
    theme,
};
use eframe::egui::{self, Align, RichText};
use nestlink_app_core::{Action, Page, Snapshot};

fn rail_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    short: &str,
    active: bool,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 52.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            active,
            label,
        )
    });
    let palette = ui.visuals();
    if active || response.hovered() || response.has_focus() {
        let fill = if active {
            palette.selection.bg_fill.gamma_multiply(0.14)
        } else {
            palette.faint_bg_color
        };
        ui.painter().rect_filled(rect, 9., fill);
    }
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            9.,
            egui::Stroke::new(1.5, palette.hyperlink_color),
            egui::StrokeKind::Inside,
        );
    }
    let color = if active {
        palette.hyperlink_color
    } else {
        palette.weak_text_color()
    };
    icons::paint(
        ui,
        icon,
        rect.center_top() + egui::vec2(0., 17.),
        19.,
        color,
    );
    ui.painter().text(
        rect.center_top() + egui::vec2(0., 37.),
        egui::Align2::CENTER_CENTER,
        short,
        egui::FontId::proportional(11.),
        color,
    );
    response.on_hover_text(label)
}

impl DesktopApp {
    pub(crate) fn navigate(&mut self, screen: Screen, snapshot: &Snapshot) {
        self.message = None;
        if self.screen == Screen::Spaces && screen != Screen::Spaces {
            self.space_panel.close();
        }
        if snapshot.native_offline.is_some() {
            self.screen = Screen::Remote;
            return;
        }
        self.screen = screen;
        match screen {
            Screen::Remote => {
                self.load(snapshot, Page::Devices);
                self.load(snapshot, Page::Requests);
            }
            Screen::Services => {
                self.load(snapshot, Page::Services);
                self.load(snapshot, Page::Devices);
            }
            Screen::Spaces => {
                for page in [Page::Spaces, Page::Devices, Page::Services] {
                    self.load(snapshot, page);
                }
            }
            Screen::Devices | Screen::Security => self.load(snapshot, Page::AccountSecurity),
            Screen::Accounts => self.load(snapshot, Page::Accounts),
            Screen::Network => {
                for page in [
                    Page::Policy,
                    Page::RelayQuota,
                    Page::RelayUsage,
                    Page::PathLimits,
                ] {
                    self.load(snapshot, page);
                }
            }
            Screen::Nodes => self.load(snapshot, Page::Nodes),
            Screen::Audit => {
                self.load(snapshot, Page::AuditRetention);
                self.action(
                    snapshot,
                    Action::LoadAudit {
                        after_sequence: 0,
                        limit: 50,
                    },
                );
            }
            Screen::Server => {}
        }
    }

    pub(crate) fn navigation(
        &mut self,
        _context: &egui::Context,
        parent: &mut egui::Ui,
        snapshot: &Snapshot,
    ) {
        let fill = parent.visuals().window_fill;
        let available = self.connected && !self.exiting && snapshot.principal.is_some();
        egui::Panel::left("navigation")
            .exact_size(72.)
            .resizable(false)
            .frame(egui::Frame::new().fill(fill).inner_margin(8))
            .show_inside(parent, |ui| {
                ui.spacing_mut().item_spacing.y = 6.;
                egui::Panel::bottom("navigation-footer")
                    .exact_size(52.)
                    .resizable(false)
                    .show_separator_line(false)
                    .frame(egui::Frame::new())
                    .show_inside(ui, |ui| {
                        if rail_button(
                            ui,
                            Icon::Settings,
                            self.t("设置", "Settings"),
                            self.t("设置", "Settings"),
                            matches!(
                                self.screen,
                                Screen::Server
                                    | Screen::Security
                                    | Screen::Devices
                                    | Screen::Accounts
                                    | Screen::Network
                                    | Screen::Nodes
                                    | Screen::Audit
                                    | Screen::Spaces
                            ),
                        )
                        .clicked()
                        {
                            self.screen = Screen::Server;
                        }
                    });
                ui.add_enabled_ui(available, |ui| {
                    let history = self.screen == Screen::Remote && self.remote_requests_selected();
                    for (screen, icon, label, short, selected) in [
                        (
                            Screen::Remote,
                            Icon::Monitor,
                            self.t("远程控制", "Remote workspace"),
                            self.t("远控", "Remote"),
                            self.screen == Screen::Remote && !history,
                        ),
                        (
                            Screen::Services,
                            Icon::Share,
                            self.t("内网穿透", "Tunnels"),
                            self.t("穿透", "Tunnels"),
                            self.screen == Screen::Services,
                        ),
                        (
                            Screen::Remote,
                            Icon::Audit,
                            self.t("会话记录", "Sessions"),
                            self.t("记录", "History"),
                            history,
                        ),
                    ] {
                        if rail_button(ui, icon, label, short, selected).clicked() {
                            self.navigate(screen, snapshot);
                            if matches!(icon, Icon::Audit) {
                                self.show_remote_requests();
                            } else if screen == Screen::Remote {
                                self.show_remote_home();
                            }
                        }
                    }
                });
            });
    }

    pub(crate) fn workspace_toolbar(&mut self, parent: &mut egui::Ui, snapshot: &Snapshot) {
        egui::Panel::top("window-titlebar")
            .exact_size(42.)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(parent.visuals().window_fill)
                    .inner_margin(egui::Margin::symmetric(14, 4)),
            )
            .show_inside(parent, |ui| {
                ui.spacing_mut().interact_size.y = 28.;
                ui.spacing_mut().button_padding = egui::vec2(8., 4.);
                let search = egui::Rect::from_center_size(
                    ui.max_rect().center() - egui::vec2(70., 0.),
                    egui::vec2((ui.max_rect().width() * 0.26).clamp(144., 340.), 30.),
                );
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(17., 17.), egui::Sense::hover());
                    icons::brand(ui, rect);
                    let title = ui.add(
                        egui::Label::new(RichText::new("NestLink").strong())
                            .sense(egui::Sense::click_and_drag()),
                    );
                    if title.drag_started() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    if title.double_clicked() {
                        let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if icons::tool_button(
                            ui,
                            Icon::Close,
                            self.t("关闭主窗口", "Close main window"),
                        )
                        .clicked()
                        {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if icons::tool_button(
                            ui,
                            Icon::Maximize,
                            self.t("最大化 / 还原", "Maximize / restore"),
                        )
                        .clicked()
                        {
                            let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
                            ui.ctx()
                                .send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                        }
                        if icons::tool_button(ui, Icon::Minimize, self.t("最小化", "Minimize"))
                            .clicked()
                        {
                            ui.ctx()
                                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        ui.separator();
                        if icons::tool_button(
                            ui,
                            Icon::Theme,
                            self.t("切换浅色 / 深色", "Switch appearance"),
                        )
                        .clicked()
                        {
                            self.workspace.preferences.follow_system = false;
                            self.dark = !self.dark;
                            theme::apply(ui.ctx(), &self.tokens, self.dark);
                            self.save_appearance();
                        }
                        if icons::tool_button(
                            ui,
                            Icon::Help,
                            self.t("帮助与关于", "Help and about"),
                        )
                        .clicked()
                        {
                            self.workspace.help_open = true;
                        }
                        if snapshot.principal.is_some() {
                            if let Some(principal) = &snapshot.principal {
                                let initial: String = principal.name.chars().take(2).collect();
                                ui.menu_button(initial, |ui| {
                                    ui.strong(&principal.name);
                                    if ui
                                        .button(self.t("账号与安全", "Account and security"))
                                        .clicked()
                                    {
                                        self.navigate(Screen::Security, snapshot);
                                        ui.close();
                                    }
                                    if ui.button(self.t("设备管理", "Login devices")).clicked()
                                    {
                                        self.navigate(Screen::Devices, snapshot);
                                        ui.close();
                                    }
                                });
                            }
                            if icons::tool_button(
                                ui,
                                Icon::Bell,
                                self.t("连接请求", "Connection requests"),
                            )
                            .clicked()
                            {
                                self.navigate(Screen::Remote, snapshot);
                                self.show_remote_requests();
                            }
                            let color = if self.connected {
                                theme::color("#17995A")
                            } else {
                                ui.visuals().weak_text_color()
                            };
                            let (dot, _) =
                                ui.allocate_exact_size(egui::vec2(8., 8.), egui::Sense::hover());
                            ui.painter().circle_filled(dot.center(), 3., color);
                            ui.small(if self.connected {
                                self.t("已连接", "Connected")
                            } else {
                                self.t("未连接", "Disconnected")
                            });
                        }
                        let mut drag_bounds = ui.available_rect_before_wrap();
                        if snapshot.principal.is_some() {
                            drag_bounds.max.x =
                                drag_bounds.max.x.min(search.left()).max(drag_bounds.min.x);
                        }
                        let drag = ui.interact(
                            drag_bounds,
                            ui.id().with("titlebar-drag"),
                            egui::Sense::click_and_drag(),
                        );
                        if drag.drag_started() {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                        if drag.double_clicked() {
                            let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
                            ui.ctx()
                                .send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                        }
                    });
                });
                if snapshot.principal.is_some()
                    && ui
                        .put(
                            search,
                            egui::Button::new(self.t("搜索设备  Ctrl K", "Search devices  Ctrl K")),
                        )
                        .clicked()
                {
                    self.workspace.search_open = true;
                }
            });
    }
}
