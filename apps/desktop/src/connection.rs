use crate::{DesktopApp, MessageTone, Screen, icons, reference_art, theme, widgets};
use eframe::egui::{self, RichText};
use nestlink_app_core::{Action, ApprovedServer, Authentication, Snapshot};
use nestlink_app_ipc::wire::Command;

fn entry_form(
    ui: &mut egui::Ui,
    standalone: bool,
    icon: crate::icons::Icon,
    title: &str,
    contents: impl FnOnce(&mut egui::Ui),
) {
    let compact = ui.ctx().content_rect().height() < 700.;
    let padding: i8 = if compact { 18 } else { 32 };
    let inset = if standalone {
        f32::from(padding) * 2. + 2.
    } else {
        0.
    };
    let width = (ui.available_width() - inset).clamp(1., 408.);
    let form = |ui: &mut egui::Ui| {
        ui.set_width(width);
        ui.spacing_mut().item_spacing.y = if compact { 5. } else { 9. };
        ui.horizontal(|ui| {
            crate::icons::badge(ui, icon, if compact { 32. } else { 40. });
            ui.label(
                RichText::new(title).font(crate::theme::heading_font(if compact {
                    23.
                } else {
                    28.
                })),
            );
        });
        ui.add_space(if compact { 2. } else { 8. });
        contents(ui);
    };
    if standalone {
        if !compact {
            ui.add_space((ui.clip_rect().height() * 0.13).min(122.));
        }
        let mut bounds = ui.available_rect_before_wrap();
        let left = bounds.center().x - (width + inset) * 0.5;
        bounds.min.x = left;
        bounds.max.x = left + width + inset;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(bounds)
                .layout(egui::Layout::top_down(egui::Align::Min)),
            |ui| widgets::surface(ui).inner_margin(padding).show(ui, form),
        );
    } else {
        ui.vertical(form);
    }
}

impl DesktopApp {
    pub(crate) fn connection_page(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let standalone = snapshot.authentication != Authentication::SignedIn;
        entry_form(
            ui,
            standalone,
            crate::icons::Icon::Server,
            self.t("连接控制中心", "Connect to a control center"),
            |ui| {
                let label = ui.label(self.t("服务器地址", "Server address"));
                let response = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.trust.origin)
                            .hint_text("https://control.example.com")
                            .desired_width(f32::INFINITY)
                            .margin(egui::vec2(12., 10.))
                            .char_limit(512),
                    )
                    .labelled_by(label.id);
                let verifying = snapshot.authentication == Authentication::VerifyingServer;
                let ready = self.connected && !self.trust.origin.trim().is_empty() && !verifying;
                let enter =
                    response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                let button = if verifying {
                    self.t("正在连接…", "Connecting…")
                } else {
                    self.t("连接服务器", "Connect to server")
                };
                if widgets::primary_button(ui, button, ready).clicked() || (enter && ready) {
                    self.clear_private_view(ui.ctx());
                    self.send(
                        snapshot,
                        Command::Connect {
                            server: ApprovedServer::from_origin(
                                self.trust.origin.trim().into(),
                                self.trust.loopback,
                            ),
                        },
                    );
                    self.screen = Screen::Remote;
                }
                if let Some(error) = snapshot
                    .server
                    .as_ref()
                    .and_then(|server| server.error.as_ref())
                {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        widgets::failure(error, self.english),
                    );
                } else if verifying {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.small(self.t("正在验证服务器身份…", "Verifying the server identity…"));
                    });
                } else {
                    ui.small(self.t(
                        "登录前将验证服务器身份。",
                        "The server identity is verified before sign-in.",
                    ));
                }
                ui.separator();
                egui::CollapsingHeader::new(self.t("本地开发设置", "Local development")).show(
                    ui,
                    |ui| {
                        ui.checkbox(
                            &mut self.trust.loopback,
                            if self.english {
                                "Allow HTTP for a local loopback server"
                            } else {
                                "允许本机回环服务器使用 HTTP"
                            },
                        );
                    },
                );
                if snapshot
                    .server
                    .as_ref()
                    .is_some_and(|server| server.verified_health.is_some())
                    && ui
                        .button(self.t("返回工作台", "Back to workspace"))
                        .clicked()
                {
                    self.screen = Screen::Remote;
                }
            },
        );
    }

    pub(crate) fn local_network_settings(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        egui::CollapsingHeader::new(self.t("连接诊断", "Connection diagnostics"))
            .show(ui, |ui| self.connection_diagnostics(ui, snapshot));
        ui.add_space(24.);
        ui.separator();
        ui.heading(self.t("本机连接设置", "Local connection settings"));
        if cfg!(windows) {
            ui.label(self.t(
                "媒体连接默认优先使用物理网卡，无需在远程控制时选择网络路径。",
                "Media connections prefer a physical interface by default. No network selection is needed for remote control.",
            ));
        }
        if let Some(command) = self.network_panel.show(ui, snapshot, self.english) {
            self.network_submission = if self.connected {
                self.bridge.submit_tracked(snapshot.generation, command)
            } else {
                None
            };
            if self.network_submission.is_none() {
                self.network_panel
                    .complete(Err(nestlink_app_core::NativeNetworkError::Unavailable));
            }
        }
    }

    fn connection_diagnostics(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let verified = snapshot
            .server
            .as_ref()
            .is_some_and(|server| server.error.is_none() && server.verified_health.is_some());
        let signed_in = verified
            && snapshot.authentication == Authentication::SignedIn
            && snapshot.principal.is_some();
        let enrolled = signed_in
            && snapshot.installation.as_ref().is_some_and(|local| {
                snapshot.devices.error.is_none()
                    && snapshot.devices.loading.is_none()
                    && snapshot.devices.data.as_ref().is_some_and(|devices| {
                        devices
                            .iter()
                            .any(|view| view.device.id == local.device_id && !view.revoked)
                    })
            });
        for (title, value) in [
            (
                self.t("控制中心", "Control center"),
                self.t(
                    if verified {
                        "身份已验证"
                    } else {
                        "等待连接并验证"
                    },
                    if verified {
                        "Identity verified"
                    } else {
                        "Connect and verify"
                    },
                ),
            ),
            (
                self.t("账号", "Account"),
                self.t(
                    if signed_in {
                        "已登录"
                    } else {
                        "等待登录"
                    },
                    if signed_in {
                        "Signed in"
                    } else {
                        "Sign in required"
                    },
                ),
            ),
            (
                self.t("此设备", "This device"),
                self.t(
                    if enrolled {
                        "服务器列表中已登记"
                    } else {
                        "尚未确认登记，请读取设备列表"
                    },
                    if enrolled {
                        "Enrolled in the server device list"
                    } else {
                        "Enrollment unconfirmed; read the device list"
                    },
                ),
            ),
        ] {
            ui.horizontal_wrapped(|ui| {
                ui.strong(title);
                ui.label(value);
            });
        }
        if let Some(error) = &snapshot.devices.error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                widgets::failure(error, self.english),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    verified && !signed_in,
                    egui::Button::new(self.t("继续登录", "Continue to sign in")),
                )
                .clicked()
            {
                self.screen = Screen::Remote;
            }
            if ui
                .add_enabled(
                    signed_in && snapshot.devices.loading.is_none(),
                    egui::Button::new(self.t("读取当前设备状态", "Read current device status")),
                )
                .clicked()
            {
                self.load(snapshot, nestlink_app_core::Page::Devices);
            }
        });
        ui.small(self.t("这里显示最近一次实际读取的结果。登记、配置保存和服务连通分别确认；连接结果在开始实际会话后显示。", "These are the last actual readback results. Enrollment, saved configuration and reachability are confirmed separately; connection results appear after starting a real session."));
        egui::CollapsingHeader::new(self.t("查看连接检查", "Connection checks")).show(ui, |ui| {
            ui.label(self.t(
                if snapshot.native_network.use_deployment_stun { "STUN：已允许当前设备使用部署地址；可达性需在实际会话中确认。" } else { "STUN：当前设备未启用部署地址发现。" },
                if snapshot.native_network.use_deployment_stun { "STUN: deployment discovery is allowed on this device; reachability is confirmed during an actual session." } else { "STUN: deployment discovery is disabled on this device." },
            ));
            if ui.add_enabled(signed_in && snapshot.native_discovery.loading.is_none(),
                egui::Button::new(self.t("读取部署 STUN 地址", "Read deployment STUN addresses"))).clicked() {
                self.load(snapshot, nestlink_app_core::Page::NativeDiscovery);
            }
            widgets::section(ui, &snapshot.native_discovery, self.english);
            if let Some(config) = &snapshot.native_discovery.data {
                if config.stun_servers.is_empty() {
                    ui.label(self.t("部署未登记 STUN 地址。", "No deployment STUN addresses are registered."));
                } else {
                    ui.small(self.t("已配置的地址 · UDP 可达性未经本次读取验证", "Configured addresses · UDP reachability untested by this read"));
                    for address in &config.stun_servers { ui.monospace(address.to_string()); }
                }
            }
            if snapshot.principal.as_ref().is_some_and(|principal| principal.is_admin) {
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(snapshot.policy.loading.is_none(), egui::Button::new(self.t("读取部署策略", "Read deployment policy"))).clicked() {
                        self.load(snapshot, nestlink_app_core::Page::Policy);
                    }
                    if ui.button(self.t("查看节点 TURN 配置", "Inspect node TURN settings")).clicked() {
                        self.navigate(Screen::Nodes, snapshot);
                    }
                });
                widgets::section(ui, &snapshot.policy, self.english);
                if let Some(view) = &snapshot.policy.data {
                    ui.label(format!("{} {} · {} · {}", self.t("策略版本", "Policy revision"), view.revision,
                        crate::management::policy_choice(&view.policy.peer_path_mode, self.english),
                        crate::management::policy_choice(&view.policy.server_forwarding, self.english)));
                }
            }
            ui.label(if snapshot.native_network.space_path.is_some() {
                self.t("空间路径：本机已保存仅直连批准。直连失败时停止。", "Space path: direct-only consent is saved locally. A failed direct connection stops.")
            } else if snapshot.native_network.route_set.is_some() {
                self.t("空间路径：本机已保存指定双中继批准；节点和会话仍需各自授权及实际可达。", "Space path: consent for the specified two relays is saved locally. Nodes and sessions still require their own authorization and actual reachability.")
            } else {
                self.t("连接路径：使用部署和本次会话策略。是否允许中继还取决于双方设备批准。", "Connection path: follows deployment and session policy. Relay use also requires both devices' consent.")
            });
            if let Some(durable) = snapshot.native_network_durable {
                ui.label(self.t(if durable { "本机配置：已确认保存。" } else { "本机配置：已应用，持久保存尚未确认。" }, if durable { "Local configuration: persistence confirmed." } else { "Local configuration: applied; persistence unconfirmed." }));
            }
            if let Some(session) = snapshot.native_session.data.as_ref().filter(|session| session.status == nestlink_app_core::NativeSessionStatus::Connected) {
                if let Some(request) = crate::remote::native_session_request(snapshot, &session.request_id, session.connection_generation) {
                    ui.label(format!("{} · {}", self.t("本次批准路径", "Approved paths for this session"), crate::remote::remote_paths(&request.paths, self.english)));
                }
                ui.label(match session.path {
                    Some(1) => self.t("当前远控：实际直连已建立。", "Current remote session: a direct connection is established."),
                    Some(2) => self.t("当前远控：实际中继连接已建立。", "Current remote session: a relayed connection is established."),
                    _ => self.t("当前远控：已连接，路径类型尚未确认。", "Current remote session: connected; path type unconfirmed."),
                });
            } else {
                ui.label(self.t("当前远控：尚无已连接会话。", "Current remote session: no connected session."));
            }
            ui.small(self.t("浏览器远控使用 WebRTC。TURN、中继、公网入口和本机服务目标分别在实际连接或发布时检查；未检查的项目没有通过状态。可先从设备发起一次已批准的远控，再查看连接诊断。", "Browser remote access uses WebRTC. TURN, relays, public ingress and local service targets are checked when actually connecting or publishing. Unchecked items have no passing status. Start an approved session from Devices, then inspect connection diagnostics."));
        });
        let mode_id = ui.make_persistent_id("setup-purpose");
        let mut mode = ui
            .ctx()
            .data_mut(|data| data.get_temp::<u8>(mode_id))
            .unwrap_or(0);
        ui.add_space(12.);
        ui.horizontal_wrapped(|ui| {
            for (value, zh, en) in [
                (0, "远程桌面", "Remote desktop"),
                (1, "私有服务", "Private services"),
                (2, "公网发布", "Public publishing"),
                (3, "空间与虚拟网络", "Spaces and virtual networks"),
            ] {
                ui.selectable_value(&mut mode, value, self.t(zh, en));
            }
        });
        ui.ctx().data_mut(|data| data.insert_temp(mode_id, mode));
        match mode {
            0 => {
                ui.label(self.t("先在双方登记设备，再选择目标发起远控。画面、输入、文件和剪贴板按本次批准的权限开放；默认远控无需虚拟网卡。", "Enroll both devices, then choose the target and request a session. Screen, input, files and clipboard use the permissions approved for that session. Ordinary remote access needs no virtual adapter."));
                if ui
                    .add_enabled(
                        signed_in,
                        egui::Button::new(self.t("打开远程桌面", "Open remote desktop")),
                    )
                    .clicked()
                {
                    self.navigate(Screen::Remote, snapshot);
                }
            }
            1 => {
                ui.label(self.t("在服务中选择私有范围，确认固定目标、允许访问的设备和本机同意。访问端通过本地代理或获准的私有 Web 入口连接；加入空间不会自动授权本机端口。", "Choose private exposure in Services and confirm the fixed target, permitted devices and local consent. Connect through a local proxy or approved private web entry. Space membership alone does not authorize local ports."));
                if ui
                    .add_enabled(
                        signed_in,
                        egui::Button::new(self.t("配置私有服务", "Configure private services")),
                    )
                    .clicked()
                {
                    self.navigate(Screen::Services, snapshot);
                }
            }
            2 => {
                ui.label(self.t("在服务中显式选择公网范围，再读取节点和入口状态并批准发布。只有实际发布就绪后才能使用公网地址；保存配置不会开启公网访问。", "Explicitly choose public exposure in Services, read the node and entry status, then approve publishing. Use the public address after actual publication is ready. Saving configuration does not enable public access."));
                if ui
                    .add_enabled(
                        signed_in,
                        egui::Button::new(self.t("配置公网服务", "Configure public services")),
                    )
                    .clicked()
                {
                    self.navigate(Screen::Services, snapshot);
                }
            }
            _ => {
                ui.label(self.t("打开网络空间，创建或加入空间、登记设备，并为已批准的远控选择空间路径。地址与名称、子网和 WireGuard 在控制中心管理。系统虚拟网卡和转发需要在运行设备上另行批准并启用。", "Open Network spaces to create or join a space, enroll a device, and select a space path for an approved remote session. Manage addresses, names, subnets and WireGuard in the control center. Approve and enable system adapters and forwarding separately on the runtime device."));
                if ui
                    .add_enabled(
                        signed_in,
                        egui::Button::new(self.t("打开网络空间", "Open network spaces")),
                    )
                    .clicked()
                {
                    self.navigate(Screen::Spaces, snapshot);
                }
                if signed_in {
                    if let Some(server) = &snapshot.server {
                        ui.hyperlink_to(
                            self.t("打开控制中心", "Open control center"),
                            &server.origin,
                        );
                    }
                } else {
                    ui.small(self.t("登录后可创建空间或接受邀请。成员角色和网络访问权限分别检查。", "Sign in to create a space or accept an invitation. Membership roles and network access permissions are checked separately."));
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    signed_in,
                    egui::Button::new(self.t("登记与管理设备", "Enroll and manage devices")),
                )
                .clicked()
            {
                self.navigate(Screen::Devices, snapshot);
            }
            if ui
                .add_enabled(
                    self.network_diagnostics.has_observations(),
                    egui::Button::new(self.t("复制连接诊断", "Copy connection diagnostics")),
                )
                .clicked()
                && let Ok(report) = serde_json::to_string_pretty(&self.network_diagnostics.export())
            {
                ui.ctx().copy_text(report);
            }
        });
    }

    pub(crate) fn sign_in_page(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        if ui.available_width() < 690. {
            self.sign_in_form(ui, snapshot, true);
            return;
        }
        let width = ui.available_width();
        let height = (ui.clip_rect().height() - 14.).max(434.);
        let form_width = width * 0.5;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.;
            widgets::fixed_region(
                ui,
                "sign-in-brand",
                egui::vec2(width - form_width, height),
                |ui| {
                    let rect = ui.max_rect();
                    reference_art::gradient(
                        ui.painter(),
                        rect,
                        18.,
                        theme::color("#2C1F6B"),
                        theme::color("#1A1442"),
                    );
                    egui::Frame::new().inner_margin(28).show(ui, |ui| {
                        ui.visuals_mut().override_text_color = Some(egui::Color32::WHITE);
                        ui.horizontal(|ui| {
                            let (logo, _) =
                                ui.allocate_exact_size(egui::vec2(34., 34.), egui::Sense::hover());
                            icons::brand(ui, logo);
                            ui.strong("NestLink");
                        });
                        ui.add_space(20.);
                        let art_width = ui.available_width();
                        let (art, _) = ui.allocate_exact_size(
                            egui::vec2(art_width, (height * 0.35).clamp(110., 250.)),
                            egui::Sense::hover(),
                        );
                        let art = egui::Rect::from_min_max(
                            art.min + egui::vec2(art_width * 0.25, 0.),
                            art.max,
                        );
                        reference_art::screen(ui.painter(), art, 0, true);
                        ui.add_space((height * 0.12 - 35.).max(10.));
                        ui.label(
                            RichText::new(
                                self.t("随时连接你的电脑。", "Your computers, within reach."),
                            )
                            .font(theme::heading_font(30.)),
                        );
                        ui.label(self.t(
                            "远程桌面、文件传输和内网穿透。",
                            "Remote desktop, file transfer and tunnels.",
                        ));
                        ui.add_space(6.);
                        for (icon, zh, en) in [
                            (icons::Icon::Monitor, "远程桌面", "Remote desktop"),
                            (icons::Icon::Files, "文件传输", "File transfer"),
                            (icons::Icon::Share, "内网穿透", "Tunnels"),
                        ] {
                            ui.horizontal(|ui| {
                                let (item, _) = ui.allocate_exact_size(
                                    egui::vec2(18., 18.),
                                    egui::Sense::hover(),
                                );
                                icons::paint(ui, icon, item.center(), 16., egui::Color32::WHITE);
                                ui.label(self.t(zh, en));
                            });
                        }
                    });
                },
            );
            widgets::fixed_region(ui, "sign-in-form", egui::vec2(form_width, height), |ui| {
                ui.painter()
                    .rect_filled(ui.max_rect(), 18., ui.visuals().window_fill);
                ui.add_space((height - 500.).max(0.) * 0.5 + 12.);
                let mut bounds = ui.available_rect_before_wrap().shrink2(egui::vec2(20., 0.));
                let center = bounds.center().x;
                let half_width = bounds.width().min(408.) * 0.5;
                bounds.min.x = center - half_width;
                bounds.max.x = center + half_width;
                ui.scope_builder(egui::UiBuilder::new().max_rect(bounds), |ui| {
                    self.sign_in_form(ui, snapshot, false);
                });
            });
        });
    }

    fn sign_in_form(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot, standalone: bool) {
        entry_form(
            ui,
            standalone,
            crate::icons::Icon::Account,
            self.t("登录 NestLink", "Sign in to NestLink"),
            |ui| {
                let change_server = ui
                    .horizontal(|ui| {
                        ui.spacing_mut().interact_size.y = 22.;
                        ui.small(self.t("当前控制中心", "Current control center"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = self.t("连接其他服务器", "Connect to another server");
                            let text = RichText::new(label).color(ui.visuals().hyperlink_color);
                            ui.add(egui::Button::new(text).frame(false)).clicked()
                        })
                        .inner
                    })
                    .inner;
                if change_server {
                    self.credentials.clear();
                    self.screen = Screen::Server;
                    self.set_message(
                        self.t("请输入新的服务器地址。", "Enter the new server address.")
                            .into(),
                        MessageTone::Neutral,
                    );
                    return;
                }
                if let Some(server) = &snapshot.server {
                    ui.add(egui::Label::new(RichText::new(&server.origin).strong()).truncate())
                        .on_hover_text(&server.origin);
                }
                ui.separator();
                widgets::field(
                    ui,
                    self.t("账号", "Account"),
                    &mut self.credentials.username,
                    128,
                );
                widgets::secret_field(
                    ui,
                    self.t("密码", "Password"),
                    &mut self.credentials.password,
                    "password",
                    self.generation,
                    1024,
                );
                ui.checkbox(
                    &mut self.credentials.remember_login,
                    if self.english {
                        "Keep me signed in on this device"
                    } else {
                        "在此设备保持登录"
                    },
                );
                let signing_in = snapshot.authentication == Authentication::SigningIn;
                let ready = self.connected
                    && !signing_in
                    && !self.credentials.username.trim().is_empty()
                    && !self.credentials.password.is_empty();
                let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                let button = if signing_in {
                    self.t("正在登录…", "Signing in…")
                } else {
                    self.t("登录", "Sign in")
                };
                if widgets::primary_button(ui, button, ready).clicked() || (enter && ready) {
                    let preference = self.directory.join("remember-login.json");
                    let remember: &[u8] = if self.credentials.remember_login {
                        b"true"
                    } else {
                        b"false"
                    };
                    if nestlink_platform_security::replace_private_metadata(&preference, remember)
                        .is_err()
                    {
                        self.set_message(
                            self.t("无法保存登录设置，请检查本机数据目录。", "Could not save the sign-in setting. Check the local data directory.").into(),
                            MessageTone::Danger,
                        );
                        return;
                    }
                    let action = Action::SignIn {
                        username: self.credentials.username.trim().into(),
                        password: widgets::take_secret(&mut self.credentials.password),
                        factor: None,
                    };
                    widgets::clear_secret_widgets(ui.ctx(), self.generation);
                    self.action(snapshot, action);
                }
                if signing_in {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.small(self.t("正在验证账号…", "Verifying your account…"));
                    });
                }
                if let Some(error) = &snapshot.authentication_error {
                    egui::ScrollArea::vertical()
                        .id_salt("sign-in-error")
                        .max_height(56.)
                        .show(ui, |ui| {
                            ui.colored_label(
                                ui.visuals().error_fg_color,
                                widgets::failure(error, self.english),
                            );
                        });
                }
            },
        );
    }
}
