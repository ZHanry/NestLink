#![allow(clippy::expect_used)]
use super::*;
use eframe::App;
use nestlink_app_core::{InstallationView, ServerView};
use nestlink_protocol::api::{DeviceDescriptor, DeviceView, HealthResponse, Principal};
use std::{collections::HashMap, sync::Arc};

struct Workspace {
    context: egui::Context,
    app: DesktopApp,
    nodes: HashMap<egui::accesskit::NodeId, egui::accesskit::Node>,
    root: Option<egui::accesskit::NodeId>,
    review: crate::layout_review::ReviewCapture,
    last_output: Option<egui::FullOutput>,
    session_surface: bool,
    session_action: RemoteViewportAction,
}

#[test]
fn export_synthetic_desktop_review_frames() {
    let Some(directory) = std::env::var_os("NESTLINK_UI_REVIEW_DIR") else {
        return;
    };
    let directory = PathBuf::from(directory);
    std::fs::create_dir_all(&directory).expect("review directory");
    // Entry screens are product surfaces too. Export their actual outer frame,
    // not an isolated form which could miss content accidentally appended below.
    for (name, verified, failed) in [
        ("connect", false, false),
        ("signin", true, false),
        ("signin-error", true, true),
    ] {
        for (mode, size, dark) in [
            ("light", egui::vec2(1440., 960.), false),
            ("dark", egui::vec2(1440., 960.), true),
            ("small", egui::vec2(760., 560.), false),
        ] {
            let mut snapshot = enrolled_snapshot();
            snapshot.authentication = Authentication::SignedOut;
            snapshot.principal = None;
            if !verified {
                snapshot.server = None;
            }
            if failed {
                snapshot.authentication_error = Some(nestlink_app_core::Failure {
                    kind: nestlink_app_core::FailureKind::SignInRequired,
                    status: Some(401),
                    code: None,
                });
            }
            let mut workspace = Workspace::new(snapshot);
            workspace.app.screen = if verified {
                Screen::Remote
            } else {
                Screen::Server
            };
            workspace.app.dark = dark;
            theme::apply(&workspace.context, &workspace.app.tokens, dark);
            for _ in 0..24 {
                workspace.frame(size, vec![]);
            }
            workspace.review.write(
                &workspace.context,
                workspace.last_output.as_ref().expect("entry output"),
                &directory.join(format!("{name}-{mode}.json")),
            );
        }
    }
    for (name, screen) in [
        ("remote", Screen::Remote),
        ("tunnels", Screen::Services),
        ("spaces", Screen::Spaces),
        ("logins", Screen::Devices),
        ("security", Screen::Security),
        ("accounts", Screen::Accounts),
        ("policy", Screen::Network),
        ("nodes", Screen::Nodes),
        ("audit", Screen::Audit),
        ("settings", Screen::Server),
    ] {
        for (mode, size, dark) in [
            ("light", egui::vec2(1440., 960.), false),
            ("dark", egui::vec2(1440., 960.), true),
            ("small", egui::vec2(760., 560.), false),
        ] {
            let snapshot = review_snapshot();
            let mut workspace = Workspace::new(snapshot.clone());
            workspace.app.space_panel.select_review_space(&snapshot);
            workspace.app.screen = screen;
            workspace.app.remote.host_device_id = snapshot
                .devices
                .data
                .as_ref()
                .and_then(|devices| devices.get(1))
                .map(|view| view.device.id.clone());
            workspace.app.dark = dark;
            theme::apply(&workspace.context, &workspace.app.tokens, dark);
            for _ in 0..24 {
                workspace.frame(size, vec![]);
            }
            workspace.review.write(
                &workspace.context,
                workspace.last_output.as_ref().expect("rendered output"),
                &directory.join(format!("{name}-{mode}.json")),
            );
        }
    }
    for (mode, size, dark) in [
        ("light", egui::vec2(1440., 960.), false),
        ("dark", egui::vec2(1440., 960.), true),
        ("small", egui::vec2(760., 560.), false),
    ] {
        let mut workspace = session_workspace();
        workspace.app.dark = dark;
        theme::apply(&workspace.context, &workspace.app.tokens, dark);
        for _ in 0..24 {
            workspace.frame(size, vec![]);
        }
        workspace.review.write(
            &workspace.context,
            workspace.last_output.as_ref().expect("session output"),
            &directory.join(format!("session-{mode}.json")),
        );
    }
    for (name, dialog) in [
        ("quota", 0),
        ("retention", 1),
        ("account-create", 2),
        ("password", 3),
    ] {
        let snapshot = review_snapshot();
        let mut workspace = Workspace::new(snapshot.clone());
        workspace.app.screen = match dialog {
            1 => Screen::Audit,
            2 => Screen::Accounts,
            3 => Screen::Security,
            _ => Screen::Network,
        };
        match dialog {
            0 => {
                workspace.app.workspace.quota_draft =
                    snapshot.relay_quota.data.as_ref().map(|q| **q)
            }
            1 => workspace.app.workspace.retention_draft = Some((1, 2_592_000)),
            2 => workspace.app.workspace.account_create_open = true,
            _ => workspace.app.workspace.password_open = true,
        }
        for _ in 0..24 {
            workspace.frame(egui::vec2(760., 560.), vec![]);
        }
        workspace.review.write(
            &workspace.context,
            workspace.last_output.as_ref().expect("rendered output"),
            &directory.join(format!("dialog-{name}.json")),
        );
    }
    for (name, screen, control) in [
        ("remote-files", Screen::Remote, "文件传输"),
        ("remote-host", Screen::Remote, "本机访问"),
        ("remote-sessions", Screen::Remote, "会话记录"),
        ("space-members", Screen::Spaces, "空间成员"),
        ("space-network", Screen::Spaces, "受管网络"),
        ("space-grants", Screen::Spaces, "服务授权"),
        ("dialog-space-create", Screen::Spaces, "创建空间"),
        ("dialog-space-join", Screen::Spaces, "加入空间"),
        ("dialog-space-device", Screen::Spaces, "添加设备"),
    ] {
        let snapshot = review_snapshot();
        let mut workspace = Workspace::new(snapshot.clone());
        workspace.app.space_panel.select_review_space(&snapshot);
        workspace.app.screen = screen;
        let size = egui::vec2(1440., 960.);
        for _ in 0..24 {
            workspace.frame(size, vec![]);
        }
        workspace.click(size, control);
        for _ in 0..24 {
            workspace.frame(size, vec![]);
        }
        workspace.review.write(
            &workspace.context,
            workspace.last_output.as_ref().expect("rendered output"),
            &directory.join(format!("{name}.json")),
        );
    }
}

#[test]
fn entry_screens_do_not_render_setup_or_authenticated_settings() {
    for verified in [false, true] {
        for english in [false, true] {
            for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
                let mut snapshot = enrolled_snapshot();
                snapshot.authentication = Authentication::SignedOut;
                if verified {
                    snapshot.authentication_error = Some(nestlink_app_core::Failure {
                        kind: nestlink_app_core::FailureKind::SignInRequired,
                        status: Some(401),
                        code: None,
                    });
                }
                // A stale cached principal must not expose the settings page.
                if !verified {
                    snapshot.server = None;
                }
                let mut workspace = Workspace::new(snapshot);
                workspace.app.screen = if verified {
                    Screen::Remote
                } else {
                    Screen::Server
                };
                workspace.app.english = english;
                for _ in 0..5 {
                    workspace.frame(size, vec![]);
                }
                for label in [
                    "配置向导与运行状态",
                    "Setup and current status",
                    "本机连接设置",
                    "Local connection settings",
                    "常规设置",
                    "General",
                ] {
                    assert!(workspace.bounds(label).is_empty(), "entry leaked {label}");
                }
                let primary = match (verified, english) {
                    (false, false) => "连接服务器",
                    (false, true) => "Connect to server",
                    (true, false) => "登录",
                    (true, true) => "Sign in",
                };
                let bounds = workspace.bounds(primary);
                let entry_viewport =
                    egui::Rect::from_min_max(egui::pos2(0., 40.), egui::pos2(size.x, size.y - 30.));
                assert_eq!(bounds.len(), 1, "entry primary action: {primary}");
                assert!(
                    entry_viewport.contains_rect(bounds[0]),
                    "entry primary action is clipped: {bounds:?}"
                );
                if verified {
                    for (label, is_label) in [
                        (
                            if english {
                                "Change server"
                            } else {
                                "更换服务器"
                            },
                            false,
                        ),
                        (
                            if english {
                                "Sign in again; the session is no longer valid. (HTTP 401)"
                            } else {
                                "登录已失效，请重新登录。 (HTTP 401)"
                            },
                            true,
                        ),
                    ] {
                        let bounds = if is_label {
                            workspace.label_bounds(label)
                        } else {
                            workspace.bounds(label)
                        };
                        assert_eq!(bounds.len(), 1, "missing entry recovery control: {label}");
                        assert!(
                            entry_viewport.contains_rect(bounds[0]),
                            "entry recovery control is clipped: {label} {bounds:?}"
                        );
                    }
                }
            }
        }
    }
}

/// Synthetic presentation fixtures only; never loaded by the production app.
fn review_snapshot() -> Snapshot {
    use serde_json::{from_value, json};
    let mut snapshot = enrolled_snapshot();
    snapshot.security.data=Some(Arc::new(from_value(json!({"principal":snapshot.principal,"session_management_available":true,"sessions":[
        {"session_id":"session","device_name":"我的工作电脑","client":"Windows desktop","platform":"Windows","created_at":1793900000_u64,"last_active_at":1793930000_u64,"expires_at":1794000000_u64,"current":true},
        {"session_id":"browser-session","device_name":"办公室浏览器","client":"Web","platform":"Windows","created_at":1793800000_u64,"last_active_at":1793929000_u64,"expires_at":1794000000_u64,"current":false}
    ]})).expect("review login data")));
    snapshot.accounts.data = Some(Arc::new(
        from_value(json!([
            {"id":"account","name":"Admin","is_admin":true,"disabled":false},
            {"id":"member","name":"工作账号","is_admin":false,"disabled":false},
            {"id":"old-member","name":"已停用账号","is_admin":false,"disabled":true}
        ]))
        .expect("review accounts"),
    ));
    snapshot.policy.data=Some(Arc::new(from_value(json!({"revision":1,"policy":{"server_forwarding":"deny","peer_path_mode":"direct_preferred","public_ingress":"disabled"}})).expect("review policy")));
    snapshot.path_limits.data = Some(Arc::new(vec![]));
    snapshot.relay_quota.data=Some(Arc::new(from_value(json!({"revision":1,"limits":{"max_allocations":32,"max_account_endpoints":64,"bytes_per_second":10485760,"bytes_per_allocation":1073741824}})).expect("review quota")));
    snapshot.relay_usage.data=Some(Arc::new(from_value(json!({"runtime_id":"review","report_sequence":4,"quota_revision":1,"allocations":3,"endpoints":6,"admitted_bytes":268435456,"closed_allocations":2})).expect("review usage")));
    snapshot.nodes.data=Some(Arc::new(from_value(json!([
        {"node":{"id":"entry-a","name":"华东入口","public_key":"","roles":[2],"max_connections":256,"bytes_per_second":10485760},"revoked":false,"last_issued_at_unix_ms":1793930000000_u64,"runtime_id":"a","runtime_generation":3},
        {"node":{"id":"relay-b","name":"备用中继","public_key":"","roles":[1],"max_connections":128,"bytes_per_second":5242880},"revoked":false,"last_issued_at_unix_ms":1793930000000_u64,"runtime_id":"b","runtime_generation":1},
        {"node":{"id":"retired-c","name":"已撤销节点","public_key":"","roles":[1],"max_connections":128,"bytes_per_second":5242880},"revoked":true,"last_issued_at_unix_ms":1793930000000_u64,"runtime_id":null,"runtime_generation":0}
    ])).expect("review nodes")));
    snapshot.audit.data=Some(Arc::new(from_value(json!({"entries":[
        {"sequence":2,"event":"login_revoked","resource_id":"browser-session","security_epoch":1,"created_at_unix_ms":1793930000000_u64,"actor":{"kind":"management","account_id":"account","session_id":"session"}},
        {"sequence":1,"event":"device_enrolled","resource_id":"工作电脑","security_epoch":1,"created_at_unix_ms":1793920000000_u64,"actor":{"kind":"management","account_id":"account","session_id":"session"}}
    ],"security_epoch":1,"next_sequence":2,"high_watermark":2,"pruned_through":0,"history_pruned":false,"more":false})).expect("review audit")));
    snapshot.audit_retention.data=Some(Arc::new(from_value(json!({"revision":1,"retention_seconds":2592000,"high_watermark":2,"pruned_through":0,"last_cleanup_at_unix_ms":1793930000000_u64})).expect("review retention")));
    let space = json!({"space_id":"review-space","deployment_id":"deployment","authority_public_key":"","name":"我的工作空间","archived":false,"revision":1,"policy_epoch":1,"observed_at_unix_ms":1793930000000_u64,"role":"owner","member_epoch":1});
    snapshot.spaces.data = Some(Arc::new(from_value(json!([space])).expect("review spaces")));
    snapshot.space_context = "synthetic-review".into();
    snapshot.selected_space.data=Some(Arc::new(from_value(json!({"space":space,"members":[{"account_id":"account","name":"Admin","role":"owner","member_epoch":1,"active":true}],"devices":[{"installation_id":"00000000-0000-4000-8000-000000000001","account_id":"account","name":"我的工作电脑","role":"member","membership_epoch":1,"active":true}],"invitations":[],"next_member":null,"next_device":null,"next_invitation":null})).expect("review space details")));
    snapshot.services.data=Some(Arc::new(from_value(json!({"security_epoch":1,"services":[{"id":"review-service","account_id":"account","management_session_id":"session","revision":1,"definition":{"name":"项目文档","host_device_id":"00000000-0000-4000-8000-000000000001","edge_node_id":"entry-a","requested_ingress":{"protocol":"https","hostname":"docs.example.test"},"allowed_sources":[{"address":"192.0.2.0","prefix":24}],"limits":{"maximum_connections":16,"bytes_per_second":1048576,"maximum_bytes":1073741824,"idle_timeout_seconds":60}},"definition_sha256":"","approval":"pending","target_id":null,"target_sha256":null,"approval_expires_at_unix_ms":null,"publication":"not_published"}],"next_id":null,"more":false})).expect("review services")));
    snapshot
}

#[test]
fn native_status_and_expanded_navigation_fit_supported_window_sizes() {
    for size in [
        egui::vec2(760., 560.),
        egui::vec2(1000., 640.),
        egui::vec2(1440., 960.),
    ] {
        for scale in [1., 1.25, 1.5] {
            for english in [false, true] {
                let mut workspace = Workspace::new(enrolled_snapshot());
                workspace.app.english = english;
                workspace.context.set_pixels_per_point(scale);
                for _ in 0..5 {
                    workspace.frame(size, vec![]);
                }
                let frame = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
                for label in [
                    concat!("v", env!("CARGO_PKG_VERSION")),
                    if english { "Audit log" } else { "审计记录" },
                ] {
                    let bounds = if label.starts_with('v') {
                        workspace.label_bounds(label)
                    } else {
                        workspace.bounds(label)
                    };
                    assert_eq!(bounds.len(), 1, "missing {label}");
                    assert!(
                        frame.contains_rect(bounds[0]),
                        "{label} outside {size:?}: {bounds:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn approved_navigation_exposes_admin_and_files_stay_inside_remote_desktop() {
    let mut snapshot = enrolled_snapshot();
    let hosts = Arc::get_mut(snapshot.devices.data.as_mut().expect("fixture devices"))
        .expect("exclusive device fixture");
    hosts[1]
        .device
        .capabilities
        .push(nestlink_protocol::files::FILE_SESSION_CAPABILITY.to_owned());
    let host_id = hosts[1].device.id.clone();
    let mut workspace = Workspace::new(snapshot);
    workspace.app.bridge.layout_enable_commands();
    let size = egui::vec2(1280., 900.);
    for _ in 0..5 {
        workspace.frame(size, vec![]);
    }
    let status = workspace.label_bounds(concat!("v", env!("CARGO_PKG_VERSION")));
    assert_eq!(status.len(), 1);
    assert!(
        egui::Rect::from_min_size(egui::Pos2::ZERO, size).contains_rect(status[0]),
        "status outside native frame: {status:?}"
    );
    for label in ["账号管理", "网络策略与配额", "转发节点", "审计记录"] {
        assert_eq!(
            workspace.bounds(label).len(),
            1,
            "missing expanded admin entry: {label}"
        );
    }
    assert!(workspace.bounds("更多").is_empty());
    workspace.click(size, "设备信息");
    workspace.click(size, "文件传输");
    assert!(workspace.bounds("发起连接").is_empty());
    workspace.click(size, "Test computer 2");
    workspace.frame(size, vec![]);
    assert_eq!(
        workspace.app.remote.host_device_id.as_deref(),
        Some(host_id.as_str()),
        "file workspace did not select its host"
    );
    workspace.click(size, "上传文件");
    let snapshot = workspace.app.bridge.snapshot();
    let host = snapshot
        .devices
        .data
        .as_ref()
        .and_then(|hosts| hosts.iter().find(|host| host.device.id == host_id));
    assert_eq!(
        workspace.app.remote.request_permissions(host),
        Some(vec![
            nestlink_protocol::Permission::FileRead as i32,
            nestlink_protocol::Permission::FileWrite as i32
        ]),
        "file controls did not update the request scope"
    );
    workspace.click(size, "请求文件传输");
    let scope = std::iter::from_fn(|| workspace.app.bridge.layout_submission())
        .find_map(|(_, command)| match command {
            Command::Submit {
                action:
                    Action::RequestRemote {
                        host_device_id,
                        permissions,
                        ..
                    },
            } if host_device_id == host_id => Some(permissions),
            _ => None,
        })
        .expect("file entry submitted an actual request for the selected host");
    assert_eq!(
        scope,
        vec![
            nestlink_protocol::Permission::FileRead as i32,
            nestlink_protocol::Permission::FileWrite as i32
        ]
    );
}

#[test]
fn account_login_devices_keep_aligned_cards_without_identity_actions() {
    let mut snapshot = enrolled_snapshot();
    snapshot.security.data = Some(Arc::new(nestlink_protocol::api::MeResponse {
        principal: snapshot.principal.clone().expect("principal"),
        sessions: vec![nestlink_protocol::api::LoginSessionView {
            session_id: "00000000-0000-4000-8000-000000000080".into(),
            device_name: Some("My login workstation".into()),
            client: Some("Windows desktop".into()),
            platform: Some("Windows".into()),
            created_at: None,
            last_active_at: None,
            expires_at: u64::MAX,
            current: true,
        }],
        session_management_available: true,
    }));
    let security = Arc::get_mut(snapshot.security.data.as_mut().expect("security"))
        .expect("exclusive security fixture");
    let mut other = security.sessions[0].clone();
    other.session_id = "00000000-0000-4000-8000-000000000081".into();
    other.device_name = Some("Long browser device name ".repeat(30));
    other.client = Some("Web browser".into());
    other.current = false;
    other.created_at = Some(1_800_000_000);
    other.last_active_at = Some(1_800_000_100);
    security.sessions.push(other);
    for size in [egui::vec2(1280., 900.), egui::vec2(1440., 960.)] {
        let mut workspace = Workspace::new(snapshot.clone());
        workspace.app.screen = Screen::Devices;
        for _ in 0..5 {
            workspace.frame(size, vec![]);
        }
        assert_eq!(workspace.label_bounds("My login workstation").len(), 1);
        let details = workspace.bounds("登录详情");
        assert_eq!(details.len(), 2);
        assert!(
            (details[0].top() - details[1].top()).abs() < 0.5,
            "current badge or long name moved actions: {details:?}"
        );
        let signed_in = workspace.label_bounds("登录时间");
        assert_eq!(signed_in.len(), 2);
        assert!(
            (signed_in[0].top() - signed_in[1].top()).abs() < 0.5,
            "facts lost their baseline: {signed_in:?}"
        );
        let mut visible_facts = 0;
        for shape in &workspace.last_output.as_ref().expect("card output").shapes {
            let egui::Shape::Text(text) = &shape.shape else {
                continue;
            };
            let value = text.galley.text();
            if matches!(value, "登录时间" | "最近活动" | "未记录") || value.ends_with(" UTC")
            {
                let bounds = text.galley.rect.translate(text.pos.to_vec2());
                assert!(
                    shape.clip_rect.expand(0.5).contains_rect(bounds),
                    "card fact text is clipped: {value}: {bounds:?} in {:?}",
                    shape.clip_rect
                );
                visible_facts += 1;
            }
        }
        assert_eq!(
            visible_facts, 8,
            "both cards must paint all fact labels and values"
        );
        for action in ["退出登录", "退出此设备"] {
            let bounds = workspace.bounds(action);
            assert_eq!(bounds.len(), 1);
            assert!((bounds[0].top() - details[0].top()).abs() < 0.5);
            assert!(egui::Rect::from_min_size(egui::Pos2::ZERO, size).contains_rect(bounds[0]));
        }
        assert!(workspace.bounds("登记").is_empty());
        assert!(workspace.bounds("撤销").is_empty());
    }
}

fn session_workspace() -> Workspace {
    let snapshot = independent_offline_snapshot();
    let mut workspace = Workspace::new(snapshot);
    workspace.session_surface = true;
    workspace.app.remote_viewport_target = Some(RemoteViewportTarget {
        request_id: "00000000-0000-4000-8000-000000000030".into(),
        connection_generation: 4,
    });
    workspace
}

#[test]
fn session_toolbar_keeps_disconnect_visible_and_tools_do_not_submit_commands() {
    for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
        for dark in [false, true] {
            for english in [false, true] {
                let mut workspace = session_workspace();
                workspace.app.dark = dark;
                workspace.app.english = english;
                theme::apply(&workspace.context, &workspace.app.tokens, dark);
                workspace.app.bridge.layout_enable_commands();
                for _ in 0..5 {
                    workspace.frame(size, vec![]);
                }
                // The normal notice loop polls clipboard authorization on session attach.
                // Consume only that read-only initialization before testing tool clicks.
                let initial = workspace.app.bridge.layout_submission();
                assert!(matches!(
                    initial,
                    Some((_, Command::GetNativeClipboardStatus))
                ));
                assert!(workspace.app.bridge.layout_submission().is_none());
                let disconnect = if english { "Disconnect" } else { "断开" };
                let route = if english {
                    "Connected · Direct"
                } else {
                    "已连接 · 直连"
                };
                assert_eq!(workspace.label_bounds(route).len(), 1);
                let baseline = workspace.bounds(disconnect);
                assert_eq!(baseline.len(), 1);
                assert!(
                    egui::Rect::from_min_size(egui::Pos2::ZERO, size).contains_rect(baseline[0])
                );
                assert!(baseline[0].right() > size.x - 32.);
                assert!(baseline[0].bottom() < 72.);
                for (zh, en, tool) in [
                    ("会话文件", "Session files", 1),
                    ("会话剪贴板", "Session clipboard", 2),
                    ("选择显示器", "Choose display", 3),
                    ("键鼠控制", "Keyboard and mouse", 4),
                    ("会话音频", "Session audio", 5),
                    ("会话设置", "Session settings", 0),
                ] {
                    workspace.click(size, if english { en } else { zh });
                    assert!(workspace.app.remote_tools_open);
                    assert_eq!(workspace.app.workspace.remote_session_tool, tool);
                    assert!(!workspace.app.native_control_enabled);
                    assert_eq!(
                        workspace.bounds(disconnect),
                        baseline,
                        "opening tools moved disconnect"
                    );
                }
                assert!(
                    workspace.app.bridge.layout_submission().is_none(),
                    "presentation tools must not submit session actions"
                );
                workspace.click(size, disconnect);
                assert!(
                    workspace.session_action == RemoteViewportAction::Close,
                    "disconnect must use the existing cleanup action"
                );
            }
        }
    }
}

fn independent_offline_snapshot() -> Snapshot {
    let mut snapshot = Snapshot::default();
    let request_id = "00000000-0000-4000-8000-000000000030".to_owned();
    snapshot.native_session.data = Some(Arc::new(nestlink_app_core::NativeSessionView {
        request_id: request_id.clone(),
        connection_generation: 4,
        lease_sequence: 2,
        status: NativeSessionStatus::Connected,
        host_view_authorized: false,
        path: Some(1),
        quality: None,
        recovery_chain_origin_generation: None,
        stop_reason: None,
        stop_effects: None,
        cleanup: None,
        failure: None,
    }));
    snapshot.native_offline = Some(nestlink_app_core::NativeOfflineView {
        space_id: "00000000-0000-4000-8000-000000000031".into(),
        bundle_id: "00000000-0000-4000-8000-000000000032".into(),
        request_id,
        connection_generation: 4,
        is_host: false,
        operations: vec![nestlink_protocol::offline::OfflineRemoteOperation::View],
        transport: nestlink_app_core::NativeOfflineTransport::Quic,
        status: NativeSessionStatus::Connected,
        budget: nestlink_app_core::NativeOfflineBudget {
            remaining_bytes: 8192,
            remaining_file_write_bytes: 0,
            connection_attempts: 2,
            remaining_lifetime_ms: 30000,
            stopped: false,
        },
        stop_reason: None,
        cleanup: None,
        failure: None,
    });
    snapshot
}

fn native_recovery_snapshot() -> Snapshot {
    let mut snapshot = enrolled_snapshot();
    snapshot.native_session = independent_offline_snapshot().native_session;
    let session = Arc::make_mut(
        snapshot
            .native_session
            .data
            .as_mut()
            .expect("native session"),
    );
    session.connection_generation = 9;
    session.status = NativeSessionStatus::Establishing;
    session.stop_reason = Some(nestlink_app_core::NativeSessionStopReason::NetworkChanged);
    session.cleanup = Some(NativeSessionCleanup::Succeeded);
    snapshot
}

#[test]
fn native_recovery_without_a_public_operation_exposes_an_exact_stop_action() {
    let snapshot = native_recovery_snapshot();
    assert!(snapshot.native_session.loading.is_none());
    let mut workspace = Workspace::new(snapshot);
    workspace.app.bridge.layout_enable_commands();
    let size = egui::vec2(1280., 1000.);
    for _ in 0..3 {
        workspace.frame(size, vec![]);
    }
    workspace.click(size, "会话记录");
    assert_eq!(workspace.label_bounds("正在恢复连接").len(), 1);
    assert_eq!(workspace.bounds("停止恢复").len(), 1);
    assert!(workspace.bounds("取消连接").is_empty());
    workspace.click(size, "停止恢复");
    let mut stopped = 0;
    while let Some((_, command)) = workspace.app.bridge.layout_submission() {
        assert!(!matches!(command, Command::Cancel { .. }));
        if let Command::Submit {
            action:
                Action::StopNativeSession {
                    request_id,
                    connection_generation,
                },
        } = command
        {
            assert_eq!(request_id, "00000000-0000-4000-8000-000000000030");
            assert_eq!(connection_generation, 9);
            stopped += 1;
        }
    }
    assert_eq!(stopped, 1);
}

#[test]
fn native_recovery_window_releases_old_state_follows_only_receipt_and_closes_the_successor() {
    let mut initial = native_recovery_snapshot();
    let session = Arc::make_mut(initial.native_session.data.as_mut().expect("session"));
    session.status = NativeSessionStatus::Connected;
    session.stop_reason = None;
    session.cleanup = None;
    let mut workspace = Workspace::new(initial.clone());
    workspace.app.bridge.layout_enable_commands();
    workspace
        .app
        .bridge
        .layout_runtime_id(Some("original-runtime".into()));
    let original = RemoteViewportTarget {
        request_id: "00000000-0000-4000-8000-000000000030".into(),
        connection_generation: 9,
    };
    workspace
        .app
        .open_remote_viewport(&initial, original.clone());
    workspace.app.native_control_enabled = true;
    workspace.app.native_pressed_keys.insert(4);
    workspace.app.native_pressed_buttons.insert(1);
    workspace.app.video_sequence = 42;
    let mut successor = initial.clone();
    let session = Arc::make_mut(successor.native_session.data.as_mut().expect("session"));
    session.connection_generation = 10;
    workspace.app.follow_recovered_viewport(&successor);
    assert_eq!(
        workspace
            .app
            .remote_viewport_target
            .as_ref()
            .expect("target")
            .connection_generation,
        9
    );
    Arc::make_mut(successor.native_session.data.as_mut().expect("session"))
        .recovery_chain_origin_generation = Some(9);
    workspace.app.follow_recovered_viewport(&successor);
    assert_eq!(
        workspace
            .app
            .remote_viewport_target
            .as_ref()
            .expect("target")
            .connection_generation,
        10
    );
    assert!(!workspace.app.native_control_enabled);
    assert!(workspace.app.native_pressed_keys.is_empty());
    assert!(workspace.app.native_pressed_buttons.is_empty());
    assert!(workspace.app.video_binding.is_none());
    assert!(workspace.app.video_texture.is_none());
    assert_eq!(workspace.app.video_sequence, 0);
    assert!(workspace.app.remote_tools_open);
    workspace.app.follow_recovered_viewport(&initial);
    assert_eq!(
        workspace
            .app
            .remote_viewport_target
            .as_ref()
            .expect("target")
            .connection_generation,
        10
    );
    while workspace.app.bridge.layout_submission().is_some() {}
    let mut recovering = successor.clone();
    let session = Arc::make_mut(recovering.native_session.data.as_mut().expect("session"));
    session.status = NativeSessionStatus::Establishing;
    session.stop_reason = Some(nestlink_app_core::NativeSessionStopReason::NetworkChanged);
    session.cleanup = Some(NativeSessionCleanup::Succeeded);
    workspace.app.begin_remote_viewport_close(&recovering);
    assert_eq!(
        workspace
            .app
            .remote_window_cleanup
            .as_ref()
            .expect("close owner")
            .target
            .connection_generation,
        10
    );
    let (old_stop, command) = workspace
        .app
        .bridge
        .layout_submission()
        .expect("old generation stop");
    assert!(matches!(
        command,
        Command::Submit {
            action: Action::StopNativeSession {
                connection_generation: 10,
                ..
            }
        }
    ));
    let mut late = successor;
    let session = Arc::make_mut(late.native_session.data.as_mut().expect("session"));
    session.connection_generation = 11;
    session.recovery_chain_origin_generation = Some(10);
    workspace.app.follow_recovered_viewport(&late);
    assert_eq!(
        workspace
            .app
            .remote_viewport_target
            .as_ref()
            .expect("closing target")
            .connection_generation,
        10
    );
    Arc::make_mut(late.native_session.data.as_mut().expect("session"))
        .recovery_chain_origin_generation = Some(9);
    workspace.app.follow_recovered_viewport(&late);
    assert_eq!(
        workspace
            .app
            .remote_window_cleanup
            .as_ref()
            .expect("proved closing successor")
            .target
            .connection_generation,
        11
    );
    let (current_stop, command) = workspace
        .app
        .bridge
        .layout_submission()
        .expect("successor stop");
    assert!(matches!(
        command,
        Command::Submit {
            action: Action::StopNativeSession {
                connection_generation: 11,
                ..
            }
        }
    ));
    assert!(!workspace.app.native_control_enabled);
    assert!(workspace.app.video_binding.is_none());
    assert!(workspace.app.video_texture.is_none());
    let generation = late.generation;
    let completion = |submission: u64, kind, status| bridge::Notice::Completed {
        submission_id: Some(submission),
        sensitive: None,
        result: nestlink_app_core::OperationResult {
            id: serde_json::from_str(&submission.to_string()).expect("operation ID"),
            generation,
            kind,
            status,
            remote_effect: nestlink_app_core::RemoteEffect::None,
            failure: None,
            output: nestlink_app_core::PublicOutput::None,
        },
    };
    workspace.app.bridge.layout_snapshot(late.clone());
    workspace.app.bridge.layout_notice(completion(
        old_stop,
        OperationKind::StopNativeSession,
        OperationStatus::Failed,
    ));
    workspace.app.notices(&workspace.context);
    let cleanup = workspace
        .app
        .remote_window_cleanup
        .as_ref()
        .expect("current cleanup");
    assert_eq!(cleanup.stop_submission, Some(current_stop));
    assert!(cleanup.stop_status.is_none());
    assert!(
        cleanup.error.is_none(),
        "an old stop reply must not fail the successor cleanup"
    );
    workspace.app.bridge.layout_notice(completion(
        current_stop,
        OperationKind::StopNativeSession,
        OperationStatus::Succeeded,
    ));
    workspace.app.notices(&workspace.context);
    workspace
        .app
        .update_remote_viewport_cleanup(&late, &workspace.context);
    assert!(
        workspace.app.remote_viewport_open,
        "a stop reply is not a resource cleanup receipt"
    );
    let session = Arc::make_mut(late.native_session.data.as_mut().expect("session"));
    session.status = NativeSessionStatus::Stopped;
    session.cleanup = Some(NativeSessionCleanup::Succeeded);
    session.stop_reason = Some(nestlink_app_core::NativeSessionStopReason::UserCancelled);
    session.stop_effects = Some(nestlink_app_core::NativeSessionEffects {
        cancel_channels: true,
        release_inputs: true,
        discard_queues: true,
        close_allocations: true,
    });
    workspace.app.bridge.layout_snapshot(late.clone());
    workspace
        .app
        .update_remote_viewport_cleanup(&late, &workspace.context);
    assert!(
        workspace.app.remote_viewport_open,
        "local cleanup cannot replace request revocation"
    );
    let inspection = workspace
        .app
        .remote_inspection_submission
        .expect("current inspection");
    workspace.app.bridge.layout_notice(completion(
        inspection,
        OperationKind::Load,
        OperationStatus::Succeeded,
    ));
    workspace.app.notices(&workspace.context);
    workspace
        .app
        .update_remote_viewport_cleanup(&late, &workspace.context);
    let (revoke, command) = workspace
        .app
        .bridge
        .layout_submission()
        .expect("original request revocation");
    assert!(matches!(command, Command::Submit {
        action: Action::RevokeRemote { request_id }
    } if request_id == original.request_id));
    workspace.app.bridge.layout_notice(completion(
        revoke,
        OperationKind::RevokeRemote,
        OperationStatus::Succeeded,
    ));
    workspace.app.notices(&workspace.context);
    workspace
        .app
        .update_remote_viewport_cleanup(&late, &workspace.context);
    assert!(
        workspace.app.remote_viewport_open,
        "the request also needs its terminal snapshot"
    );
    late.selected_request = request_task_snapshot("revoked").selected_request;
    let request = Arc::make_mut(
        late.selected_request
            .data
            .as_mut()
            .expect("terminal request"),
    );
    request.id = original.request_id;
    request.connection_generation = 11;
    workspace
        .app
        .update_remote_viewport_cleanup(&late, &workspace.context);
    assert!(!workspace.app.remote_viewport_open);
    assert!(workspace.app.remote_window_cleanup.is_none());
    assert!(workspace.app.remote_viewport_owner.is_none());
}

#[test]
fn independent_offline_workspace_displays_finite_scope_without_management_login() {
    let snapshot = independent_offline_snapshot();
    let mut workspace = Workspace::new(snapshot.clone());
    for _ in 0..3 {
        workspace.frame(egui::vec2(1280., 1000.), vec![]);
    }
    assert!(!workspace.label_bounds("离线仅直连").is_empty());
    assert_eq!(workspace.bounds("打开独立远控窗口").len(), 1);
    assert_eq!(workspace.bounds("结束离线授权").len(), 1);
    assert!(workspace.bounds("登录").is_empty());
    assert_eq!(snapshot.authentication, Authentication::Disconnected);
    assert!(snapshot.server.is_none() && snapshot.principal.is_none());
    let target = RemoteViewportTarget {
        request_id: snapshot
            .native_offline
            .as_ref()
            .expect("scope")
            .request_id
            .clone(),
        connection_generation: 4,
    };
    assert!(offline_remote::viewer_is_current(&snapshot, &target));
    assert!(!offline_remote::viewer_is_current(
        &snapshot,
        &RemoteViewportTarget {
            connection_generation: 5,
            ..target.clone()
        }
    ));
    let mut exhausted = snapshot;
    exhausted
        .native_offline
        .as_mut()
        .expect("scope")
        .budget
        .remaining_lifetime_ms = 0;
    assert!(!offline_remote::viewer_is_current(&exhausted, &target));
}

#[test]
fn independent_offline_viewport_close_requires_exact_local_receipts_without_online_inspect_or_revoke()
 {
    let mut snapshot = independent_offline_snapshot();
    let mut workspace = Workspace::new(snapshot.clone());
    workspace.app.bridge.layout_enable_commands();
    let selected = snapshot.native_offline.as_ref().expect("scope");
    workspace.app.open_remote_viewport(
        &snapshot,
        RemoteViewportTarget {
            request_id: selected.request_id.clone(),
            connection_generation: selected.connection_generation,
        },
    );
    assert!(
        workspace.app.bridge.layout_submission().is_none(),
        "opening offline must not inspect an online request"
    );
    workspace.app.begin_remote_viewport_close(&snapshot);
    assert!(
        workspace
            .app
            .remote_window_cleanup
            .as_ref()
            .expect("cleanup")
            .offline
    );
    assert!(matches!(
        workspace.app.bridge.layout_submission(),
        Some((
            _,
            Command::Submit {
                action: Action::StopNativeSession {
                    connection_generation: 4,
                    ..
                }
            }
        ))
    ));
    assert!(
        workspace.app.bridge.layout_submission().is_none(),
        "closing offline must not submit online revocation"
    );
    let mut native = snapshot
        .native_session
        .data
        .as_ref()
        .expect("session")
        .as_ref()
        .clone();
    native.status = NativeSessionStatus::Stopped;
    native.cleanup = Some(NativeSessionCleanup::Succeeded);
    native.stop_effects = Some(nestlink_app_core::NativeSessionEffects {
        cancel_channels: true,
        release_inputs: true,
        discard_queues: true,
        close_allocations: true,
    });
    snapshot.native_session.data = Some(Arc::new(native));
    let offline = snapshot.native_offline.as_mut().expect("scope");
    offline.status = NativeSessionStatus::Stopped;
    offline.budget.stopped = true;
    workspace.app.retry_remote_viewport_close(&snapshot);
    workspace
        .app
        .update_remote_viewport_cleanup(&snapshot, &workspace.context);
    assert!(
        workspace.app.remote_viewport_open,
        "a local stop request alone is not the actual offline cleanup receipt"
    );
    assert!(workspace.app.bridge.layout_submission().is_none());
    snapshot.native_offline.as_mut().expect("scope").cleanup =
        Some(NativeSessionCleanup::Succeeded);
    workspace
        .app
        .update_remote_viewport_cleanup(&snapshot, &workspace.context);
    assert!(!workspace.app.remote_viewport_open);
    assert!(workspace.app.remote_window_cleanup.is_none());
    assert!(workspace.app.bridge.layout_submission().is_none());
}

#[test]
fn namespace_ui_requires_explicit_revision_zero_and_isolates_selected_node() {
    use nestlink_app_core::{Failure, FailureKind};
    use nestlink_protocol::api::{NodeRegistration, NodeView};
    use nestlink_protocol::service_plane::publication::{
        ServiceEdgeNamespace, ServiceEdgeNamespaceView,
    };
    let mut snapshot = enrolled_snapshot();
    snapshot.nodes.data = Some(Arc::new(
        [
            "00000000-0000-4000-8000-000000000010",
            "00000000-0000-4000-8000-000000000011",
        ]
        .map(|id| NodeView {
            node: NodeRegistration {
                id: id.into(),
                name: id.into(),
                public_key: String::new(),
                roles: vec![2],
                max_connections: 10,
                bytes_per_second: 1000,
            },
            revoked: false,
            last_issued_at_unix_ms: 0,
            runtime_id: None,
            runtime_generation: 1,
        })
        .into_iter()
        .collect(),
    ));
    let size = egui::vec2(1400., 1200.);
    let mut workspace = Workspace::new(snapshot.clone());
    workspace.app.bridge.layout_enable_commands();
    workspace.app.screen = Screen::Nodes;
    for _ in 0..3 {
        workspace.frame(size, vec![]);
    }
    let select = |workspace: &mut Workspace, index: usize| {
        let bounds = workspace.bounds("公网入口配置");
        assert_eq!(bounds.len(), 2);
        let pos = bounds[index].center();
        for pressed in [true, false] {
            workspace.frame(
                size,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
    };
    select(&mut workspace, 0);
    let submission = namespace_submission(&workspace);
    snapshot.revision += 1;
    snapshot.service_edge_namespace.error = Some(Failure {
        kind: FailureKind::Rejected,
        code: None,
        status: Some(403),
    });
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, submission, &snapshot, false, false);
    workspace.frame(size, vec![]);
    assert!(
        workspace.bounds("保存").is_empty(),
        "denial must not create an editable empty namespace"
    );
    workspace.click(size, "首次配置");
    assert_eq!(workspace.label_bounds("配置版本 0").len(), 1);
    assert_eq!(workspace.bounds("保存").len(), 1);
    workspace.click(size, "重新读取");
    let submission = namespace_submission(&workspace);
    snapshot.revision += 1;
    snapshot.service_edge_namespace.error = None;
    snapshot.service_edge_namespace.data = Some(Arc::new(ServiceEdgeNamespaceView {
        node_id: "00000000-0000-4000-8000-000000000010".into(),
        revision: 5,
        config: ServiceEdgeNamespace {
            service_suffix: "services.example.com".into(),
            management_hostname: "manage.example.com".into(),
            public_ports: vec![29100],
            quic_address: "127.0.0.1:29101".into(),
        },
    }));
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, submission, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 5").len(), 1);
    for (previous, edited) in [
        ("services.example.com", "draft.example.com"),
        ("manage.example.com", "admin.example.com"),
        ("29100", "29102, 29103"),
        ("127.0.0.1:29101", "127.0.0.2:29104"),
    ] {
        workspace.replace_text(size, previous, edited);
    }
    workspace.click(size, "保存");
    let submission = namespace_submission(&workspace);
    snapshot.service_edge_namespace.data = None;
    snapshot.service_edge_namespace.error = Some(Failure {
        kind: FailureKind::Rejected,
        code: None,
        status: Some(409),
    });
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, submission, &snapshot, false, true);
    workspace.frame(size, vec![]);
    assert_eq!(
        workspace.label_bounds("配置版本 5").len(),
        1,
        "CAS failure must retain the user's draft"
    );
    for value in [
        "draft.example.com",
        "admin.example.com",
        "29102, 29103",
        "127.0.0.2:29104",
    ] {
        assert_eq!(
            workspace.text_input_bounds(value).len(),
            1,
            "save failure must retain {value}"
        );
    }
    assert!(workspace.bounds("首次配置").is_empty());
    workspace.click(size, "保存");
    assert!(
        workspace.app.bridge.layout_submission().is_none(),
        "save remains locked until an explicit read succeeds"
    );
    // Begin a read of A, then choose B before A's reply arrives.
    workspace.click(size, "重新读取");
    let late_a = namespace_submission(&workspace);
    select(&mut workspace, 1);
    let current_b = namespace_submission(&workspace);
    snapshot.revision += 1;
    snapshot.service_edge_namespace.error = None;
    snapshot.service_edge_namespace.data = Some(Arc::new(ServiceEdgeNamespaceView {
        node_id: "00000000-0000-4000-8000-000000000010".into(),
        revision: 6,
        config: ServiceEdgeNamespace {
            service_suffix: "a.example.com".into(),
            management_hostname: "manage.example.com".into(),
            public_ports: vec![29100],
            quic_address: "127.0.0.1:29101".into(),
        },
    }));
    // A late successful response for A cannot become B's editable CAS revision.
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, late_a, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert!(workspace.label_bounds("配置版本 5").is_empty());
    assert!(workspace.bounds("保存").is_empty());
    let mut denied_a = snapshot.clone();
    denied_a.service_edge_namespace.error = Some(Failure {
        kind: FailureKind::Rejected,
        code: None,
        status: Some(403),
    });
    workspace.app.bridge.layout_snapshot(denied_a.clone());
    workspace.frame(size, vec![]);
    let old_error = widgets::failure(
        denied_a
            .service_edge_namespace
            .error
            .as_ref()
            .expect("A error"),
        false,
    );
    assert!(
        workspace.label_bounds(&old_error).is_empty(),
        "A section error must not appear in B's panel"
    );
    assert_eq!(workspace.label_bounds("正在读取公网入口…").len(), 1);
    namespace_completion(&workspace, late_a, &denied_a, false, false);
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Rejected {
            submission_id: Some(late_a),
            reason: nestlink_app_ipc::wire::Rejection::StaleGeneration,
        });
    workspace.frame(size, vec![]);
    assert!(workspace.bounds("首次配置").is_empty());
    assert!(workspace.bounds("保存").is_empty());
    snapshot.service_edge_namespace.data = Some(Arc::new(ServiceEdgeNamespaceView {
        node_id: "00000000-0000-4000-8000-000000000011".into(),
        revision: 9,
        config: ServiceEdgeNamespace {
            service_suffix: "b.example.com".into(),
            management_hostname: "manage.example.com".into(),
            public_ports: vec![29100],
            quic_address: "127.0.0.1:29101".into(),
        },
    }));
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, current_b, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert_eq!(
        workspace.label_bounds("配置版本 9").len(),
        1,
        "B's matching reply must finish B's read"
    );
    workspace.click(size, "保存");
    let (submission, command) = workspace.app.bridge.layout_submission().expect("B save");
    assert!(
        matches!(command, nestlink_app_ipc::wire::Command::Submit { action: Action::SetServiceEdgeNamespace { node_id, update } } if node_id.ends_with("0011") && update.expected_revision == 9)
    );
    snapshot.service_edge_namespace.data =
        snapshot.service_edge_namespace.data.as_ref().map(|view| {
            let mut view = (**view).clone();
            view.revision = 10;
            Arc::new(view)
        });
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    namespace_completion(&workspace, submission, &snapshot, true, true);
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 10").len(), 1);
    let mut stale_section = snapshot.clone();
    stale_section.service_edge_namespace.error = denied_a.service_edge_namespace.error.clone();
    stale_section.service_edge_namespace.loading =
        Some(serde_json::from_str("99").expect("operation ID"));
    workspace.app.bridge.layout_snapshot(stale_section);
    workspace.frame(size, vec![]);
    assert!(workspace.label_bounds(&old_error).is_empty());
    assert!(workspace.label_bounds("正在加载…").is_empty());
    assert!(workspace.label_bounds("正在读取公网入口…").is_empty());
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    // A's old denial and command rejection cannot unlock first-time setup or
    // replace B's successful result, even after B has finished.
    let mut old_a = snapshot.clone();
    old_a.service_edge_namespace.error = Some(Failure {
        kind: FailureKind::Rejected,
        code: None,
        status: Some(403),
    });
    namespace_completion(&workspace, late_a, &old_a, false, false);
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Rejected {
            submission_id: Some(late_a),
            reason: nestlink_app_ipc::wire::Rejection::StaleGeneration,
        });
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 10").len(), 1);
    assert!(workspace.bounds("首次配置").is_empty());
    workspace.click(size, "保存");
    let (rejected, command) = workspace
        .app
        .bridge
        .layout_submission()
        .expect("B second save");
    assert!(matches!(command, nestlink_app_ipc::wire::Command::Submit {
        action: Action::SetServiceEdgeNamespace { node_id, update }
    } if node_id.ends_with("0011") && update.expected_revision == 10));
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Rejected {
            submission_id: Some(rejected),
            reason: nestlink_app_ipc::wire::Rejection::StaleGeneration,
        });
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 10").len(), 1);
    workspace.click(size, "重新读取");
    let reload = namespace_submission(&workspace);
    namespace_completion(&workspace, reload, &snapshot, true, false);
    workspace.frame(size, vec![]);
    workspace.click(size, "重新读取");
    let disconnected = namespace_submission(&workspace);
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Disconnected);
    workspace.frame(size, vec![]);
    // The real notice handler clears private views on daemon disconnect.
    // An old completion must not resurrect that cleared draft or selection.
    assert!(workspace.label_bounds("配置版本 10").is_empty());
    assert!(workspace.bounds("保存").is_empty());
    assert!(workspace.bounds("首次配置").is_empty());
    namespace_completion(&workspace, disconnected, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert!(workspace.label_bounds("配置版本 10").is_empty());
    assert!(workspace.bounds("保存").is_empty());
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Connected);
    workspace.frame(size, vec![]);
    select(&mut workspace, 1);
    let reconnected = namespace_submission(&workspace);
    // Even after reconnecting and selecting B again, an old operation cannot
    // finish the new read or restore its editable revision.
    namespace_completion(&workspace, disconnected, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert!(workspace.label_bounds("配置版本 10").is_empty());
    assert!(workspace.bounds("保存").is_empty());
    assert_eq!(workspace.label_bounds("正在读取公网入口…").len(), 1);
    namespace_completion(&workspace, reconnected, &snapshot, true, false);
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 10").len(), 1);
    assert_eq!(workspace.text_input_bounds("b.example.com").len(), 1);
    // The default layout bridge rejects sends. A send failure must retain the
    // draft and expose reload, rather than leaving an operation busy forever.
    workspace.app.bridge = Bridge::for_layout(snapshot);
    workspace.click(size, "保存");
    workspace.frame(size, vec![]);
    assert_eq!(workspace.label_bounds("配置版本 10").len(), 1);
    assert_eq!(
        workspace.label_bounds("请求未送出，请重新读取配置。").len(),
        1
    );
    assert!(workspace.bounds("首次配置").is_empty());
    workspace.click(size, "重新读取");
    workspace.frame(size, vec![]);
    assert_eq!(
        workspace.label_bounds("请求未送出，请重新读取配置。").len(),
        1
    );
}

#[track_caller]
fn namespace_submission(workspace: &Workspace) -> u64 {
    while let Some((submission, command)) = workspace.app.bridge.layout_submission() {
        if matches!(
            command,
            nestlink_app_ipc::wire::Command::Submit {
                action: Action::LoadServiceEdgeNamespace { .. }
                    | Action::SetServiceEdgeNamespace { .. }
            }
        ) {
            return submission;
        }
    }
    panic!("namespace command was not submitted");
}

fn namespace_completion(
    workspace: &Workspace,
    submission: u64,
    snapshot: &Snapshot,
    succeeded: bool,
    saving: bool,
) {
    workspace
        .app
        .bridge
        .layout_notice(bridge::Notice::Completed {
            submission_id: Some(submission),
            sensitive: None,
            result: nestlink_app_core::OperationResult {
                id: serde_json::from_str("1").expect("operation ID"),
                generation: snapshot.generation,
                kind: if saving {
                    nestlink_app_core::OperationKind::SetServiceEdgeNamespace
                } else {
                    nestlink_app_core::OperationKind::LoadServiceEdgeNamespace
                },
                status: if succeeded {
                    OperationStatus::Succeeded
                } else {
                    OperationStatus::Failed
                },
                remote_effect: nestlink_app_core::RemoteEffect::None,
                failure: snapshot.service_edge_namespace.error.clone(),
                output: nestlink_app_core::PublicOutput::None,
            },
        });
}

fn enrolled_snapshot() -> Snapshot {
    let mut snapshot = Snapshot {
        authentication: Authentication::SignedIn,
        principal: Some(Principal {
            account_id: "account".into(),
            session_id: "session".into(),
            name: "Admin".into(),
            is_admin: true,
            access_expires: u64::MAX,
        }),
        server: Some(ServerView {
            origin: "https://console.example.test/".into(),
            deployment_id: "deployment".into(),
            approved_issuer: [0; 32],
            error: None,
            verified_health: Some(HealthResponse {
                product: "NestLink".into(),
                version: "0.8.1-rc.1".into(),
                api_base: "/api".into(),
                alpn: "test".into(),
                deployment_id: "deployment".into(),
                security_epoch: 1,
                permit_issuer: String::new(),
                node_policy_issuer: String::new(),
                native_ice_version: 0,
            }),
        }),
        installation: Some(InstallationView {
            device_id: "00000000-0000-4000-8000-000000000001".into(),
            public_key_sha256: [0; 32],
        }),
        ..Snapshot::default()
    };
    snapshot.devices.data = Some(Arc::new(
        [
            ("00000000-0000-4000-8000-000000000001", "250731"),
            ("00000000-0000-4000-8000-000000000002", "613204"),
        ]
        .map(|(id, number)| DeviceView {
            display_id: Some(number.into()),
            device: DeviceDescriptor {
                id: id.into(),
                name: format!("Test computer {}", &id[id.len() - 1..]),
                platform: "windows".into(),
                public_key: String::new(),
                capabilities: vec!["host".into(), "view".into()],
                path_mode: "direct_preferred".into(),
            },
            revoked: false,
        })
        .into_iter()
        .collect(),
    ));
    snapshot.requests.data = Some(Arc::new(Vec::new()));
    snapshot
}

impl Workspace {
    fn new(snapshot: Snapshot) -> Self {
        let context = egui::Context::default();
        context.enable_accesskit();
        let tokens = theme::tokens().expect("tokens");
        theme::apply(&context, &tokens, false);
        theme::fonts(&context).expect("fonts");
        let mut app = DesktopApp::from_parts(
            PathBuf::new(),
            tokens,
            Bridge::for_layout(snapshot),
            None,
            None,
            MessageTone::Neutral,
        );
        app.screen = Screen::Remote;
        app.connected = true;
        // Layout fixtures start in an already attached workspace; draining
        // notices must not replace their explicitly selected page on frame one.
        app.workspace_attached = true;
        Self {
            context,
            app,
            nodes: HashMap::new(),
            root: None,
            review: Default::default(),
            last_output: None,
            session_surface: false,
            session_action: RemoteViewportAction::None,
        }
    }

    fn frame(&mut self, size: egui::Vec2, events: Vec<egui::Event>) {
        // The native runner drains bridge replies in App::logic before ui.
        // Exercise that same state transition without maintenance/tray work.
        self.app.notices(&self.context);
        let mut output = self.context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            },
            |ui| {
                if self.session_surface {
                    let snapshot = self.app.bridge.snapshot();
                    // Match the production independent viewport's central frame and background.
                    egui::CentralPanel::default().show_inside(ui, |ui| {
                        self.session_action = self.app.remote_viewport_contents(ui, &snapshot);
                    });
                } else {
                    self.app.ui(ui, &mut eframe::Frame::_new_kittest());
                }
            },
        );
        let update = output
            .platform_output
            .accesskit_update
            .take()
            .expect("accessibility tree");
        if let Some(tree) = update.tree {
            self.root = Some(tree.root);
        }
        self.nodes.extend(update.nodes);
        if std::env::var_os("NESTLINK_UI_REVIEW_DIR").is_some() {
            self.review.frame(&output);
        }
        // Geometry assertions inspect painted shapes in ordinary test runs too.
        self.last_output = Some(output);
    }

    fn bounds(&self, label: &str) -> Vec<egui::Rect> {
        self.bounds_with_role(label, None)
    }

    fn text_input_bounds(&self, value: &str) -> Vec<egui::Rect> {
        self.bounds_with_role(value, Some(egui::accesskit::Role::TextInput))
    }

    fn label_bounds(&self, label: &str) -> Vec<egui::Rect> {
        // Selectable egui labels expose both a Label widget and TextRun
        // children with the same text. Count semantic labels, retaining the
        // role-specific text-input lookup and ordinary button lookup.
        self.bounds_with_role(label, Some(egui::accesskit::Role::Label))
    }

    fn bounds_with_role(
        &self,
        label: &str,
        role: Option<egui::accesskit::Role>,
    ) -> Vec<egui::Rect> {
        let mut visible = Vec::new();
        let mut queue: Vec<_> = self.root.into_iter().collect();
        while let Some(id) = queue.pop() {
            if let Some(node) = self.nodes.get(&id) {
                if role.is_some() && node.label().or_else(|| node.value()) == Some(label) {
                    // Captured test output preserves the widget/run relationship
                    // if a later assertion fails in CI.
                    eprintln!(
                        "label={label:?} node={id:?} role={:?} bounds={:?} children={:?}",
                        node.role(),
                        node.bounds(),
                        node.children()
                    );
                }
                visible.push(node);
                queue.extend(node.children());
            }
        }
        let mut rects: Vec<_> = visible
            .into_iter()
            .filter(|node| role.is_none_or(|role| node.role() == role))
            .filter(|node| node.label().or_else(|| node.value()) == Some(label))
            .filter_map(|node| node.bounds())
            .map(|rect| {
                egui::Rect::from_min_max(
                    egui::pos2(rect.x0 as f32, rect.y0 as f32),
                    egui::pos2(rect.x1 as f32, rect.y1 as f32),
                )
            })
            .collect();
        rects.sort_by(|a, b| {
            a.min
                .y
                .total_cmp(&b.min.y)
                .then(a.min.x.total_cmp(&b.min.x))
        });
        rects
    }

    fn replace_text(&mut self, size: egui::Vec2, previous: &str, value: &str) {
        let bounds = self.text_input_bounds(previous);
        self.click_bounds(size, previous, bounds);
        self.frame(
            size,
            vec![egui::Event::Key {
                key: egui::Key::A,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers {
                    ctrl: true,
                    command: true,
                    ..Default::default()
                },
            }],
        );
        self.frame(
            size,
            vec![
                egui::Event::Key {
                    key: egui::Key::A,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: Default::default(),
                },
                egui::Event::Text(value.into()),
            ],
        );
        assert_eq!(self.text_input_bounds(value).len(), 1);
    }

    fn click(&mut self, size: egui::Vec2, label: &str) {
        let bounds = self.bounds(label);
        self.click_bounds(size, label, bounds);
    }

    fn click_bounds(&mut self, size: egui::Vec2, label: &str, bounds: Vec<egui::Rect>) {
        assert_eq!(bounds.len(), 1, "ambiguous or missing control: {label}");
        let pos = bounds[0].center();
        for pressed in [true, false] {
            self.frame(
                size,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
    }
}

#[test]
fn bounded_remote_workspace_keeps_connection_action_visible_after_section_changes() {
    use nestlink_app_core::{Failure, FailureKind};
    for size in [egui::vec2(760., 560.), egui::vec2(1200., 800.)] {
        let mut workspace = Workspace::new(enrolled_snapshot());
        for _ in 0..5 {
            workspace.frame(size, Vec::new());
        }
        let baseline = workspace.bounds("发起连接");
        assert_eq!(baseline.len(), 1);
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
        assert!(
            viewport.contains_rect(baseline[0]),
            "connect action outside viewport: {baseline:?}"
        );
        let audio = workspace.bounds("系统声音");
        let view_only = workspace.bounds("仅查看");
        assert_eq!(audio.len(), 1);
        assert_eq!(view_only.len(), 1);
        if size.x >= 1000. {
            assert!(
                baseline[0].bottom() < view_only[0].top(),
                "wide layout must keep the primary action beside the device heading"
            );
        } else {
            assert!(
                baseline[0].top() > audio[0].bottom(),
                "compact layout must keep the primary action below the scrolling options"
            );
        }
        assert!(
            viewport.contains_rect(audio[0]),
            "audio option outside the minimum workspace"
        );
        assert!(
            audio[0].top() > view_only[0].bottom(),
            "connection options inherited a horizontal parent layout"
        );
        workspace.click(size, "本机访问");
        assert!(
            workspace.bounds("发起连接").is_empty(),
            "host settings did not replace the device workspace"
        );
        workspace.click(size, "远程控制");
        workspace.frame(size, Vec::new());
        assert_eq!(workspace.bounds("发起连接"), baseline);
        for revision in 1..8 {
            let mut snapshot = enrolled_snapshot();
            snapshot.revision = revision;
            if revision % 2 == 0 {
                snapshot.devices.error = Some(Failure {
                    kind: FailureKind::Transport,
                    status: Some(503),
                    code: None,
                });
            } else {
                Arc::get_mut(snapshot.devices.data.as_mut().expect("devices"))
                    .expect("owned devices")[1]
                    .device
                    .name = "A very long computer name ".repeat(80);
                snapshot.requests.loading = Some(serde_json::from_str("1").expect("operation id"));
            }
            workspace.app.bridge.layout_snapshot(snapshot);
            workspace.frame(size, Vec::new());
            assert_eq!(
                workspace.bounds("发起连接"),
                baseline,
                "polling moved the anchored connect action"
            );
        }
    }
}

#[test]
fn directory_find_shortcut_filters_devices_and_clear_restores_the_list() {
    let size = egui::vec2(760., 560.);
    let mut workspace = Workspace::new(enrolled_snapshot());
    for _ in 0..5 {
        workspace.frame(size, Vec::new());
    }
    workspace.frame(
        size,
        vec![egui::Event::Key {
            key: egui::Key::F,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::CTRL,
        }],
    );
    workspace.frame(size, vec![egui::Event::Text("unknown-device".into())]);
    workspace.frame(size, Vec::new());
    assert!(workspace.bounds("Test computer 2").is_empty());
    assert_eq!(workspace.label_bounds("没有匹配的设备").len(), 1);
    workspace.click(size, "清除搜索");
    workspace.frame(size, Vec::new());
    assert_eq!(workspace.bounds("Test computer 2").len(), 1);
}

#[test]
fn public_device_number_copies_and_selects_the_enrolled_identity() {
    use egui::accesskit::Role;

    for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
        let mut workspace = Workspace::new(enrolled_snapshot());
        workspace.app.bridge.layout_enable_commands();
        for _ in 0..5 {
            workspace.frame(size, vec![]);
        }
        assert_eq!(workspace.label_bounds("250731").len(), 1);
        workspace.click(size, "复制编号");
        let output = workspace.last_output.as_ref().expect("copy frame");
        assert!(output.platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text) if text == "250731")
        }));

        workspace.frame(
            size,
            vec![egui::Event::Key {
                key: egui::Key::F,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::CTRL,
            }],
        );
        workspace.frame(size, vec![egui::Event::Text("613204".into())]);
        workspace.frame(
            size,
            vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert_eq!(
            workspace.app.remote.host_device_id.as_deref(),
            Some("00000000-0000-4000-8000-000000000002")
        );
        assert!(
            std::iter::from_fn(|| workspace.app.bridge.layout_submission()).all(
                |(_, command)| !matches!(
                    command,
                    Command::Submit {
                        action: Action::RequestRemote { .. }
                    }
                )
            )
        );
        let button = workspace.bounds_with_role("发起连接", Some(Role::Button));
        workspace.click_bounds(size, "发起连接", button);
        assert!(std::iter::from_fn(|| workspace.app.bridge.layout_submission()).any(|(_, command)| {
            matches!(command, Command::Submit { action: Action::RequestRemote { host_device_id, .. } }
                if host_device_id == "00000000-0000-4000-8000-000000000002")
        }));
    }

    let size = egui::vec2(760., 560.);
    let mut legacy = enrolled_snapshot();
    let devices =
        Arc::get_mut(legacy.devices.data.as_mut().expect("directory")).expect("owned devices");
    for device in devices.iter_mut() {
        device.display_id = None;
        assert!(!crate::device_directory::matches(device, &device.device.id));
    }
    let mut workspace = Workspace::new(legacy);
    for _ in 0..4 {
        workspace.frame(size, vec![]);
    }
    assert!(workspace.bounds("复制编号").is_empty());
    assert_eq!(workspace.label_bounds("暂无编号").len(), 1);
    assert_eq!(
        workspace
            .bounds_with_role("Test computer 2", Some(Role::Button))
            .len(),
        1
    );
}

#[test]
fn connection_options_apply_only_on_confirmation_at_both_window_sizes() {
    for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
        let mut workspace = Workspace::new(enrolled_snapshot());
        for _ in 0..5 {
            workspace.frame(size, vec![]);
        }
        let initial = workspace.bounds("发起连接");
        for (action, applied) in [("取消", false), ("关闭弹窗", false), ("应用", true)] {
            workspace.click(size, "连接选项");
            for _ in 0..3 {
                workspace.frame(size, vec![]);
            }
            workspace.click(size, "使用已有受信授权");
            assert!(!workspace.app.remote.trusted);
            let bounds = workspace.bounds_with_role(action, Some(egui::accesskit::Role::Button));
            assert!(bounds.iter().all(|rect| {
                egui::Rect::from_min_size(egui::Pos2::ZERO, size).contains_rect(*rect)
            }));
            workspace.click_bounds(size, action, bounds);
            workspace.frame(size, vec![]);
            assert_eq!(workspace.app.remote.trusted, applied);
            assert_eq!(workspace.bounds("发起连接"), initial);
            assert!(workspace.bounds("使用已有受信授权").is_empty());
        }
        if size.x < 1000. {
            workspace.click(size, "文件与剪贴板");
            for _ in 0..3 {
                workspace.frame(size, vec![]);
            }
            workspace.click(size, "读取剪贴板");
            workspace.click(size, "取消");
            workspace.frame(size, vec![]);
            assert!(!workspace.app.remote.permissions[5]);
        }
    }
}

#[test]
fn directory_refresh_is_silent_coalesced_and_recoverable() {
    use nestlink_app_core::{Failure, FailureKind};
    let size = egui::vec2(1200., 800.);
    let mut workspace = Workspace::new(enrolled_snapshot());
    workspace.app.bridge.layout_enable_commands();
    for _ in 0..4 {
        workspace.frame(size, vec![]);
    }
    workspace.click(size, "Test computer 2");
    workspace.app.remote.next_directory_poll = std::time::Instant::now();
    workspace.frame(size, vec![]);
    assert!(matches!(
        workspace.app.bridge.layout_submission(),
        Some((
            _,
            Command::Submit {
                action: Action::Load {
                    page: Page::Devices
                }
            }
        ))
    ));
    workspace.frame(size, vec![]);
    assert!(workspace.app.bridge.layout_submission().is_none());
    assert!(workspace.bounds("刷新").is_empty());
    assert!(workspace.bounds("查看并批准").is_empty());

    let mut snapshot = enrolled_snapshot();
    snapshot.devices.loading = Some(serde_json::from_str("1").expect("operation ID"));
    workspace.app.bridge.layout_snapshot(snapshot);
    workspace.app.remote.next_directory_poll = std::time::Instant::now();
    workspace.frame(size, vec![]);
    assert!(workspace.app.bridge.layout_submission().is_none());
    assert_eq!(
        workspace
            .bounds_with_role("Test computer 2", Some(egui::accesskit::Role::Button))
            .len(),
        1
    );
    assert!(workspace.label_bounds("正在刷新设备").is_empty());

    let mut failed = enrolled_snapshot();
    failed.devices.error = Some(Failure {
        kind: FailureKind::Transport,
        status: Some(503),
        code: None,
    });
    workspace.app.bridge.layout_snapshot(failed);
    workspace.frame(size, vec![]);
    assert_eq!(workspace.bounds("刷新").len(), 1);
    assert!(workspace.app.remote.host_device_id.is_none());
}

#[test]
fn remote_workspace_controls_stay_still_between_frames() {
    for size in [
        egui::vec2(1200., 800.),
        egui::vec2(1000., 640.),
        egui::vec2(800., 560.),
    ] {
        let mut workspace = Workspace::new(enrolled_snapshot());
        // Allow fonts and the initial scroll measurement to settle.
        for _ in 0..5 {
            workspace.frame(size, Vec::new());
        }
        let labels = ["发起连接", "会话记录"];
        let baseline: Vec<_> = labels.iter().map(|label| workspace.bounds(label)).collect();
        assert!(
            baseline.iter().all(|rects| !rects.is_empty()),
            "missing controls: {baseline:?}"
        );
        for rect in baseline.iter().flatten() {
            assert!(
                rect.min.x >= 0. && rect.max.x <= size.x,
                "control extends outside viewport: {rect:?}"
            );
        }
        for frame in 0..20 {
            let mut snapshot = enrolled_snapshot();
            snapshot.revision = frame + 1;
            if frame % 2 == 0 {
                snapshot.requests.loading = Some(serde_json::from_str("1").expect("operation ID"));
                snapshot.devices.loading = Some(serde_json::from_str("2").expect("operation ID"));
            }
            workspace.app.bridge.layout_snapshot(snapshot);
            workspace.frame(size, Vec::new());
            let actual: Vec<_> = labels.iter().map(|label| workspace.bounds(label)).collect();
            assert_eq!(
                actual, baseline,
                "controls moved at {size:?}, frame {frame}"
            );
        }
    }
}

#[test]
fn refresh_indicator_does_not_move_the_following_button() {
    let context = egui::Context::default();
    theme::apply(&context, &theme::tokens().expect("tokens"), false);
    let mut section = nestlink_app_core::Section {
        data: Some(Arc::new(())),
        ..Default::default()
    };
    let mut baseline = None;
    for frame in 0..10 {
        section.loading =
            (frame % 2 == 0).then(|| serde_json::from_str("1").expect("operation ID"));
        let mut rect = egui::Rect::NOTHING;
        let _ = context.run_ui(Default::default(), |ui| {
            widgets::section(ui, &section, false);
            rect = ui.button("Save local consent").rect;
        });
        if let Some(baseline) = baseline {
            assert_eq!(rect, baseline, "loading state moved the save button");
        } else {
            baseline = Some(rect);
        }
    }
}

#[test]
fn a_refresh_and_notification_between_press_and_release_keep_the_click() {
    let size = egui::vec2(1200., 800.);
    let mut workspace = Workspace::new(enrolled_snapshot());
    for _ in 0..5 {
        workspace.frame(size, Vec::new());
    }
    let baseline = workspace.bounds("系统声音");
    assert_eq!(baseline.len(), 1, "audio checkbox must be accessible");
    let position = baseline[0].center();
    assert!(egui::Rect::from_min_size(egui::Pos2::ZERO, size).contains(position));
    workspace.frame(
        size,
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
    let mut snapshot = enrolled_snapshot();
    snapshot.requests.loading = Some(serde_json::from_str("1").expect("operation ID"));
    workspace.app.bridge.layout_snapshot(snapshot);
    workspace.app.set_message(
        "网络请求失败，请刷新查看状态。".repeat(12),
        MessageTone::Danger,
    );
    workspace.frame(size, Vec::new());
    assert_eq!(workspace.bounds("系统声音"), baseline);
    workspace.frame(
        size,
        vec![egui::Event::PointerButton {
            pos: position,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        }],
    );
    assert!(
        workspace.app.remote.permissions[2],
        "refresh or notification swallowed the click"
    );
}

#[test]
fn refreshing_an_empty_device_list_keeps_the_connection_controls_in_place() {
    let empty = || {
        let mut snapshot = enrolled_snapshot();
        Arc::get_mut(snapshot.devices.data.as_mut().expect("device list"))
            .expect("exclusive test snapshot")
            .truncate(1);
        snapshot
    };
    let size = egui::vec2(800., 560.);
    let mut workspace = Workspace::new(empty());
    for _ in 0..5 {
        workspace.frame(size, Vec::new());
    }
    let baseline = workspace.bounds("发起连接");
    assert_eq!(baseline.len(), 1);
    for frame in 0..10 {
        let mut snapshot = empty();
        if frame % 2 == 0 {
            snapshot.devices.loading = Some(serde_json::from_str("1").expect("operation ID"));
        }
        workspace.app.bridge.layout_snapshot(snapshot);
        workspace.frame(size, Vec::new());
        assert_eq!(
            workspace.bounds("发起连接"),
            baseline,
            "empty list refresh moved the connection controls"
        );
    }
}

#[test]
fn incoming_requests_and_browser_host_lifecycle_do_not_push_device_controls() {
    use nestlink_app_core::{BrowserHostView, Failure, FailureKind};
    use nestlink_protocol::api::RemoteView;
    let size = egui::vec2(1200., 800.);
    let mut workspace = Workspace::new(enrolled_snapshot());
    for _ in 0..5 {
        workspace.frame(size, Vec::new());
    }
    let labels = ["发起连接", "系统声音", "本机被控"];
    let baseline: Vec<_> = labels.iter().map(|label| workspace.bounds(label)).collect();
    for phase in 0..12 {
        let mut snapshot = enrolled_snapshot();
        if phase % 3 == 1 {
            snapshot.browser_host.data = Some(Arc::new(BrowserHostView {
                request_id: "00000000-0000-4000-8000-000000000010".into(),
                connection_generation: 1,
                lease_sequence: 0,
                status: BrowserHostStatus::Establishing,
                host_view_authorized: false,
                binding: None,
                displays: nestlink_app_core::BrowserHostDisplayView {
                    approval_required: true,
                    ..Default::default()
                },
                data: Default::default(),
                path: None,
                stop_reason: None,
                stop_effects: None,
                cleanup: None,
                failure: None,
            }));
            snapshot.requests.data = Some(Arc::new(vec![RemoteView {
                id: "00000000-0000-4000-8000-000000000010".into(),
                controller_device_id: "00000000-0000-4000-8000-000000000002".into(),
                host_device_id: "00000000-0000-4000-8000-000000000001".into(),
                permissions: vec![1],
                paths: vec![1],
                nonce: "test".into(),
                policy_revision: 1,
                expires_at_unix_ms: u64::MAX,
                status: "pending".into(),
                lease_sequence: 0,
                connection_generation: 1,
                trust_revision: None,
                password_revision: None,
            }]));
        } else if phase % 3 == 2 {
            snapshot.browser_host.error = Some(Failure {
                kind: FailureKind::Transport,
                status: None,
                code: None,
            });
        }
        workspace.app.bridge.layout_snapshot(snapshot);
        workspace.frame(size, Vec::new());
        let actual: Vec<_> = labels.iter().map(|label| workspace.bounds(label)).collect();
        assert_eq!(
            actual, baseline,
            "host lifecycle or incoming requests moved the device controls"
        );
    }
}

fn browser_popup_snapshot() -> Snapshot {
    use nestlink_app_core::BrowserHostView;
    let mut snapshot = enrolled_snapshot();
    snapshot.browser_host.data = Some(Arc::new(BrowserHostView {
        request_id: "00000000-0000-4000-8000-000000000010".into(),
        connection_generation: 1,
        lease_sequence: 1,
        status: BrowserHostStatus::Connected,
        host_view_authorized: true,
        binding: None,
        displays: Default::default(),
        data: Default::default(),
        path: Some(1),
        stop_reason: None,
        stop_effects: None,
        cleanup: None,
        failure: None,
    }));
    snapshot
}

fn request_task_snapshot(status: &str) -> Snapshot {
    let mut snapshot = browser_popup_snapshot();
    let request = nestlink_protocol::api::RemoteView {
        id: "00000000-0000-4000-8000-000000000010".into(),
        controller_device_id: "00000000-0000-4000-8000-000000000002".into(),
        host_device_id: "00000000-0000-4000-8000-000000000001".into(),
        permissions: vec![1, 2, 3, 4, 5, 6, 7],
        paths: vec![1, 2],
        nonce: "test-only-nonce".into(),
        policy_revision: 1,
        expires_at_unix_ms: u64::MAX,
        status: status.into(),
        lease_sequence: u64::from(status == "approved"),
        connection_generation: 1,
        trust_revision: None,
        password_revision: None,
    };
    snapshot.selected_request.data = Some(Arc::new(request.clone()));
    snapshot.requests.data = Some(Arc::new(vec![request]));
    snapshot
}

#[test]
fn pending_approval_stays_visible_but_cannot_submit_during_an_inbox_read() {
    let size = egui::vec2(1200., 800.);
    let mut snapshot = request_task_snapshot("pending");
    snapshot.selected_media_scope.data = Some(Arc::new(None));
    let mut workspace = Workspace::new(snapshot.clone());
    workspace.app.remote.selected = snapshot
        .selected_request
        .data
        .as_ref()
        .map(|request| request.id.clone());
    for _ in 0..5 {
        workspace.frame(size, vec![]);
    }
    let label = "批准所选权限";
    let bounds = workspace.bounds_with_role(label, Some(egui::accesskit::Role::Button));
    assert_eq!(bounds.len(), 1);
    let button = *workspace
        .nodes
        .iter()
        .find(|(_, node)| {
            node.role() == egui::accesskit::Role::Button && node.label() == Some(label)
        })
        .map(|(id, _)| id)
        .expect("approval button");
    assert!(!workspace.nodes[&button].is_disabled());

    snapshot.requests.loading = Some(serde_json::from_str("1").expect("operation ID"));
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    workspace.frame(size, vec![]);
    assert_eq!(
        workspace.bounds_with_role(label, Some(egui::accesskit::Role::Button)),
        bounds
    );
    assert!(workspace.nodes[&button].is_disabled());

    snapshot.requests.loading = None;
    workspace.app.bridge.layout_snapshot(snapshot.clone());
    workspace.frame(size, vec![]);
    assert!(!workspace.nodes[&button].is_disabled());

    snapshot.requests.data = Some(Arc::new(Vec::new()));
    workspace.app.bridge.layout_snapshot(snapshot);
    workspace.frame(size, vec![]);
    assert!(
        workspace
            .bounds_with_role(label, Some(egui::accesskit::Role::Button))
            .is_empty()
    );
}

#[test]
fn request_task_closes_when_approval_state_and_errors_change_during_a_click() {
    use nestlink_app_core::{Failure, FailureKind};
    for scale in [1., 1.25, 1.5, 2.] {
        for size in [egui::vec2(1200., 800.), egui::vec2(760., 560.)] {
            let mut workspace = Workspace::new(request_task_snapshot("pending"));
            workspace.context.set_pixels_per_point(scale);
            workspace.app.remote.selected = Some("00000000-0000-4000-8000-000000000010".into());
            for _ in 0..5 {
                workspace.frame(size, Vec::new());
            }
            let close = workspace.bounds("关闭详情");
            assert_eq!(close.len(), 1);
            workspace.frame(
                size,
                vec![
                    egui::Event::PointerMoved(egui::pos2(size.x * 0.5, size.y * 0.5)),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: egui::vec2(0., -240.),
                        phase: egui::TouchPhase::Move,
                        modifiers: Default::default(),
                    },
                ],
            );
            assert_eq!(
                workspace.bounds("关闭详情"),
                close,
                "scroll moved the request-task footer"
            );
            let position = close[0].center();
            workspace.frame(
                size,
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
            let mut snapshot = request_task_snapshot("approved");
            snapshot.revision = 2;
            snapshot.selected_request.error = Some(Failure {
                kind: FailureKind::Transport,
                status: Some(503),
                code: None,
            });
            workspace.app.bridge.layout_snapshot(snapshot);
            workspace.frame(size, Vec::new());
            assert_eq!(
                workspace.bounds("关闭详情"),
                close,
                "refresh moved close at scale {scale}"
            );
            workspace.frame(
                size,
                vec![egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: Default::default(),
                }],
            );
            assert!(
                workspace.app.remote.selected.is_none(),
                "refresh swallowed request-task close at scale {scale}, size {size:?}, position {position:?}"
            );
        }
    }
}

#[test]
fn full_app_records_the_request_task_surface_in_the_private_layout_log() {
    let directory = std::env::temp_dir().join(format!(
        "nestlink-request-task-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    nestlink_platform_security::new_private_directory(&directory).expect("private test state");
    let result = std::panic::catch_unwind(|| {
        let mut workspace = Workspace::new(request_task_snapshot("pending"));
        workspace.app.directory = directory.clone();
        workspace.app.remote.selected = Some("00000000-0000-4000-8000-000000000010".into());
        workspace.frame(egui::vec2(1200., 800.), Vec::new());
        std::thread::sleep(Duration::from_millis(1100));
        workspace.frame(egui::vec2(1200., 800.), Vec::new());
        let text = std::fs::read_to_string(directory.join("local-session-layout.jsonl"))
            .expect("layout log");
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("record"))
            .collect();
        assert!(
            rows.iter()
                .any(|row| row["event"] == "frame_heartbeat"
                    && row["request_task_requested"] == true)
        );
        assert!(rows.iter().any(|row| row["event"] == "window_geometry"
            && row["surface"] == "request_task"
            && row["sizing_pass"] == false));
        assert!(
            rows.iter()
                .any(|row| row["event"] == "button_geometry" && row["surface"] == "request_task")
        );
    });
    std::fs::remove_dir_all(directory).expect("remove private test state");
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

#[test]
fn full_app_popup_records_geometry_and_heartbeat_in_private_state_directory() {
    let directory = std::env::temp_dir().join(format!(
        "nestlink-app-layout-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    nestlink_platform_security::new_private_directory(&directory).expect("private test state");
    let result = std::panic::catch_unwind(|| {
        super::check_layout_diagnostics(&directory).expect("installed storage check");
        let mut workspace = Workspace::new(browser_popup_snapshot());
        workspace.app.directory = directory.clone();
        workspace.app.remote.browser_host_details = true;
        let size = egui::vec2(1200., 800.);
        for _ in 0..5 {
            workspace.frame(size, Vec::new());
        }
        std::thread::sleep(std::time::Duration::from_millis(1050));
        workspace.frame(size, Vec::new());
        let log = nestlink_platform_security::read_private(
            &directory.join("local-session-layout.jsonl"),
            65_536,
        )
        .expect("production full-app log");
        let rows: Vec<serde_json::Value> = std::str::from_utf8(&log)
            .expect("utf8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("jsonl"))
            .collect();
        for event in ["frame_heartbeat", "window_geometry", "button_geometry"] {
            assert!(
                rows.iter().any(|row| row["event"] == event),
                "missing {event}"
            );
        }
        assert!(rows.iter().any(|row| {
            row["event"] == "frame_heartbeat"
                && row["dialog_requested"] == true
                && row["geometry_records"]
                    .as_u64()
                    .is_some_and(|count| count > 0)
        }));
    });
    let _ = std::fs::remove_dir_all(directory);
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

#[test]
fn local_session_popup_action_stays_still_when_polling_reports_an_error() {
    use nestlink_app_core::{Failure, FailureKind};
    let size = egui::vec2(1200., 800.);
    let mut workspace = Workspace::new(browser_popup_snapshot());
    workspace.app.remote.browser_host_details = true;
    for _ in 0..5 {
        workspace.frame(size, Vec::new());
    }
    let baseline = workspace.bounds("停止会话");
    assert_eq!(baseline.len(), 1);
    for frame in 0..12 {
        let mut snapshot = browser_popup_snapshot();
        if frame % 2 == 0 {
            snapshot.browser_host.loading = Some(serde_json::from_str("1").expect("operation ID"));
            snapshot.browser_host.error = Some(Failure {
                kind: FailureKind::Transport,
                status: Some(503),
                code: None,
            });
        }
        workspace.app.bridge.layout_snapshot(snapshot);
        workspace.frame(size, Vec::new());
        assert_eq!(
            workspace.bounds("停止会话"),
            baseline,
            "popup moved at {frame}"
        );
    }
}

#[test]
fn local_session_popup_closes_when_an_error_arrives_during_a_click() {
    use nestlink_app_core::{Failure, FailureKind};
    for size in [egui::vec2(1200., 800.), egui::vec2(760., 560.)] {
        let mut workspace = Workspace::new(browser_popup_snapshot());
        workspace.app.remote.browser_host_details = true;
        for _ in 0..5 {
            workspace.frame(size, Vec::new());
        }
        let close = workspace.bounds("关闭");
        assert_eq!(close.len(), 1);
        let position = close[0].center();
        workspace.frame(
            size,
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
        let mut snapshot = browser_popup_snapshot();
        snapshot.browser_host.error = Some(Failure {
            kind: FailureKind::Transport,
            status: Some(503),
            code: None,
        });
        workspace.app.bridge.layout_snapshot(snapshot);
        workspace.frame(size, Vec::new());
        assert_eq!(workspace.bounds("关闭"), close);
        workspace.frame(
            size,
            vec![egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            }],
        );
        assert!(
            !workspace.app.remote.browser_host_details,
            "polling swallowed the popup close click"
        );
    }
}

#[test]
fn selecting_devices_and_refreshing_long_names_keep_the_entry_visible_and_fixed() {
    for size in [
        egui::vec2(1200., 800.),
        egui::vec2(1000., 640.),
        egui::vec2(760., 560.),
    ] {
        let mut workspace = Workspace::new(enrolled_snapshot());
        for _ in 0..5 {
            workspace.frame(size, Vec::new());
        }
        let baseline = workspace.bounds("发起连接");
        assert_eq!(baseline.len(), 1);
        assert!(
            workspace
                .app
                .remote
                .entry_clip
                .expect("actual connection action clip")
                .intersect(egui::Rect::from_min_size(egui::Pos2::ZERO, size))
                .contains_rect(baseline[0]),
            "desktop entry is clipped at {size:?}: {baseline:?}"
        );
        let row = workspace.bounds("Test computer 2");
        assert_eq!(row.len(), 1);
        let position = row[0].center();
        workspace.frame(
            size,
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
        workspace.frame(
            size,
            vec![egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            }],
        );
        assert_eq!(
            workspace.app.remote.host_device_id.as_deref(),
            Some("00000000-0000-4000-8000-000000000002"),
            "device row did not accept click at {size:?}: {row:?}"
        );
        workspace.frame(size, vec![]);
        let status = if size.y < 700. {
            "Windows · 状态待确认"
        } else {
            "状态待确认"
        };
        let output = workspace.last_output.as_ref().expect("device output");
        let mut status_painted = false;
        for shape in &output.shapes {
            let egui::Shape::Text(text) = &shape.shape else {
                continue;
            };
            if text.galley.text() == status {
                let bounds = text.galley.rect.translate(text.pos.to_vec2());
                assert!(
                    shape.clip_rect.expand(0.5).contains_rect(bounds),
                    "device status is clipped at {size:?}: {bounds:?}"
                );
                status_painted = true;
            }
        }
        assert!(status_painted, "selected device status is missing");
        if size == egui::vec2(760., 560.) {
            let options = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == "连接选项" => Some((
                        shape.clip_rect,
                        text.galley.rect.translate(text.pos.to_vec2()),
                    )),
                    _ => None,
                })
                .expect("compact connection options");
            assert!(
                options.0.expand(0.5).contains_rect(options.1),
                "compact connection options are clipped: {options:?}"
            );
        }
        for phase in 0..12 {
            let mut snapshot = enrolled_snapshot();
            if phase % 3 != 0 {
                Arc::get_mut(snapshot.devices.data.as_mut().expect("devices"))
                    .expect("exclusive snapshot")[1]
                    .device
                    .name = "很长的设备名称 Long device name ".repeat(40);
                snapshot.devices.loading = Some(serde_json::from_str("1").expect("operation ID"));
            }
            workspace.app.bridge.layout_snapshot(snapshot);
            workspace.frame(size, Vec::new());
            assert_eq!(
                workspace.bounds("发起连接"),
                baseline,
                "selection or name moved the entry at {size:?}"
            );
            assert!(
                workspace
                    .bounds("断开连接")
                    .iter()
                    .all(|rect| rect.max.x <= size.x)
            );
        }
    }
}

#[test]
fn local_session_popup_has_no_second_display_approval() {
    use nestlink_app_core::{BrowserHostDisplayView, DisplayDescriptor};
    let mut snapshot = browser_popup_snapshot();
    let host = Arc::make_mut(snapshot.browser_host.data.as_mut().expect("host"));
    host.displays = BrowserHostDisplayView {
        catalog: Some(nestlink_app_core::DisplayCatalogKey {
            request_id: host.request_id.clone(),
            connection_generation: 1,
            revision: 1,
            sha256: [1; 32],
        }),
        displays: vec![DisplayDescriptor {
            source: 1,
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
            label: "Main display".into(),
        }],
        approval_required: false,
        approved_sources: vec![1],
        initial_source: Some(1),
    };
    let mut workspace = Workspace::new(snapshot);
    workspace.app.remote.browser_host_details = true;
    for _ in 0..5 {
        workspace.frame(egui::vec2(1200., 800.), Vec::new());
    }
    assert!(workspace.bounds("批准并开始共享").is_empty());
    assert!(workspace.bounds("选择允许浏览器查看的屏幕").is_empty());
    assert_eq!(workspace.bounds("停止会话").len(), 1);
    assert_eq!(workspace.bounds("关闭").len(), 1);
}

#[cfg(windows)]
#[test]
fn embedded_remote_viewport_stops_gpu_and_uses_cpu() {
    let snapshot = enrolled_snapshot();
    let mut workspace = Workspace::new(snapshot.clone());
    workspace.app.gpu_video = gpu_video::GpuVideo::layout_active_presenter();
    workspace.app.native_control_enabled = true;
    workspace.app.native_ime_composing = true;
    assert!(workspace.app.gpu_video.active());
    assert!(!workspace.app.update_gpu_video(
        &workspace.context,
        &snapshot,
        true,
        egui::ViewportClass::EmbeddedWindow,
    ));
    assert!(!workspace.app.gpu_video.active());
    assert!(!workspace.app.gpu_video.ready());
    assert!(!workspace.app.native_control_enabled);
    assert!(!workspace.app.native_ime_composing);
    assert_eq!(workspace.app.bridge.compressed_authority_deadline(), 0);
    // Remaining embedded frames must not create a replacement GPU owner.
    assert!(!workspace.app.update_gpu_video(
        &workspace.context,
        &snapshot,
        true,
        egui::ViewportClass::EmbeddedWindow,
    ));
    assert!(!workspace.app.gpu_video.active());
}
