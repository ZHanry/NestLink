use std::rc::Rc;

#[cfg(target_arch = "wasm32")]
use leptos::mount::mount_to_body;
use leptos::{prelude::*, task::spawn_local};
use nestlink_protocol::api::{NetworkPolicy, PolicyUpdate, Principal, RemoteView};
use nestlink_sdk::{Sdk, SdkError};
use nestlink_web::{
    i18n::{self, text as t},
    localized_format,
};
use nestlink_web_ui::{
    AboutSettings, Glyph, Icon, SettingsGroup, SignInPage, SignInState, format_device_code,
    parse_device_code,
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
mod remote_panel;
#[cfg(target_arch = "wasm32")]
use nestlink_web::{browser_clipboard, browser_files, browser_rpc};

mod account_security_panel;
mod admin_records;
mod audit_view;
mod device_activity;
mod devices_page;
use devices_page::{DesktopWorkspace, focus_page_element};
mod edge_namespace_panel;
mod live_events;
mod login_devices_panel;
mod network_membership_panel;
mod node_relay_attributes_panel;
mod remote_access;
use remote_access::{AccessFields, SessionOptions};
mod routes;
mod search_menu;
mod service_quota_panel;
mod services_panel;
mod session_history;
mod settings_panel;
mod setup_panel;
mod spaces_panel;
#[cfg(any(target_arch = "wasm32", test))]
mod wake;

#[derive(Clone, PartialEq, Eq)]
enum RemoteDestination {
    Device(String),
    Code(u32),
}

#[derive(Clone, PartialEq, Eq)]
struct RemoteTarget {
    destination: RemoteDestination,
    name: String,
    options: SessionOptions,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    SignIn,
    Workspace,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Desktop,
    Hosts,
    Spaces,
    Diagnostics,
    Nodes,
    Devices,
    Services,
    Quotas,
    Requests,
    Network,
    General,
    Security,
    About,
    Accounts,
    Audit,
}

impl Section {
    fn navigation_group(self) -> Option<Self> {
        match self {
            page if page.settings_group().is_some() => Some(Self::General),
            _ => None,
        }
    }

    fn settings_group(self) -> Option<SettingsGroup> {
        match self {
            Self::General => Some(SettingsGroup::General),
            Self::Hosts | Self::Diagnostics => Some(SettingsGroup::LocalSecurity),
            Self::Security => Some(SettingsGroup::Account),
            Self::Devices => Some(SettingsGroup::Devices),
            Self::Accounts | Self::Network | Self::Nodes | Self::Quotas | Self::Audit => {
                Some(SettingsGroup::Administration)
            }
            Self::About => Some(SettingsGroup::About),
            _ => None,
        }
    }

    fn network_settings(self) -> bool {
        matches!(self, Self::Network | Self::Nodes | Self::Quotas)
    }

    fn title(self) -> &'static str {
        match self {
            Self::Desktop => t("远程桌面", "Remote desktop"),
            Self::General => SettingsGroup::General.label(t),
            Self::About => SettingsGroup::About.label(t),
            Self::Devices => t("设备管理", "Login devices"),
            Self::Hosts => t("主机与授权", "Hosts and access"),
            Self::Spaces => t("网络空间", "Network spaces"),
            Self::Diagnostics => t("连接诊断", "Connection diagnostics"),
            Self::Nodes => t("转发节点", "Relay nodes"),
            Self::Services => t("内网穿透", "Tunnels"),
            Self::Quotas => t("服务配额", "Service quotas"),
            Self::Requests => t("连接记录", "Access requests"),
            Self::Network => t("网络策略与配额", "Network policy and quotas"),
            Self::Security => t("账号与安全", "Account and security"),
            Self::Accounts => t("账号管理", "Account management"),
            Self::Audit => t("审计记录", "Audit log"),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Hosts => "hosts",
            Self::Spaces => "spaces",
            Self::Diagnostics => "diagnostics",
            Self::Nodes => "nodes",
            Self::Devices => "devices",
            Self::Services => "services",
            Self::Quotas => "quotas",
            Self::Requests => "requests",
            Self::Network => "network",
            Self::General => "general",
            Self::Security => "security",
            Self::About => "about",
            Self::Accounts => "accounts",
            Self::Audit => "audit",
        }
    }

    fn from_key(value: &str) -> Self {
        match value {
            "desktop" => Self::Desktop,
            "hosts" => Self::Hosts,
            "spaces" => Self::Spaces,
            "diagnostics" => Self::Diagnostics,
            "nodes" => Self::Nodes,
            "devices" => Self::Devices,
            "requests" => Self::Requests,
            "services" => Self::Services,
            "quotas" => Self::Quotas,
            "network" => Self::Network,
            "general" => Self::General,
            "security" => Self::Security,
            "about" => Self::About,
            "accounts" => Self::Accounts,
            "audit" => Self::Audit,
            _ => Self::Desktop,
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Desktop => t(
                "选择设备，在浏览器中打开远程桌面。",
                "Choose a device and open its desktop in your browser.",
            ),
            Self::Services => t(
                "将内网服务发布到指定入口，管理访问来源与运行状态。",
                "Publish an internal service through an assigned ingress and manage its access.",
            ),
            Self::Devices => t(
                "管理当前账号登录的设备和浏览器会话。",
                "Manage devices and browsers signed in to this account.",
            ),
            Self::Hosts => t(
                "管理已登记主机的身份与授权。",
                "Manage registered host identities and access.",
            ),
            Self::Spaces => t(
                "先创建或加入空间，再添加设备。成员身份不会自动开放网络访问。",
                "Create or join a space, then add devices. Membership alone does not grant network access.",
            ),
            Self::Diagnostics => t(
                "按需检查当前连接配置和服务器返回的状态。",
                "Read connection configuration and server state when you need to troubleshoot.",
            ),
            Self::Nodes => t(
                "管理转发节点、入口配置与节点授权。",
                "Manage relay nodes, ingress configuration and node access.",
            ),
            Self::Requests => t(
                "已建立的会话保存在此浏览器。",
                "Established sessions are saved in this browser.",
            ),
            Self::Quotas => t(
                "按账号、设备、节点和服务查看用量并设置限制。",
                "Review and limit usage by account, device, node, or service.",
            ),
            Self::Network => t(
                "设置连接路径、转发规则与服务用量限制。",
                "Configure connection paths, forwarding rules and service limits.",
            ),
            Self::General => t(
                "调整当前浏览器的显示偏好。",
                "Manage display preferences for this browser.",
            ),
            Self::About => t(
                "查看当前 Web 客户端的版本。",
                "See the version of this Web client.",
            ),
            Self::Security => t(
                "管理当前账号的密码和登录期限。",
                "Manage your password and sign-in expiry.",
            ),
            Self::Accounts => t("管理账号及其访问权限。", "Manage accounts and access."),
            Self::Audit => t(
                "查看服务器保留的操作记录。",
                "Review operations retained by the server.",
            ),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Record {
    id: String,
    connection_code: Option<u32>,
    thumbnail_unix_ms: Option<u64>,
    key: String,
    title: String,
    detail: UiCopy,
    status: UiCopy,
    kind: &'static str,
    online: Option<bool>,
    connectable: bool,
    file_session: bool,
    is_relay_node: bool,
    is_edge_node: bool,
}

impl Record {
    fn matches_device_query(&self, query: &str) -> bool {
        query.is_empty()
            || self.title.to_lowercase().contains(query)
            || self.id.to_lowercase().contains(query)
            || parse_device_code(query).is_some_and(|code| self.connection_code == Some(code))
    }

    fn matches_filter(&self, query: &str) -> bool {
        query.is_empty()
            || [
                &self.title,
                &self.id,
                &self.detail.chinese,
                &self.detail.english,
                &self.status.chinese,
                &self.status.english,
            ]
            .iter()
            .any(|field| field.to_lowercase().contains(query))
    }
}

#[derive(Clone, PartialEq)]
struct PanelData {
    rows: Vec<Record>,
    empty: UiCopy,
}

/// Cached local labels retain both languages. Changing language only reads
/// these facts; it never refreshes management state or replaces the SDK.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct UiCopy {
    chinese: String,
    english: String,
}

impl UiCopy {
    fn new(chinese: impl Into<String>, english: impl Into<String>) -> Self {
        Self {
            chinese: chinese.into(),
            english: english.into(),
        }
    }

    fn current(&self) -> String {
        if i18n::english() {
            self.english.clone()
        } else {
            self.chinese.clone()
        }
    }
}

impl From<String> for UiCopy {
    fn from(value: String) -> Self {
        Self::new(value.clone(), value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AuditPageInfo {
    next_sequence: u64,
    history_pruned: bool,
    more: bool,
}

type Api = StoredValue<Option<Rc<futures_util::lock::Mutex<Sdk>>>, LocalStorage>;
type SdkHandle = Rc<futures_util::lock::Mutex<Sdk>>;

struct UiError {
    message: String,
    requires_sign_in: bool,
}

impl From<SdkError> for UiError {
    fn from(problem: SdkError) -> Self {
        let requires_sign_in = match &problem {
            SdkError::SignIn => true,
            SdkError::Api(status, _) => is_auth_status(status.as_u16()),
            _ => false,
        };
        Self {
            message: i18n::sdk_error(&problem).into(),
            requires_sign_in,
        }
    }
}

fn is_auth_status(status: u16) -> bool {
    status == 401
}

#[cfg(test)]
mod tests {
    use super::is_auth_status;

    #[test]
    fn permission_denial_keeps_other_sessions_and_the_current_login() {
        assert!(is_auth_status(401));
        assert!(!is_auth_status(403));
        assert!(!is_auth_status(400));
        assert!(!is_auth_status(500));
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(start)]
pub fn start_app() {
    mount_to_body(move || {
        view! { <App /> }
    });
}

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {}

#[component]
fn App() -> impl IntoView {
    i18n::initialize();
    #[cfg(target_arch = "wasm32")]
    let origin = web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .unwrap_or_default();
    #[cfg(not(target_arch = "wasm32"))]
    let origin = String::new();
    let screen = RwSignal::new(Screen::SignIn);
    let section = RwSignal::new(Section::Desktop);
    let workspace_main = NodeRef::<leptos::html::Main>::new();
    let api: Api = StoredValue::new_local(None);
    let principal = RwSignal::new(None::<Principal>);
    // Token renewal changes expiry, not workspace identity. Keep forms and
    // pointer targets mounted while the same signed-in account is refreshed.
    let workspace_user = Memo::new(move |_| {
        principal.with(|user| {
            user.as_ref()
                .map(|user| (user.account_id.clone(), user.name.clone(), user.is_admin))
        })
    });
    let rows = RwSignal::new(Vec::<Record>::new());
    let record_query = RwSignal::new(String::new());
    let visible_records = Memo::new(move |_| {
        let query = record_query.get().trim().to_lowercase();
        rows.with(|rows| {
            rows.iter()
                .filter(|record| record.matches_filter(&query))
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let audit_page = RwSignal::new(None::<AuditPageInfo>);
    let audit_cursors = RwSignal::new(Vec::<u64>::new());
    let empty_text = RwSignal::new(UiCopy::new(
        "尚无设备。设备注册由已批准的 NestLink 客户端发起。",
        "No devices yet. Register devices from an approved NestLink client.",
    ));
    let selected = RwSignal::new(None::<Record>);
    let pending_revoke = RwSignal::new(None::<Record>);
    let policy_revision = RwSignal::new(0_u64);
    let forwarding = RwSignal::new("deny".to_owned());
    let peer_path = RwSignal::new("direct_only".to_owned());
    let ingress = RwSignal::new("disabled".to_owned());
    let busy = RwSignal::new(false);
    let loading_records = RwSignal::new(false);
    let server_ready = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());

    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let remember_login = RwSignal::new(false);

    let account_name = RwSignal::new(String::new());
    let account_password = RwSignal::new(String::new());
    let account_create_open = RwSignal::new(false);
    let account_create_error = RwSignal::new(String::new());
    let close_account_create = Callback::new(move |()| {
        if !busy.get_untracked() {
            account_create_open.set(false);
            account_name.set(String::new());
            account_password.set(String::new());
            account_create_error.set(String::new());
        }
    });
    let load_revision = RwSignal::new(0_u64);
    let session_revision = RwSignal::new(0_u64);
    let account_open = RwSignal::new(false);
    let search_menu_open = RwSignal::new(false);
    let device_search = RwSignal::new(None::<String>);
    let tunnel_search = RwSignal::new(None::<search_menu::TunnelSearch>);
    let deployment_id = RwSignal::new(None::<String>);
    let activity = device_activity::DeviceActivity::new(Memo::new(move |_| {
        let deployment = deployment_id.get()?;
        principal.with(|principal| Some(format!("{deployment}.{}", principal.as_ref()?.account_id)))
    }));
    let history = session_history::BrowserHistory::new(activity.scope);
    let remote_target = RwSignal::new(None::<RemoteTarget>);
    let live = live_events::LiveSignals::new();
    live.observe(api, session_revision, screen, section);

    let clear_workspace = Callback::new(move |_: ()| {
        remote_target.set(None);
        principal.set(None);
        record_query.set(String::new());
        rows.set(Vec::new());
        audit_page.set(None);
        audit_cursors.update(Vec::clear);
        loading_records.set(false);
        busy.set(false);
        empty_text.set(UiCopy::new(
            "尚无设备。设备注册由已批准的 NestLink 客户端发起。",
            "No devices yet. Register devices from an approved NestLink client.",
        ));
        selected.set(None);
        pending_revoke.set(None);
        search_menu_open.set(false);
        account_open.set(false);
        device_search.set(None);
        tunnel_search.set(None);
        section.set(Section::Desktop);
        policy_revision.set(0);
        forwarding.set("deny".to_owned());
        peer_path.set("direct_only".to_owned());
        ingress.set("disabled".to_owned());
        username.set(String::new());
        password.set(String::new());
        remember_login.set(false);

        account_name.set(String::new());
        account_password.set(String::new());
        account_create_open.set(false);
        account_create_error.set(String::new());
        session_revision.set(session_revision.get_untracked().saturating_add(1));
        load_revision.set(load_revision.get_untracked().saturating_add(1));
    });

    let auth_failure = Callback::new({
        move |sdk: SdkHandle| {
            if screen.get_untracked() != Screen::Workspace {
                return;
            }
            #[cfg(target_arch = "wasm32")]
            principal.with_untracked(|user| {
                if let Some(user) = user {
                    forget_browser_session(&user.session_id);
                }
            });
            clear_workspace.run(());
            screen.set(Screen::SignIn);
            error.set(
                t(
                    "当前会话已失效或账号权限已变化，请重新登录。",
                    "Your session ended or account permissions changed. Sign in again.",
                )
                .into(),
            );
            notice.set(String::new());
            busy.set(true);
            spawn_local(async move {
                if let Err(problem) = sdk.lock().await.logout().await {
                    let problem = i18n::sdk_error(&problem);
                    notice.set(nestlink_web::localized_detail!(
                        "服务器未确认旧会话已撤销：{}",
                        "The server did not confirm revocation of the previous session: {}",
                        problem
                    ));
                }
                busy.set(false);
            });
        }
    });

    let password_changed = Callback::new(move |()| {
        #[cfg(target_arch = "wasm32")]
        principal.with_untracked(|user| {
            if let Some(user) = user {
                forget_browser_session(&user.session_id);
            }
        });
        clear_workspace.run(());
        screen.set(Screen::SignIn);
        error.set(String::new());
        notice.set(
            t(
                "密码已修改，请使用新密码重新登录。",
                "Password changed. Sign in with your new password.",
            )
            .into(),
        );
    });

    // Every page owns its own SDK and rotating refresh token. Background
    // renewal never reads another tab's cookies as its session identity.
    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        let revision = session_revision.get();
        if screen.get() != Screen::Workspace {
            return;
        }
        let Some(sdk) = api.get_value() else {
            return;
        };
        spawn_local(async move {
            loop {
                gloo_timers::future::TimeoutFuture::new(15_000).await;
                if session_revision.try_get_untracked() != Some(revision)
                    || screen.try_get_untracked() != Some(Screen::Workspace)
                {
                    break;
                }
                let mut client = sdk.lock().await;
                if session_revision.try_get_untracked() != Some(revision) {
                    break;
                }
                let now = (js_sys::Date::now() / 1000.0) as u64;
                let due = client
                    .principal()
                    .is_some_and(|user| user.access_expires <= now.saturating_add(60));
                if !due {
                    continue;
                }
                let result = client.refresh().await;
                let user = client.principal().cloned();
                drop(client);
                if session_revision.try_get_untracked() != Some(revision) {
                    break;
                }
                if result.is_ok() {
                    let _ = principal.try_set(user);
                } else if user.is_none() {
                    auth_failure.run(sdk.clone());
                    break;
                }
            }
        });
    });

    let load = Callback::new({
        move |key: String| {
            let Some(sdk) = api.get_value() else {
                clear_workspace.run(());
                screen.set(Screen::SignIn);
                error.set(
                    t(
                        "会话已结束，请重新验证服务器并登录。",
                        "Your session ended. Verify the server and sign in again.",
                    )
                    .into(),
                );
                return;
            };
            let requested = Section::from_key(&key);
            let admin =
                principal.with_untracked(|user| user.as_ref().is_some_and(|user| user.is_admin));
            let current = if requested.admin_only() && !admin {
                Section::Security
            } else {
                requested
            };
            let navigating = current != section.get_untracked();
            loading_records.set(false);
            #[cfg(target_arch = "wasm32")]
            routes::update_url(
                current,
                requested != current || !navigating || spaces_panel::invitation_pending(),
            );
            section.set(current);
            if navigating && let Some(main) = workspace_main.get_untracked() {
                main.set_scroll_top(0);
            }
            if current != Section::Desktop {
                device_search.set(None);
            }
            if current != Section::Services {
                tunnel_search.set(None);
            }
            if navigating {
                audit_cursors.update(Vec::clear);
                record_query.set(String::new());
                pending_revoke.set(None);
                selected.set(None);
                rows.set(Vec::new());
                audit_page.set(None);
                error.set(String::new());
                notice.set(String::new());
            }
            let revision = load_revision.get_untracked().saturating_add(1);
            load_revision.set(revision);
            let session = session_revision.get_untracked();
            if matches!(
                current,
                Section::Services
                    | Section::Quotas
                    | Section::General
                    | Section::About
                    | Section::Security
                    | Section::Spaces
                    | Section::Devices
                    | Section::Diagnostics
            ) {
                rows.set(Vec::new());
                audit_page.set(None);
                return;
            }
            loading_records.set(true);
            let auth_sdk = sdk.clone();
            spawn_local(async move {
                let result = load_records(sdk, current, 0).await;
                if load_revision.get_untracked() != revision
                    || session_revision.get_untracked() != session
                    || screen.get_untracked() != Screen::Workspace
                {
                    return;
                }
                match result {
                    Ok((data, policy, audit)) => {
                        if let Some(previous) = selected.get_untracked() {
                            let latest = data.rows.iter().find(|row| row.key == previous.key);
                            if latest != Some(&previous) {
                                selected.set(latest.cloned());
                            }
                        }
                        rows.set(data.rows);
                        empty_text.set(data.empty);
                        audit_cursors.update(Vec::clear);
                        audit_page.set(audit);
                        if let Some((revision, value)) = policy {
                            policy_revision.set(revision);
                            forwarding.set(value.server_forwarding);
                            peer_path.set(value.peer_path_mode);
                            ingress.set(value.public_ingress);
                        }
                        if let Some(id) = device_search.get_untracked() {
                            device_search.set(None);
                            if let Some(device) = rows.with_untracked(|rows| {
                                rows.iter()
                                    .find(|device| device.id == id && device.connectable)
                                    .cloned()
                            }) {
                                selected.set(Some(device));
                                focus_page_element(None, "selected-device-title".into());
                            }
                        }
                        if rows.with(Vec::is_empty) {
                            selected.set(None);
                        }
                    }
                    Err(problem) if problem.requires_sign_in => {
                        auth_failure.run(auth_sdk);
                        return;
                    }
                    Err(problem) => error.set(problem.message),
                }
                loading_records.set(false);
            });
        }
    });

    let live_loaded = RwSignal::new(0_u64);
    let live_pending = RwSignal::new(false);
    Effect::new(move |_| {
        let count = live.refresh.get();
        let ready = !loading_records.get() && !live_pending.get();
        let current = section.get();
        if count == live_loaded.get()
            || !ready
            || !matches!(
                current,
                Section::Desktop | Section::Hosts | Section::Requests
            )
            || screen.get() != Screen::Workspace
        {
            return;
        }
        let Some(sdk) = api.get_value() else {
            return;
        };
        let load_id = load_revision.get_untracked();
        let session = session_revision.get_untracked();
        live_pending.set(true);
        spawn_local(async move {
            let result = load_records(sdk.clone(), current, 0).await;
            if session_revision.get_untracked() == session
                && load_revision.get_untracked() == load_id
            {
                match result {
                    Ok((data, _, _)) => {
                        if let Some(previous) = selected.get_untracked() {
                            let latest = data.rows.iter().find(|row| {
                                row.key == previous.key
                                    && (current != Section::Desktop || row.connectable)
                            });
                            if latest != Some(&previous) {
                                selected.set(latest.cloned());
                            }
                        }
                        rows.set(data.rows);
                        empty_text.set(data.empty);
                    }
                    Err(problem) if problem.requires_sign_in => auth_failure.run(sdk),
                    Err(_) => (),
                }
            }
            live_loaded.set(count);
            live_pending.set(false);
        });
    });

    let load_more_auth_failure = auth_failure;
    let load_more_clear_workspace = clear_workspace;
    let turn_audit_page = Callback::new(move |older: bool| {
        if loading_records.get_untracked() || section.get_untracked() != Section::Audit {
            return;
        }
        let mut cursors = audit_cursors.get_untracked();
        if older {
            let Some(page) = audit_page.get_untracked().filter(|page| page.more) else {
                return;
            };
            cursors.push(page.next_sequence);
        } else if cursors.pop().is_none() {
            return;
        };
        let cursor = cursors.last().copied().unwrap_or_default();
        let Some(sdk) = api.get_value() else {
            load_more_clear_workspace.run(());
            screen.set(Screen::SignIn);
            error.set(
                t(
                    "会话已结束，请重新登录。",
                    "Your session ended. Sign in again.",
                )
                .into(),
            );
            return;
        };
        let revision = load_revision.get_untracked().saturating_add(1);
        load_revision.set(revision);
        let session = session_revision.get_untracked();
        loading_records.set(true);
        error.set(String::new());
        let auth_sdk = sdk.clone();
        let auth_failure = load_more_auth_failure;
        spawn_local(async move {
            let result = load_records(sdk, Section::Audit, cursor).await;
            if load_revision.get_untracked() != revision
                || session_revision.get_untracked() != session
                || screen.get_untracked() != Screen::Workspace
                || section.get_untracked() != Section::Audit
            {
                return;
            }
            match result {
                Ok((data, _, next_page)) => {
                    selected.set(None);
                    rows.set(data.rows);
                    empty_text.set(data.empty);
                    audit_cursors.set(cursors);
                    audit_page.set(next_page);
                }
                Err(problem) if problem.requires_sign_in => {
                    auth_failure.run(auth_sdk);
                    return;
                }
                Err(problem) => error.set(nestlink_web::localized_detail!(
                    "读取审计记录失败：{}",
                    "Could not load audit records: {}",
                    problem.message
                )),
            }
            loading_records.set(false);
        });
    });

    let verify_origin = origin.clone();
    let display_origin = StoredValue::new_local(origin);
    #[cfg(target_arch = "wasm32")]
    let retry_verification = StoredValue::new(false);
    let verify_server = UnsyncCallback::new(move |()| {
        if busy.get_untracked() {
            return;
        }
        error.set(String::new());
        notice.set(String::new());
        let session = session_revision.get_untracked().saturating_add(1);
        session_revision.set(session);
        load_revision.set(load_revision.get_untracked().saturating_add(1));
        api.set_value(None);
        deployment_id.set(None);
        server_ready.set(false);
        busy.set(true);
        let server_origin = verify_origin.clone();
        spawn_local(async move {
            #[cfg(target_arch = "wasm32")]
            retry_verification.set_value(false);
            match Sdk::connect_origin(&server_origin, false).await {
                Ok(mut sdk) => {
                    #[cfg(target_arch = "wasm32")]
                    if let Some(saved) = selected_browser_session() {
                        let restored = sdk.restore_browser_session(saved.clone()).await;
                        if session_revision.get_untracked() != session {
                            return;
                        }
                        match restored {
                            Ok(()) => {
                                deployment_id.set(Some(sdk.health().deployment_id.clone()));
                                principal.set(sdk.principal().cloned());
                                api.set_value(Some(Rc::new(futures_util::lock::Mutex::new(sdk))));
                                server_ready.set(true);
                                screen.set(Screen::Workspace);
                                busy.set(false);
                                let page = routes::current_section();
                                load.run(page.key().to_owned());
                                return;
                            }
                            Err(problem)
                                if matches!(problem, SdkError::SignIn)
                                    || matches!(&problem, SdkError::Api(status, _) if status.as_u16() == 401) =>
                            {
                                forget_browser_session(&saved);
                            }
                            Err(problem) => {
                                retry_verification
                                    .set_value(wake::transient(problem.diagnostic_failure()));
                                error.set(i18n::sdk_error(&problem).into());
                                busy.set(false);
                                return;
                            }
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = &mut sdk;
                    if session_revision.get_untracked() != session {
                        return;
                    }
                    deployment_id.set(Some(sdk.health().deployment_id.clone()));
                    api.set_value(Some(Rc::new(futures_util::lock::Mutex::new(sdk))));
                    server_ready.set(true);
                }
                Err(problem) => {
                    #[cfg(target_arch = "wasm32")]
                    retry_verification.set_value(wake::transient(problem.diagnostic_failure()));
                    error.set(i18n::sdk_error(&problem).to_string());
                }
            }
            busy.set(false);
        });
    });
    #[cfg(target_arch = "wasm32")]
    {
        // A recreated WebView has no tab storage yet. Select the remembered
        // login before deciding whether a cold resume can retry transport loss.
        let restoring = selected_browser_session().is_some() && remote_panel::recovery::restoring();
        verify_server.run(());
        if restoring {
            spawn_local(async move {
                let mut delays = [1, 2, 4, 8, 16, 30].into_iter();
                let mut delay = 1;
                loop {
                    gloo_timers::future::TimeoutFuture::new(delay * 1_000).await;
                    if server_ready.try_get_untracked() != Some(false)
                        || screen.try_get_untracked() != Some(Screen::SignIn)
                        || !remote_panel::recovery::restoring()
                    {
                        break;
                    }
                    if busy.get_untracked()
                        || !remote_panel::recovery::foreground()
                        || !window().navigator().on_line()
                    {
                        delay = 1;
                        continue;
                    }
                    if !retry_verification.get_value() {
                        break;
                    }
                    let Some(next) = delays.next() else { break };
                    delay = next;
                    verify_server.run(());
                }
            });
        }
    }

    let sign_in = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() || !server_ready.get_untracked() {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        remote_panel::recovery::forget();
        error.set(String::new());
        notice.set(String::new());
        busy.set(true);
        let user = username.get_untracked().trim().to_owned();
        let pass = password.get_untracked();

        let session = session_revision.get_untracked();
        password.set(String::new());

        let Some(sdk) = api.get_value() else {
            busy.set(false);
            error.set(
                t(
                    "服务器连接已过期，请重新验证。",
                    "The server connection expired. Verify it again.",
                )
                .into(),
            );
            return;
        };
        spawn_local(async move {
            let result = async {
                let mut sdk = sdk.lock().await;
                sdk.login(
                    user,
                    nestlink_auth::Secret::from_text(pass),
                    None,
                )
                .await
                .map_err(UiError::from)?;
                match sdk.me().await {
                    Ok(user) => Ok(user.principal),
                    Err(problem) => {
                        let problem = UiError::from(problem);
                        if let Err(cleanup) = sdk.logout().await {
                            let cleanup = i18n::sdk_error(&cleanup);
                            return Err(UiError {
                                message: {
                                    let detail = nestlink_web::localized_detail!("服务器未确认刚建立的登录会话已撤销：{}", "The server did not confirm revocation of the newly created session: {}", cleanup);
                                    i18n::join_feedback(&[problem.message, detail], "; ")
                                },
                                requires_sign_in: problem.requires_sign_in,
                            });
                        }
                        Err(problem)
                    }
                }
            }
            .await;
            if session_revision.get_untracked() != session {
                return;
            }
            match result {
                Ok(user) => {
                    #[cfg(target_arch = "wasm32")]
                    save_browser_session(&user.session_id, remember_login.get_untracked());
                    principal.set(Some(user));
                    screen.set(Screen::Workspace);
                    busy.set(false);
                    let page = routes::current_section();
                    load.run(page.key().to_owned());
                }
                Err(problem) => {
                    error.set(nestlink_web::localized_detail!(
                        "登录失败：{}",
                        "Sign-in failed: {}",
                        problem.message
                    ));
                    busy.set(false);
                }
            }
        });
    };

    #[cfg(target_arch = "wasm32")]
    {
        let listener = window_event_listener(leptos::ev::popstate, move |_| {
            if screen.get_untracked() == Screen::Workspace {
                load.run(routes::current_section().key().to_owned());
            }
        });
        on_cleanup(move || listener.remove());
    }

    let sign_out = Callback::new(move |(): ()| {
        if screen.get_untracked() != Screen::Workspace {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        principal.with_untracked(|user| {
            if let Some(user) = user {
                forget_browser_session(&user.session_id);
            }
        });
        clear_workspace.run(());
        screen.set(Screen::SignIn);
        busy.set(true);
        error.set(String::new());
        notice.set(String::new());
        if let Some(sdk) = api.get_value() {
            spawn_local(async move {
                if let Err(problem) = sdk.lock().await.logout().await {
                    let problem = i18n::sdk_error(&problem);
                    error.set(nestlink_web::localized_detail!(
                        "服务器未确认退出：{}",
                        "The server did not confirm sign-out: {}",
                        problem
                    ));
                }
                busy.set(false);
            });
        } else {
            busy.set(false);
        }
    });

    let revoke_auth_failure = auth_failure;
    let revoke_clear_workspace = clear_workspace;
    let revoke_selected = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(item) = pending_revoke.get_untracked() else {
            return;
        };
        pending_revoke.set(None);
        let Some(sdk) = api.get_value() else {
            revoke_clear_workspace.run(());
            screen.set(Screen::SignIn);
            error.set(
                t(
                    "会话已结束，请重新登录。",
                    "Your session ended. Sign in again.",
                )
                .into(),
            );
            return;
        };
        busy.set(true);
        error.set(String::new());
        let item_kind = item.kind;
        let item_id = item.id;
        let destination = section.get_untracked();
        let auth_sdk = sdk.clone();
        let session = session_revision.get_untracked();
        spawn_local(async move {
            let result = match item_kind {
                "device" => sdk.lock().await.revoke_device(&item_id).await,
                "node" => sdk.lock().await.revoke_node(&item_id).await,
                "account" => sdk.lock().await.disable_account(&item_id).await,
                _ => {
                    busy.set(false);
                    return;
                }
            };
            if session_revision.get_untracked() != session {
                return;
            }
            busy.set(false);
            let still_visible = section.get_untracked() == destination;
            match result {
                Ok(()) if !still_visible => return,
                Ok(()) => notice.set(
                    t(
                        "撤销已提交并获服务端确认。",
                        "Revocation was submitted and confirmed by the server.",
                    )
                    .into(),
                ),
                Err(problem) => {
                    let problem = UiError::from(problem);
                    if problem.requires_sign_in {
                        revoke_auth_failure.run(auth_sdk);
                        return;
                    }
                    if !still_visible {
                        return;
                    }
                    error.set(nestlink_web::localized_detail!(
                        "撤销未完成：{}",
                        "Revocation did not complete: {}",
                        problem.message
                    ));
                }
            }
            load.run(destination.key().to_owned());
        });
    };

    let policy_auth_failure = auth_failure;
    let policy_clear_workspace = clear_workspace;
    let save_policy = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() || loading_records.get_untracked() {
            return;
        }
        let Some(sdk) = api.get_value() else {
            policy_clear_workspace.run(());
            screen.set(Screen::SignIn);
            error.set(
                t(
                    "会话已结束，请重新登录。",
                    "Your session ended. Sign in again.",
                )
                .into(),
            );
            return;
        };
        busy.set(true);
        error.set(String::new());
        notice.set(String::new());
        let update = PolicyUpdate {
            expected_revision: policy_revision.get_untracked(),
            policy: NetworkPolicy {
                server_forwarding: forwarding.get_untracked(),
                peer_path_mode: peer_path.get_untracked(),
                public_ingress: ingress.get_untracked(),
            },
        };
        if update.policy.server_forwarding == "deny"
            && (update.policy.peer_path_mode != "direct_only"
                || update.policy.public_ingress != "disabled")
        {
            error.set(t("禁止服务器转发时，路径必须设为“仅直连”，公网入口必须关闭。", "When server forwarding is denied, select Direct only and disable public ingress.").into());
            busy.set(false);
            return;
        }
        let auth_sdk = sdk.clone();
        let session = session_revision.get_untracked();
        spawn_local(async move {
            let result = sdk.lock().await.set_policy(update).await;
            if session_revision.get_untracked() != session {
                return;
            }
            busy.set(false);
            let still_visible = section.get_untracked() == Section::Network;
            match result {
                Ok(_) => {
                    if still_visible {
                        notice.set(t("策略已保存。", "Policy saved.").into());
                        load.run(Section::Network.key().to_owned());
                    }
                }
                Err(problem) => {
                    let problem = UiError::from(problem);
                    if problem.requires_sign_in {
                        policy_auth_failure.run(auth_sdk);
                        return;
                    }
                    if still_visible {
                        error.set(nestlink_web::localized_detail!(
                            "策略未保存：{}",
                            "Policy was not saved: {}",
                            problem.message
                        ));
                    }
                }
            }
        });
    };

    let account_auth_failure = auth_failure;
    let account_clear_workspace = clear_workspace;
    let create_account = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let Some(sdk) = api.get_value() else {
            account_clear_workspace.run(());
            screen.set(Screen::SignIn);
            error.set(
                t(
                    "会话已结束，请重新登录。",
                    "Your session ended. Sign in again.",
                )
                .into(),
            );
            return;
        };
        let name = account_name.get_untracked().trim().to_owned();
        let pass = account_password.get_untracked();
        account_password.set(String::new());
        account_create_error.set(String::new());
        busy.set(true);
        error.set(String::new());
        let auth_sdk = sdk.clone();
        let session = session_revision.get_untracked();
        spawn_local(async move {
            let result = sdk
                .lock()
                .await
                .create_account(name, nestlink_auth::Secret::from_text(pass))
                .await;
            if session_revision.get_untracked() != session {
                return;
            }
            busy.set(false);
            let still_visible = section.get_untracked() == Section::Accounts;
            match result {
                Ok(_) => {
                    account_name.set(String::new());
                    account_create_open.set(false);
                    if still_visible {
                        notice.set(t("账号已创建。", "Account created.").into());
                        load.run(Section::Accounts.key().to_owned());
                    }
                }
                Err(problem) => {
                    let problem = UiError::from(problem);
                    if problem.requires_sign_in {
                        account_auth_failure.run(auth_sdk);
                        return;
                    }
                    account_create_error.set(nestlink_web::localized_detail!(
                        "账号未创建：{}",
                        "Account was not created: {}",
                        problem.message
                    ));
                }
            }
        });
    };

    let sign_in_state = SignInState {
        username,
        password,
        remember: remember_login,
        busy,
        server_ready,
        origin: Signal::derive(move || display_origin.get_value()),
    };
    let submit = UnsyncCallback::new(sign_in);
    let choose_search_result = UnsyncCallback::new(move |target| match target {
        search_menu::SearchTarget::Device(id) => {
            device_search.set(Some(id));
            load.run(Section::Desktop.key().to_owned());
        }
        search_menu::SearchTarget::Tunnel(tunnel) => {
            tunnel_search.set(Some(tunnel));
            load.run(Section::Services.key().to_owned());
        }
        search_menu::SearchTarget::Page(page) => load.run(page.key().to_owned()),
    });
    #[cfg(target_arch = "wasm32")]
    {
        let keyboard = window_event_listener(leptos::ev::keydown, move |event| {
            if (event.ctrl_key() || event.meta_key())
                && !event.alt_key()
                && !event.is_composing()
                && !event.default_prevented()
                && event.key().eq_ignore_ascii_case("k")
                && screen.get_untracked() == Screen::Workspace
                && remote_target.with_untracked(Option::is_none)
            {
                if !search_menu_open.get_untracked()
                    && web_sys::window()
                        .and_then(|window| window.document())
                        .is_some_and(|document| {
                            document
                                .query_selector("dialog[open]")
                                .ok()
                                .flatten()
                                .is_some()
                        })
                {
                    return;
                }
                event.prevent_default();
                search_menu_open.update(|is_open| *is_open = !*is_open);
            }
        });
        on_cleanup(move || keyboard.remove());
    }
    view! {
        <Show when=move || screen.get() == Screen::SignIn>
            <header class="app-topbar entry-topbar"><LanguageSelector /></header>
            <SignInPage state=sign_in_state translate=t submit retry=verify_server><Feedback error notice /></SignInPage>
        </Show>

        <Show when=move || screen.get() == Screen::Workspace>
            {move || {
                let user = workspace_user.get();
                let is_admin = user.as_ref().is_some_and(|value| value.2);
                let display_name = user.as_ref().map(|value| value.1.clone()).unwrap_or_default();
                let account_initial = display_name.chars().next().unwrap_or('N').to_uppercase().to_string();
                let refresh_label = move || if loading_records.get() { t("正在更新…", "Updating…") } else { t("刷新", "Refresh") };
                view! {
                    <header class="app-topbar">
                        <Brand />
                        <aside class="sidebar">
                            <nav id="workspace-navigation" aria-label=move || t("主导航", "Main navigation")>
                                <NavButton section current=Section::Desktop load />
                                <NavButton section current=Section::Services load />
                                <NavButton section current=Section::Spaces load />
                                <NavButton section current=Section::Requests load />
                                <NavButton section current=Section::General load />
                            </nav>
                            <div class="rail-tools">
                                {is_admin.then(|| view! {
                                    <button type="button" aria-label=move || t("管理中心", "Administration") title=move || t("管理中心", "Administration") on:click=move |_| load.run(Section::Accounts.key().to_owned())><Glyph icon=Icon::Shield /><span>{move || t("管理中心", "Admin")}</span></button>
                                })}
                            </div>
                        </aside>
                        <button class="device-finder" type="button" on:click=move |_| search_menu_open.set(true)
                            aria-label=move || t("搜索设备、隧道、组网或操作", "Search devices, tunnels or actions")
                            aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k"><Glyph icon=Icon::Search /><span>{move || t("搜索", "Search")}</span><kbd>"Ctrl K"</kbd></button>
                        <span class="topbar-context" title=move || display_origin.get_value()>
                            <span class="presence-dot" class:online=move || live.connected.get() aria-hidden="true"></span>
                            <span>{move || if live.connected.get() { t("已连接", "Connected") } else { t("正在连接实时更新", "Connecting live updates") }}</span>
                        </span>
                        <LanguageSelector />
                        <button class="account-menu" type="button" aria-haspopup="dialog" aria-label=move || t("账号菜单", "Account menu")
                            on:click=move |_| account_open.set(true)>
                            <span class="account-avatar" aria-hidden="true">{account_initial}</span>
                            <span class="user-name">{display_name.clone()}</span>
                        </button>
                        <TaskDialog open=account_open.into() label=Signal::derive(move || t("我的账号", "My account").to_owned())
                            on_close=Callback::new(move |_| account_open.set(false))>
                            <h2>{move || t("我的账号", "My account")}</h2>
                            <p class="account-display-name">{display_name}</p>
                            <button class="secondary" type="button" data-action="sign-out" on:click=move |_| {
                                account_open.set(false);
                                sign_out.run(());
                            }>{move || t("退出登录", "Sign out")}</button>
                        </TaskDialog>
                    </header>
                    <search_menu::SearchMenu api session_revision open=search_menu_open is_admin
                      choose=choose_search_result auth_failure />
                    <div class="workspace" class:device-selected=move || section.get() == Section::Desktop && selected.with(Option::is_some)>
                        <a class="skip-link" href="#workspace-main">{move || t("跳到页面内容", "Skip to page content")}</a>
                        <main node_ref=workspace_main class="content" id="workspace-main" tabindex="-1"
                            data-active-section=move || section.get().key()>
                            <header class="page-head" class:home-head=move || section.get() == Section::Desktop class:tunnels-head=move || section.get() == Section::Services>
                                <div class="page-heading">
                                    <h1>{move || section.get().title()}</h1>
                                    <p>{move || section.get().description()}</p>
                                </div>
                                <Show when=move || !matches!(section.get(), Section::Desktop | Section::Services | Section::Spaces | Section::General | Section::About)><button class="secondary refresh-button" type="button" title=refresh_label aria-label=refresh_label on:click=move |_| load.run(section.get_untracked().key().to_owned()) disabled=move || loading_records.get()>
                                    <svg class="workspace-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 4v5h-5 M20 9a8 8 0 1 0 .4 5" /></svg>
                                    <span>{refresh_label}</span>
                                </button></Show>
                            </header>
                            <div class="workspace-section-layout" class:settings-layout=move || section.get().settings_group().is_some()>
                                <Show when=move || section.get().settings_group().is_some()>
                                    <settings_panel::SettingsSections section is_admin load />
                                </Show>
                                <div class="workspace-section-body settings-body">
                            <Feedback error notice />
                            <settings_panel::SettingsSubnav section load />
                            <Show when=move || section.get() == Section::General><settings_panel::GeneralSettings /></Show>
                            <Show when=move || section.get() == Section::About>
                                <AboutSettings version=env!("CARGO_PKG_VERSION") translate=t />
                            </Show>
                            <div hidden=move || section.get() != Section::Diagnostics><setup_panel::SetupPanel api session_revision auth_failure load is_admin /></div>
                            <div hidden=move || section.get() != Section::Devices>
                                <login_devices_panel::LoginDevicesPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Devices) auth_failure sign_out />
                            </div>
                            <Show when=move || section.get() == Section::Spaces>
                                <spaces_panel::SpacesPanel api session_revision auth_failure is_admin active=Signal::derive(move || section.get() == Section::Spaces) />
                            </Show>
                            <Show when=move || section.get() == Section::Desktop>
                                <DesktopWorkspace rows selected loading=loading_records remote_target connected=live.connected load api session_revision activity />
                            </Show>
                            <Show when=move || section.get() == Section::Requests>
                                <session_history::Timeline history api session_revision load />
                            </Show>
                            <div hidden=move || section.get() != Section::Services>
                                <services_panel::ServicesPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Services) auth_failure search=tunnel_search />
                            </div>
                            <div hidden=move || section.get() != Section::Quotas>
                                <service_quota_panel::ServiceQuotaPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Quotas) auth_failure />
                            </div>
                            <div hidden=move || section.get() != Section::Security>
                                <account_security_panel::AccountSecurityPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Security) auth_failure password_changed />
                            </div>
                            <Show when=move || match section.get() {
                                Section::Desktop | Section::Services | Section::Quotas | Section::General | Section::About | Section::Security | Section::Spaces | Section::Devices | Section::Diagnostics => false,
                                Section::Requests => !rows.with(Vec::is_empty),
                                _ => true,
                            }>
                            <div class="content-grid" class:policy-workspace=move || section.get() == Section::Network>
                                <section class="list-pane" aria-label=move || t("当前列表", "Current list")>
                                    {move || (section.get() == Section::Network).then(|| view! {
                                        <form class="policy-form" on:submit=save_policy>
                                            <div class="section-heading">
                                                <h2>{move || t("转发策略", "Forwarding policy")}</h2>
                                                <button class="secondary" type="submit" disabled=move || busy.get() || loading_records.get()>{move || t("保存策略", "Save policy")}</button>
                                            </div>
                                            <label for="forwarding">{move || t("服务器转发", "Server forwarding")}</label>
                                            <select id="forwarding" disabled=move || busy.get() prop:value=move || forwarding.get() on:change=move |event| forwarding.set(event_target_value(&event))>
                                                <option value="deny">{move || t("禁止用户业务转发", "Deny user traffic forwarding")}</option>
                                                <option value="allow">{move || t("允许符合授权的转发", "Allow authorized forwarding")}</option>
                                            </select>
                                            <label for="peer-path">{move || t("远控路径", "Remote access path")}</label>
                                            <select id="peer-path" disabled=move || busy.get() prop:value=move || peer_path.get() on:change=move |event| peer_path.set(event_target_value(&event))>
                                                <option value="direct_only">{move || t("仅直连", "Direct only")}</option>
                                                <option value="direct_preferred">{move || t("直连优先，可中继", "Prefer direct, allow relay")}</option>
                                                <option value="relay_only">{move || t("仅中继", "Relay only")}</option>
                                            </select>
                                            <label for="ingress">{move || t("公网服务入口", "Public service ingress")}</label>
                                            <select id="ingress" disabled=move || busy.get() prop:value=move || ingress.get() on:change=move |event| ingress.set(event_target_value(&event))>
                                                <option value="disabled">{move || t("关闭", "Disabled")}</option>
                                                <option value="enabled">{move || t("启用", "Enabled")}</option>
                                            </select>
                                            <p class="muted">{move || t("保存后，新请求将采用这些设置。", "New requests use these settings after you save.")}</p>
                                        </form>
                                    })}
                                    {move || (section.get() == Section::Accounts && is_admin).then(|| view! {
                                        <TaskDialog open=Signal::derive(move || account_create_open.get()) label=Signal::derive(move || t("创建账号", "Create account").to_owned()) on_close=close_account_create>
                                            <form class="account-create-form" on:submit=create_account>
                                                <header class="dialog-head"><h2>{move || t("创建账号", "Create account")}</h2><p>{move || t("新账号默认不具备管理员权限。", "New accounts do not have administrator permissions by default.")}</p></header>
                                                <div class="dialog-body form-stack">
                                                    <label for="new-account">{move || t("账号名", "Account name")}</label>
                                                    <input id="new-account" autocomplete="off" required=true maxlength="128" disabled=move || busy.get() prop:value=move || account_name.get() on:input=move |event| account_name.set(event_target_value(&event)) />
                                                    <label for="new-account-password">{move || t("初始密码", "Initial password")}</label>
                                                    <input id="new-account-password" type="password" autocomplete="new-password" required=true maxlength="1024" disabled=move || busy.get() prop:value=move || account_password.get() on:input=move |event| account_password.set(event_target_value(&event)) />
                                                    <p class="form-error" role="alert">{move || account_create_error.get()}</p>
                                                </div>
                                                <footer class="confirmation-actions"><button class="secondary" type="button" disabled=move || busy.get() on:click=move |_| close_account_create.run(())>{move || t("取消", "Cancel")}</button><button class="primary" type="submit" disabled=move || busy.get()>{move || if busy.get() { t("正在创建…", "Creating…") } else { t("创建账号", "Create account") }}</button></footer>
                                            </form>
                                        </TaskDialog>
                                    })}
                                    <div hidden=move || section.get() == Section::Network><div class="section-heading list-heading">
                                        <div><h2>{move || list_heading(section.get())}</h2><p>{move || localized_format!("{} 项", "{} items", visible_records.with(Vec::len))}</p></div>
                                        {move || (section.get() == Section::Accounts && is_admin).then(|| view! {
                                            <button class="primary" type="button" data-action="create-account" disabled=move || busy.get() on:click=move |_| account_create_open.set(true)>{move || t("创建账号", "Create account")}</button>
                                        })}
                                    </div>
                                    <label class="directory-filter" for="record-filter">{move || t("筛选已加载的记录", "Filter loaded records")}
                                        <input id="record-filter" type="search" autocomplete="off" placeholder=move || {
                                            if section.get() == Section::Audit { t("事件、操作者或时间", "Event, actor or time") }
                                            else { t("名称、标识或状态", "Name, identifier or status") }
                                        } prop:value=move || record_query.get() on:input=move |ev| {
                                            let value = event_target_value(&ev);
                                            let query = value.trim().to_lowercase();
                                            if selected.with_untracked(|record| record.as_ref().is_some_and(|record| !record.matches_filter(&query))) {
                                                selected.set(None);
                                            }
                                            record_query.set(value);
                                        } />
                                    </label>
                                    <div class="records" aria-live="polite">
                                        <Show when=move || visible_records.with(Vec::is_empty)><p class="empty-state">{move || if rows.with(Vec::is_empty) { empty_text.get().current() } else { t("没有匹配的记录。", "No matching records.").to_owned() }}</p></Show>
                                        <Show when=move || matches!(section.get(), Section::Accounts | Section::Nodes | Section::Audit)>
                                            <admin_records::AdminRecords section=section rows=visible_records selected=selected />
                                        </Show>
                                        <Show when=move || !matches!(section.get(), Section::Accounts | Section::Nodes | Section::Audit)>
                                        <For each=move || visible_records.get() key=|item| item.key.clone() children=move |item| {
                                            let row = item.clone();
                                            let active_key = item.key.clone();
                                            let pressed_key = item.key.clone();
                                            let detail = item.detail.clone();
                                            let status = item.status.clone();
                                            view! {
                                                <button class=move || if selected.with(|chosen| chosen.as_ref().is_some_and(|v| v.key == active_key)) { "record selected" } else { "record" }
                                                    type="button" aria-pressed=move || selected.with(|chosen| chosen.as_ref().is_some_and(|v| v.key == pressed_key)).to_string()
                                                    on:click=move |_| { if !selected.with_untracked(|chosen| chosen.as_ref().is_some_and(|v| v.key == row.key)) { selected.set(Some(row.clone())); } }>
                                                    <span class="record-main"><strong>{item.title}</strong><small>{move || detail.current()}</small></span>
                                                    <span class="record-status">{move || status.current()}</span>
                                                </button>
                                            }
                                        } />
                                        </Show>
                                    </div>
                                    {move || (section.get() == Section::Audit).then(|| view! {
                                        <div class="audit-pagination" aria-live="polite">
                                            <Show when=move || audit_page.get().is_some_and(|page| page.history_pruned)>
                                                <p class="muted">{move || t("更早的部分审计记录已按保留策略清理。", "Earlier audit records were removed under the retention policy.")}</p>
                                            </Show>
                                            <button class="secondary" type="button" on:click=move |_| turn_audit_page.run(false) disabled=move || loading_records.get() || audit_cursors.with(Vec::is_empty)>
                                                {move || t("较新记录", "Newer records")}
                                            </button>
                                            {move || audit_page.get().is_some_and(|page| page.more).then(|| view! {
                                                <button class="secondary" type="button" on:click=move |_| turn_audit_page.run(true) disabled=move || loading_records.get()>
                                                    {move || t("较早记录", "Older records")}
                                                </button>
                                            })}
                                        </div>
                                    })}
                                    </div>
                                </section>
                                <aside hidden=move || section.get() == Section::Network class="detail-pane" aria-label=move || t("所选项目详情", "Selected item details") aria-live="polite" aria-atomic="true">
                                    {move || if let Some(item) = selected.get().filter(|record| record.matches_filter(&record_query.get().trim().to_lowercase())) {
                                        let revocable = matches!(item.kind, "device" | "node" | "account");
                                        let detail = item.detail.clone();
                                        let status = item.status.clone();
                                        view! {
                                            <p class="entry-kicker">{move || t("详情", "Details")}</p>
                                            <h2>{item.title.clone()}</h2>
                                            <p class="record-status detail-status">{move || status.current()}</p>
                                            <dl>
                                                <dt>{move || t("说明", "Description")}</dt><dd>{move || detail.current()}</dd>
                                                {(item.kind != "audit").then(|| view! {
                                                    <dt>{move || t("资源 ID", "Resource ID")}</dt><dd><code>{item.id.clone()}</code></dd>
                                                })}
                                            </dl>
                                            {(item.kind == "audit").then(|| view! {
                                                <section>
                                                    <h3>{move || t("技术详情", "Technical details")}</h3>
                                                    <dl><dt>{move || t("资源标识", "Resource identifier")}</dt><dd><code>{item.id.clone()}</code></dd></dl>
                                                </section>
                                            })}
                                            {(is_admin && item.is_edge_node).then(|| view! { <edge_namespace_panel::EdgeNamespacePanel api node_id=item.id.clone() session_revision auth_failure /> })}
                                            {(is_admin && item.is_relay_node).then(|| view! {
                                                <node_relay_attributes_panel::TurnEndpointsPanel api node_id=item.id.clone() session_revision auth_failure />
                                                <node_relay_attributes_panel::NodeRelayAttributesPanel api node_id=item.id.clone() session_revision auth_failure />
                                            })}
                                            {item.connectable.then(|| {
                                                let id = item.id.clone();
                                                let name = item.title.clone();
                                                let options = RwSignal::new(SessionOptions::for_device(&id));
                                                view! {
                                                    <AccessFields options disabled=Signal::derive(move || busy.get()) />
                                                    <button class="primary" type="button" disabled=move || busy.get() on:click=move |_| open_remote_target(remote_target, &id, &name, options.get_untracked())>{move || t("请求连接", "Request connection")}</button>
                                                }
                                            })}
                                            {revocable.then(|| view! {
                                                <button class="danger" type="button" on:click=move |_| pending_revoke.set(selected.get_untracked()) disabled=move || busy.get()>{move || t("撤销授权", "Revoke access")}</button>
                                            })}
                                        }.into_any()
                                    } else {
                                        view! { <div class="detail-empty"><BrandMark small=true /><h2>{move || t("选择一项查看详情", "Select an item for details")}</h2><p>{move || t("这里显示服务器返回的当前状态。", "Current state returned by the server appears here.")}</p></div> }.into_any()
                                    }}
                                </aside>
                            </div>
                            </Show>
                                </div>
                            </div>
                        </main>
                    </div>
                }
            }}
        </Show>
        <Show when=move || pending_revoke.with(Option::is_some)>
            <TaskDialog open=Signal::derive(move || pending_revoke.with(Option::is_some)) label=Signal::derive(move || t("撤销授权", "Revoke access").to_owned()) on_close=Callback::new(move |()| pending_revoke.set(None))>
                <h2>{move || t("撤销所选对象的授权？", "Revoke access for this item?")}</h2><p>{move || pending_revoke.with(|value| value.as_ref().map(|value| value.title.clone()).unwrap_or_default())}</p>
                <p class="muted">{move || t("相关的现有连接会停止。请确认所选对象后继续。", "Related active connections will stop. Confirm the selected item before continuing.")}</p>
                <div class="confirmation-actions"><button class="secondary" type="button" on:click=move |_| pending_revoke.set(None)>{move || t("取消", "Cancel")}</button><button class="danger" type="button" disabled=move || busy.get() on:click=revoke_selected>{move || t("确认撤销", "Confirm revocation")}</button></div>
            </TaskDialog>
        </Show>
        {remote_panel_view(api, remote_target, session_revision, live, activity, history)}
    }
}

fn remote_panel_view(
    api: Api,
    target: RwSignal<Option<RemoteTarget>>,
    session_revision: RwSignal<u64>,
    live: live_events::LiveSignals,
    activity: device_activity::DeviceActivity,
    history: session_history::BrowserHistory,
) -> AnyView {
    #[cfg(target_arch = "wasm32")]
    {
        view! { <remote_panel::RemotePanel api target session_revision live_connected=live.connected approval_change=live.approval activity history /> }.into_any()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            api,
            target,
            session_revision,
            live.connected,
            live.approval,
            activity,
            history,
        );
        ().into_any()
    }
}

#[component]
fn LanguageSelector() -> impl IntoView {
    view! {
        <div class="language-selector" role="group" aria-label=move || t("显示语言", "Display language")>
            <button class="text-button" type="button" lang="zh-CN"
                aria-pressed=move || (!i18n::english()).to_string()
                on:click=move |_| i18n::set_english(false)>
                "简体中文"
            </button>
            <button class="text-button" type="button" lang="en"
                aria-pressed=move || i18n::english().to_string()
                on:click=move |_| i18n::set_english(true)>
                "English"
            </button>
        </div>
    }
}

#[component]
fn Brand() -> impl IntoView {
    view! {
        <div class="brand" aria-label="NestLink">
            <BrandMark />
            <span class="brand-name">NestLink</span>
        </div>
    }
}

#[component]
fn BrandMark(#[prop(optional)] small: bool) -> impl IntoView {
    view! {
        <svg class=if small { "brand-mark small" } else { "brand-mark" } viewBox="0 0 512 512" aria-hidden="true" focusable="false">
            <rect x="8" y="8" width="496" height="496" rx="116" fill="#7850B2" />
            <polyline points="154,342 154,196 200,150" fill="none" stroke="#FFFFFF" stroke-width="44" stroke-linecap="round" stroke-linejoin="round" />
            <polyline points="358,170 358,316 312,362" fill="none" stroke="#FFFFFF" stroke-width="44" stroke-linecap="round" stroke-linejoin="round" />
            <line x1="190" y1="190" x2="322" y2="322" stroke="#FFFFFF" stroke-width="44" stroke-linecap="round" />
        </svg>
    }
}

#[component]
fn WorkspaceIcon(kind: Section) -> impl IntoView {
    let path = match kind {
        Section::Desktop | Section::Hosts => "M3 4h18v12H3z M8 21h8 M12 16v5",
        Section::Spaces => "M12 2l9 5v10l-9 5-9-5V7z M3 7l9 5 9-5 M12 12v10",
        Section::Diagnostics => "M3 12h4l3-8 4 16 3-8h4",
        Section::Nodes => "M3 3h18v6H3z M3 15h18v6H3z M7 6h1 M7 18h1",
        Section::Services => "M3 5h6v6H3z M15 13h6v6h-6z M9 8h7v5 M5 11v7h10",
        Section::Devices => "M3 3h13v10H3z M7 17h5 M10 13v4 M18 9h4v12h-8v-8",
        Section::Requests => "M5 5h14v16H5z M9 2v6 M15 2v6 M8 12h8 M8 16h5",
        Section::Quotas => "M4 20V10h4v10 M10 20V4h4v16 M16 20v-7h4v7",
        Section::Network => "M8 2h8v6H8z M2 16h8v6H2z M14 16h8v6h-8z M12 8v5 M6 16v-3h12v3",
        Section::General | Section::About | Section::Security => {
            "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5z M8 12l3 3 5-6"
        }
        Section::Accounts => "M8 3h8v8H8z M4 22v-5l4-3h8l4 3v5",
        Section::Audit => "M5 2h10l4 4v16H5z M14 2v5h5 M8 11h8 M8 15h8 M8 19h5",
    };
    view! { <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d=path /></svg> }
}

fn open_remote_target(
    remote_target: RwSignal<Option<RemoteTarget>>,
    id: &str,
    name: &str,
    options: SessionOptions,
) {
    options.permissions.remember(id);
    remote_target.set(Some(RemoteTarget {
        destination: RemoteDestination::Device(id.to_owned()),
        name: name.to_owned(),
        options,
    }));
}

#[component]
fn Feedback(error: RwSignal<String>, notice: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="feedback" aria-live="polite">
            <Show when=move || !error.get().is_empty()>
                <p class="error-message" role="alert">{move || i18n::feedback_text(&error.get())} <button type="button" on:click=move |_| error.set(String::new())>{move || t("关闭", "Dismiss")}</button></p>
            </Show>
            <Show when=move || !notice.get().is_empty()>
                <p class="notice-message">{move || i18n::feedback_text(&notice.get())} <button type="button" on:click=move |_| notice.set(String::new())>{move || t("关闭", "Dismiss")}</button></p>
            </Show>
        </div>
    }
}

#[component]
fn CopyText(
    value: String,
    label: Signal<&'static str>,
    #[prop(optional)] icon: bool,
) -> impl IntoView {
    let copied = RwSignal::new(None::<bool>);
    let copy = move |_| {
        #[cfg(target_arch = "wasm32")]
        if let Some(window) = web_sys::window() {
            let request = window.navigator().clipboard().write_text(&value);
            spawn_local(async move {
                let result = wasm_bindgen_futures::JsFuture::from(request).await;
                let _ = copied.try_set(Some(result.is_ok()));
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = &value;
    };
    view! {
        <button type="button" class=if icon { "reference-icon-button" } else { "secondary" }
            aria-label=move || label.get() title=move || label.get() on:click=copy>
            {if icon { view! { <Glyph icon=Icon::Copy /> }.into_any() } else { (move || label.get()).into_any() }}
        </button>
        <small class:visually-hidden=icon role="status">{move || match copied.get() {
            Some(true) => t("已复制", "Copied"),
            Some(false) => t("可选中文字手动复制。", "Select the text to copy it manually."),
            None => "",
        }}</small>
    }
}

#[component]
fn NavButton(
    section: RwSignal<Section>,
    current: Section,
    load: Callback<String>,
) -> impl IntoView {
    let label = move || match current {
        Section::Desktop => t("远控", "Remote desktop"),
        Section::Services => t("穿透", "Tunnels"),
        Section::General => t("设置", "Settings"),
        Section::Spaces => t("组网", "Spaces"),
        Section::Requests => t("记录", "History"),
        _ => current.title(),
    };
    let in_group = move || {
        let group = section.get().navigation_group();
        group == Some(current)
    };
    view! {
        <button
            type="button"
            data-section=current.key()
            title=label
            aria-label=label
            class=move || if section.get() == current || in_group() { "nav-item active" } else { "nav-item" }
            aria-current=move || if section.get() == current { Some("page") } else if in_group() { Some("location") } else { None }
            on:click=move |_| load.run(current.key().to_owned())
        >
            <Glyph icon=match current {
                Section::Desktop => Icon::Monitor,
                Section::Services => Icon::Link,
                Section::Spaces => Icon::Network,
                Section::Requests => Icon::History,
                _ => Icon::Settings,
            } />
            <span>{label}</span>
        </button>
    }
}

async fn load_records(
    sdk: SdkHandle,
    section: Section,
    audit_after_sequence: u64,
) -> Result<
    (
        PanelData,
        Option<(u64, NetworkPolicy)>,
        Option<AuditPageInfo>,
    ),
    UiError,
> {
    let mut policy = None;
    let mut audit_page = None;
    let data = match section {
        Section::Services
        | Section::Quotas
        | Section::General
        | Section::About
        | Section::Security
        | Section::Spaces
        | Section::Devices
        | Section::Diagnostics => PanelData {
            rows: Vec::new(),
            empty: UiCopy::default(),
        },
        Section::Desktop | Section::Hosts => {
            let result = sdk.lock().await.devices().await.map_err(UiError::from)?;
            PanelData {
                rows: result
                    .into_iter()
                    .map(|view| Record {
                        thumbnail_unix_ms: view.thumbnail_unix_ms,
                        connection_code: if view.revoked {
                            None
                        } else {
                            view.connection_code
                        },
                        file_session: view.device.capabilities.iter().any(|capability| {
                            capability == nestlink_protocol::files::FILE_SESSION_CAPABILITY
                        }),
                        connectable: !view.revoked
                            && view
                                .device
                                .capabilities
                                .iter()
                                .any(|capability| capability == "host"),
                        id: view.device.id.clone(),
                        key: view.device.id.clone(),
                        title: view.device.name,
                        detail: UiCopy::new(
                            format!(
                                "{} / {} 能力 / 路径 {}",
                                view.device.platform,
                                view.device.capabilities.len(),
                                view.device.path_mode
                            ),
                            format!(
                                "{} / {} capabilities / path {}",
                                view.device.platform,
                                view.device.capabilities.len(),
                                view.device.path_mode
                            ),
                        ),
                        status: device_presence(view.revoked, view.online, view.last_seen_unix_ms),
                        online: (!view.revoked).then_some(view.online),
                        kind: "device",
                        is_relay_node: false,
                        is_edge_node: false,
                    })
                    .collect(),
                empty: UiCopy::new(
                    "尚无登记设备。请从设备端完成注册与本机批准。",
                    "No registered devices. Complete registration and local approval on the device.",
                ),
            }
        }
        Section::Requests => {
            let client = sdk.lock().await;
            let result: Vec<RemoteView> = client.pending_remote().await.map_err(UiError::from)?;
            let names: std::collections::HashMap<_, _> = if result.is_empty() {
                std::collections::HashMap::new()
            } else {
                client
                    .devices()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|view| (view.device.id, view.device.name))
                    .collect()
            };
            let device_name = |id: &str| {
                names
                    .get(id)
                    .map(String::as_str)
                    .unwrap_or_else(|| t("其他设备", "Other device"))
            };
            PanelData {
                rows: result
                    .into_iter()
                    .map(|request| Record {
                        connection_code: None,
                        thumbnail_unix_ms: None,
                        id: request.id.clone(),
                        key: request.id.clone(),
                        title: format!(
                            "{} → {}",
                            device_name(&request.controller_device_id),
                            device_name(&request.host_device_id)
                        ),
                        detail: UiCopy::new(
                            permission_summary(&request.permissions, false),
                            permission_summary(&request.permissions, true),
                        ),
                        status: remote_status(&request.status),
                        kind: "request",
                        online: None,
                        is_relay_node: false,
                        is_edge_node: false,
                        connectable: false,
                        file_session: false,
                    })
                    .collect(),
                empty: UiCopy::new(
                    "暂无远控请求。可以从设备目录发起连接。",
                    "No remote access requests yet. Start a connection from the device list.",
                ),
            }
        }
        Section::Network => {
            let current_policy = sdk.lock().await.policy().await.map_err(UiError::from)?;
            policy = Some((current_policy.revision, current_policy.policy));
            PanelData {
                rows: Vec::new(),
                empty: UiCopy::default(),
            }
        }
        Section::Nodes => {
            let result = sdk.lock().await.nodes().await.map_err(UiError::from)?;
            PanelData {
                rows: result
                    .into_iter()
                    .map(|view| {
                        let limit = view.node.bytes_per_second;
                        let rate = if limit >= 1_048_576 {
                            format!("{:.1} MiB/s", limit as f64 / 1_048_576.)
                        } else if limit >= 1024 {
                            format!("{:.1} KiB/s", limit as f64 / 1024.)
                        } else {
                            "<1 KiB/s".to_owned()
                        };
                        Record {
                            connection_code: None,
                            thumbnail_unix_ms: None,
                            id: view.node.id.clone(),
                            key: view.node.id.clone(),
                            title: view.node.name,
                            detail: UiCopy::new(
                                format!("最多 {} 个连接 · {rate}", view.node.max_connections),
                                format!("Up to {} connections · {rate}", view.node.max_connections),
                            ),
                            status: if view.revoked {
                                UiCopy::new("已撤销", "Revoked")
                            } else if view.runtime_id.is_some() {
                                UiCopy::new("已登记运行实例", "Runtime registered")
                            } else {
                                UiCopy::new("等待节点", "Waiting for node")
                            },
                            kind: "node",
                            online: None,
                            is_relay_node: !view.revoked
                                && view
                                    .node
                                    .roles
                                    .contains(&(nestlink_protocol::NodeRole::NodeRelay as i32)),
                            is_edge_node: !view.revoked
                                && view
                                    .node
                                    .roles
                                    .contains(&(nestlink_protocol::NodeRole::NodeEdge as i32)),
                            connectable: false,
                            file_session: false,
                        }
                    })
                    .collect(),
                empty: UiCopy::new(
                    "尚未登记数据节点。节点注册和端点绑定需由受管节点完成。",
                    "No data nodes registered. Managed nodes complete their own registration and endpoint binding.",
                ),
            }
        }
        Section::Accounts => {
            let result = sdk.lock().await.accounts().await.map_err(UiError::from)?;
            PanelData {
                rows: result
                    .into_iter()
                    .map(|account| Record {
                        connection_code: None,
                        thumbnail_unix_ms: None,
                        id: account.id.clone(),
                        key: account.id.clone(),
                        title: account.name,
                        detail: if account.is_admin {
                            UiCopy::new("管理员", "Administrator")
                        } else {
                            UiCopy::new("普通账号", "Standard account")
                        },
                        status: if account.disabled {
                            UiCopy::new("已停用", "Deactivated")
                        } else {
                            UiCopy::new("可登录", "Sign-in enabled")
                        },
                        kind: "account",
                        online: None,
                        is_relay_node: false,
                        is_edge_node: false,
                        connectable: false,
                        file_session: false,
                    })
                    .collect(),
                empty: UiCopy::new("没有可显示的账号。", "No accounts to display."),
            }
        }
        Section::Audit => {
            let sdk = sdk.lock().await;
            let result = sdk
                .recent_audit_page(audit_after_sequence, 50)
                .await
                .map_err(UiError::from)?;
            let names = audit_view::AuditActors::load(&sdk, &result.entries).await;
            audit_page = Some(AuditPageInfo {
                next_sequence: result.next_sequence,
                history_pruned: result.history_pruned,
                more: result.more,
            });
            PanelData {
                rows: result
                    .entries
                    .into_iter()
                    .map(|entry| names.record(entry))
                    .collect(),
                empty: UiCopy::new(
                    "当前保留窗口内没有审计记录。",
                    "No audit records in the current retention window.",
                ),
            }
        }
    };
    Ok((data, policy, audit_page))
}

fn list_heading(section: Section) -> &'static str {
    match section {
        Section::Desktop => t("可连接设备", "Remote devices"),
        Section::Devices => t("登录设备", "Login devices"),
        Section::Services => t("服务目录", "Service catalog"),
        Section::Quotas => t("服务配额", "Service quotas"),
        Section::Requests => t("访问请求", "Access requests"),
        Section::Network => t("部署策略", "Deployment policy"),
        Section::Nodes => t("数据节点", "Data nodes"),
        Section::Hosts => t("已登记主机", "Registered hosts"),
        Section::Spaces => t("网络空间", "Network spaces"),
        Section::Diagnostics => t("连接诊断", "Connection diagnostics"),
        Section::General => SettingsGroup::General.label(t),
        Section::About => SettingsGroup::About.label(t),
        Section::Security => t("账号与安全", "Account and security"),
        Section::Accounts => t("账号目录", "Accounts"),
        Section::Audit => t("最近事件", "Recent events"),
    }
}

fn copy_language(english: bool, chinese: &'static str, english_text: &'static str) -> &'static str {
    if english { english_text } else { chinese }
}

fn permission_summary(values: &[i32], english: bool) -> String {
    use nestlink_protocol::Permission;
    let mut labels = Vec::new();
    for value in values {
        let label = match Permission::try_from(*value) {
            Ok(Permission::View) => copy_language(english, "观看画面", "View screen"),
            Ok(Permission::Input) => copy_language(english, "控制输入", "Control input"),
            Ok(Permission::Audio) => copy_language(english, "音频", "Audio"),
            Ok(Permission::FileRead | Permission::FileWrite) => {
                copy_language(english, "文件传输", "File transfer")
            }
            Ok(Permission::ClipboardRead | Permission::ClipboardWrite) => {
                copy_language(english, "剪贴板共享", "Clipboard sharing")
            }
            _ => copy_language(english, "其他权限", "Other permission"),
        };
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(if english { ", " } else { "、" })
}

fn device_presence(revoked: bool, online: bool, last_seen: Option<u64>) -> UiCopy {
    if revoked {
        return UiCopy::new("已撤销", "Revoked");
    }
    if online {
        return UiCopy::new("在线", "Online");
    }
    let Some(last_seen) = last_seen else {
        return UiCopy::new("离线", "Offline");
    };
    #[cfg(target_arch = "wasm32")]
    let now = js_sys::Date::now() as u64;
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let minutes = now.saturating_sub(last_seen) / 60_000;
    let (time, zh, en) = match minutes {
        0 => return UiCopy::new("离线 · 刚刚在线", "Offline · seen just now"),
        1..60 => (minutes, "分钟", "min"),
        60..1440 => (minutes / 60, "小时", "h"),
        _ => (minutes / 1440, "天", "d"),
    };
    UiCopy::new(
        format!("离线 · {time} {zh}前在线"),
        format!("Offline · seen {time} {en} ago"),
    )
}

fn format_time(unix_ms: u64) -> UiCopy {
    #[cfg(target_arch = "wasm32")]
    if unix_ms <= 253_402_300_799_999 {
        let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix_ms as f64));
        let options = js_sys::Object::new();
        return UiCopy::new(
            String::from(date.to_locale_string("zh-CN", options.as_ref())),
            String::from(date.to_locale_string("en", options.as_ref())),
        );
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(value) = utc_timestamp(unix_ms) {
        return UiCopy::new(value.clone(), value);
    }
    UiCopy::new("时间不可用", "Time unavailable")
}

#[cfg(any(test, not(target_arch = "wasm32")))]
fn utc_timestamp(unix_ms: u64) -> Option<String> {
    // Bound the calendar to four-digit years instead of rendering raw epoch
    // counters or passing an invalid value to a browser Date constructor.
    if unix_ms > 253_402_300_799_999 {
        return None;
    }
    let days = (unix_ms / 86_400_000) as i64 + 719_468;
    let era = days / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_base = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_base + 2) / 5 + 1;
    let month = month_base + if month_base < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let seconds = unix_ms / 1000 % 86_400;
    Some(format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    ))
}

#[cfg(test)]
mod console_time_tests {
    use super::utc_timestamp;

    #[test]
    fn timestamps_are_calendar_dates_with_leap_days_and_bounded_range() {
        assert_eq!(utc_timestamp(0).as_deref(), Some("1970-01-01 00:00:00 UTC"));
        assert_eq!(
            utc_timestamp(951_827_696_000).as_deref(),
            Some("2000-02-29 12:34:56 UTC")
        );
        assert_eq!(
            utc_timestamp(253_402_300_799_999).as_deref(),
            Some("9999-12-31 23:59:59 UTC")
        );
        assert!(utc_timestamp(u64::MAX).is_none());
    }
}

fn remote_status(status: &str) -> UiCopy {
    match status {
        "pending" => UiCopy::new("等待批准", "Pending approval"),
        "approved" => UiCopy::new("已批准", "Approved"),
        "rejected" | "denied" => UiCopy::new("已拒绝", "Denied"),
        "revoked" => UiCopy::new("已撤销", "Revoked"),
        "closed" => UiCopy::new("已结束", "Closed"),
        "expired" => UiCopy::new("已到期", "Expired"),
        _ => status.to_owned().into(),
    }
}

fn modal_ref(open: Signal<bool>) -> NodeRef<leptos::html::Dialog> {
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    Effect::new(move |_| {
        let requested = open.get();
        #[cfg(target_arch = "wasm32")]
        if let Some(element) = dialog.get() {
            if requested && !element.open() {
                let _ = element.show_modal();
            } else if !requested && element.open() {
                element.close();
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = requested;
    });
    dialog
}

#[component]
fn TaskDialog(
    open: Signal<bool>,
    label: Signal<String>,
    on_close: Callback<()>,
    children: Children,
    #[prop(optional)] drawer: bool,
) -> impl IntoView {
    let dialog = modal_ref(open);
    view! {
        <dialog class="task-dialog" class:task-drawer=drawer node_ref=dialog aria-label=move || label.get()
            on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); on_close.run(()); }>
            <button type="button" class="dialog-close" aria-label=move || t("关闭对话框", "Close dialog") on:click=move |_| on_close.run(())>"×"</button>
            {children()}
        </dialog>
    }
}

#[cfg(target_arch = "wasm32")]
fn selected_browser_session() -> Option<String> {
    let window = web_sys::window()?;
    let storage = window.session_storage().ok().flatten();
    let selected = storage
        .as_ref()
        .and_then(|tab| tab.get_item("nestlink.management-session").ok().flatten())
        .or_else(|| {
            window
                .local_storage()
                .ok()
                .flatten()
                .and_then(|local| local.get_item("nestlink.remembered-session").ok().flatten())
        })
        .filter(|id| nestlink_protocol::valid_id(id));
    if let (Some(selected), Some(tab)) = (&selected, storage) {
        let _ = tab.set_item("nestlink.management-session", selected);
    }
    selected
}

#[cfg(target_arch = "wasm32")]
fn save_browser_session(id: &str, remember: bool) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(tab)) = window.session_storage() {
        let _ = tab.set_item("nestlink.management-session", id);
    }
    if remember && let Ok(Some(local)) = window.local_storage() {
        let _ = local.set_item("nestlink.remembered-session", id);
    }
}

#[cfg(target_arch = "wasm32")]
fn forget_browser_session(id: &str) {
    remote_panel::recovery::forget();
    let Some(window) = web_sys::window() else {
        return;
    };
    for (storage, key) in [
        (window.session_storage(), "nestlink.management-session"),
        (window.local_storage(), "nestlink.remembered-session"),
    ] {
        if let Ok(Some(storage)) = storage
            && storage.get_item(key).ok().flatten().as_deref() == Some(id)
        {
            let _ = storage.remove_item(key);
        }
    }
}
