use std::{collections::HashMap, rc::Rc};

#[cfg(target_arch = "wasm32")]
use leptos::mount::mount_to_body;
use leptos::{prelude::*, task::spawn_local};
use nestlink_protocol::api::{NetworkPolicy, PolicyUpdate, Principal, RemoteView};
use nestlink_sdk::{Sdk, SdkError};
use nestlink_web::{
    i18n::{self, text as t},
    localized_format,
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
mod remote_panel;
#[cfg(target_arch = "wasm32")]
use nestlink_web::{browser_clipboard, browser_files, browser_rpc};

mod account_security_panel;
mod edge_namespace_panel;
mod login_devices_panel;
mod network_membership_panel;
mod node_relay_attributes_panel;
mod remote_access;
use remote_access::{AccessFields, SessionOptions};
mod service_quota_panel;
mod services_panel;
mod setup_panel;
mod spaces_panel;

#[derive(Clone, PartialEq, Eq)]
struct RemoteTarget {
    id: String,
    name: String,
    options: SessionOptions,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Restoring,
    Trust,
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
    Security,
    Accounts,
    Audit,
}

impl Section {
    fn navigation_group(self) -> Option<Self> {
        match self {
            Self::Desktop | Self::Hosts | Self::Requests => Some(Self::Desktop),
            Self::Network | Self::Quotas => Some(Self::Network),
            _ => None,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Desktop => t("远程桌面", "Remote desktop"),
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
            Self::Security => "security",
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
            "security" => Self::Security,
            "accounts" => Self::Accounts,
            "audit" => Self::Audit,
            _ => Self::Desktop,
        }
    }

    fn live_list(self) -> bool {
        matches!(self, Self::Desktop | Self::Hosts | Self::Requests)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Record {
    id: String,
    display_id: Option<String>,
    key: String,
    title: String,
    detail: UiCopy,
    status: UiCopy,
    kind: &'static str,
    connectable: bool,
    file_session: bool,
    is_relay_node: bool,
    is_edge_node: bool,
}

impl Record {
    fn matches_device_query(&self, query: &str) -> bool {
        query.is_empty()
            || self.title.to_lowercase().contains(query)
            || self
                .display_id
                .as_deref()
                .is_some_and(|number| number.starts_with(query))
    }

    fn visible_id(&self) -> &str {
        if self.kind == "device" {
            self.display_id.as_deref().unwrap_or("—")
        } else {
            self.display_id.as_deref().unwrap_or(&self.id)
        }
    }

    fn matches_filter(&self, query: &str) -> bool {
        query.is_empty()
            || [
                self.title.as_str(),
                self.visible_id(),
                &self.detail.chinese,
                &self.detail.english,
                &self.status.chinese,
                &self.status.english,
            ]
            .iter()
            .any(|field| field.to_lowercase().contains(query))
    }
}

// Keep the row's DOM identity across metadata updates while reading its
// current position after filtering or reordering.
fn listed_record(
    records: Memo<Vec<Record>>,
    index: ReadSignal<usize>,
    key: String,
) -> Memo<Option<Record>> {
    Memo::new(move |_| {
        let index = index.get();
        records.with(|rows| rows.get(index).filter(|row| row.key == key).cloned())
    })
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
    high_watermark: u64,
    pruned_through: u64,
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
    let screen = RwSignal::new(Screen::Restoring);
    let section = RwSignal::new(Section::Desktop);
    let nav_open = RwSignal::new(false);
    let nav_toggle = NodeRef::<leptos::html::Button>::new();
    let workspace_main = NodeRef::<leptos::html::Main>::new();
    let focus_workspace = move || {
        #[cfg(target_arch = "wasm32")]
        request_animation_frame(move || {
            if let Some(main) = workspace_main.get() {
                let _ = main.focus();
            }
        });
    };
    #[cfg(target_arch = "wasm32")]
    {
        let viewport_listener = window_event_listener(leptos::ev::resize, move |_| {
            if nav_open.get_untracked()
                && nav_toggle
                    .get()
                    .is_some_and(|button| button.client_width() == 0)
            {
                nav_open.set(false);
                focus_workspace();
            }
        });
        on_cleanup(move || viewport_listener.remove());
    }
    let close_menu = move || {
        nav_open.set(false);
        #[cfg(target_arch = "wasm32")]
        if let Some(button) = nav_toggle.get() {
            let _ = button.focus();
        }
    };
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
    let list_problem = RwSignal::new(String::new());
    let list_loaded = RwSignal::new(false);
    let sync_pending = RwSignal::new(false);
    let load_revision = RwSignal::new(0_u64);
    let session_revision = RwSignal::new(0_u64);
    let remote_target = RwSignal::new(None::<RemoteTarget>);

    let clear_workspace = Callback::new(move |_: ()| {
        nav_open.set(false);
        remote_target.set(None);
        list_loaded.set(false);
        list_problem.set(String::new());
        principal.set(None);
        record_query.set(String::new());
        rows.set(Vec::new());
        audit_page.set(None);
        empty_text.set(UiCopy::new(
            "尚无设备。设备注册由已批准的 NestLink 客户端发起。",
            "No devices yet. Register devices from an approved NestLink client.",
        ));
        selected.set(None);
        pending_revoke.set(None);
        section.set(Section::Desktop);
        policy_revision.set(0);
        forwarding.set("deny".to_owned());
        peer_path.set("direct_only".to_owned());
        ingress.set("disabled".to_owned());
        username.set(String::new());
        password.set(String::new());

        account_name.set(String::new());
        account_password.set(String::new());
        account_create_open.set(false);
        account_create_error.set(String::new());
        session_revision.set(session_revision.get_untracked().saturating_add(1));
        load_revision.set(load_revision.get_untracked().saturating_add(1));
    });

    let auth_failure = Callback::new({
        move |sdk: SdkHandle| {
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

    let fetch_rows = Callback::new(move |(sdk, current, quiet): (SdkHandle, Section, bool)| {
        let revision = load_revision.get_untracked();
        let session = session_revision.get_untracked();
        let auth_sdk = sdk.clone();
        spawn_local(async move {
            let result = load_records(sdk, current, 0).await;
            if quiet {
                let _ = sync_pending.try_set(false);
            }
            if load_revision.try_get_untracked() != Some(revision)
                || session_revision.get_untracked() != session
                || screen.get_untracked() != Screen::Workspace
            {
                return;
            }
            match result {
                Ok((data, policy, audit)) => {
                    let query = record_query.get_untracked().trim().to_lowercase();
                    #[cfg(target_arch = "wasm32")]
                    if current == Section::Desktop {
                        selected.with_untracked(|row| {
                            restore_removed_device_focus(&data.rows, &query, row.as_ref())
                        });
                    }
                    if let Some(previous) = selected.get_untracked() {
                        let latest = data.rows.iter().find(|row| {
                            row.key == previous.key
                                && (current != Section::Desktop
                                    || (row.connectable && row.matches_device_query(&query)))
                        });
                        if latest != Some(&previous) {
                            selected.set(latest.cloned());
                        }
                    }
                    if rows.with_untracked(|old| *old != data.rows) {
                        rows.set(data.rows);
                    }
                    list_loaded.set(true);
                    list_problem.set(String::new());
                    empty_text.set(data.empty);
                    audit_page.set(audit);
                    if let Some((revision, value)) = policy {
                        policy_revision.set(revision);
                        forwarding.set(value.server_forwarding);
                        peer_path.set(value.peer_path_mode);
                        ingress.set(value.public_ingress);
                    }
                }
                Err(problem) if problem.requires_sign_in => {
                    auth_failure.run(auth_sdk);
                    return;
                }
                Err(problem) if current.live_list() => {
                    if list_problem.get_untracked() != problem.message {
                        list_problem.set(problem.message);
                    }
                }
                Err(problem) => error.set(problem.message),
            }
            if !quiet {
                busy.set(false);
            }
        });
    });

    let load = Callback::new({
        move |key: String| {
            if nav_open.get_untracked() {
                nav_open.set(false);
                focus_workspace();
            }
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
            let current = Section::from_key(&key);
            let navigating = current != section.get_untracked();
            busy.set(false);
            section.set(current);
            #[cfg(target_arch = "wasm32")]
            if let Some(storage) =
                web_sys::window().and_then(|window| window.session_storage().ok().flatten())
            {
                let _ = storage.set_item("nestlink.management-section", current.key());
            }
            if navigating {
                record_query.set(String::new());
                pending_revoke.set(None);
                selected.set(None);
                rows.set(Vec::new());
                audit_page.set(None);
                list_loaded.set(false);
                list_problem.set(String::new());
                error.set(String::new());
                notice.set(String::new());
            }
            let revision = load_revision.get_untracked().saturating_add(1);
            load_revision.set(revision);
            if matches!(
                current,
                Section::Services
                    | Section::Quotas
                    | Section::Security
                    | Section::Spaces
                    | Section::Devices
                    | Section::Diagnostics
            ) {
                rows.set(Vec::new());
                audit_page.set(None);
                return;
            }
            busy.set(true);
            fetch_rows.run((sdk, current, false));
        }
    });

    #[cfg(target_arch = "wasm32")]
    {
        // Directory reads never acquire the foreground busy flag or reset forms.
        // Navigation and sign-out retire in-flight responses via their revisions.
        let sync_visible = move || {
            let current = section.get_untracked();
            if screen.get_untracked() != Screen::Workspace
                || !current.live_list()
                || busy.get_untracked()
                || sync_pending.get_untracked()
                || remote_target.with_untracked(Option::is_some)
                || pending_revoke.with_untracked(Option::is_some)
                || (current == Section::Hosts && selected.with_untracked(Option::is_some))
                || web_sys::window()
                    .and_then(|window| window.document())
                    .is_none_or(|doc| doc.hidden())
            {
                return;
            }
            if let Some(sdk) = api.get_value() {
                sync_pending.set(true);
                fetch_rows.run((sdk, current, true));
            }
        };
        let focus = window_event_listener(leptos::ev::focus, move |_| sync_visible());
        let visible = window_event_listener(
            leptos::ev::Custom::<web_sys::Event>::new("visibilitychange"),
            move |_| sync_visible(),
        );
        let online = window_event_listener(leptos::ev::online, move |_| sync_visible());
        let timer = set_interval_with_handle(sync_visible, std::time::Duration::from_secs(20)).ok();
        on_cleanup(move || {
            focus.remove();
            visible.remove();
            online.remove();
            if let Some(timer) = timer {
                timer.clear();
            }
        });
    }

    let load_more_auth_failure = auth_failure;
    let load_more_clear_workspace = clear_workspace;
    let load_more_audit = Callback::new(move |_| {
        if busy.get_untracked() || section.get_untracked() != Section::Audit {
            return;
        }
        let Some(page) = audit_page.get_untracked().filter(|page| page.more) else {
            return;
        };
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
        busy.set(true);
        error.set(String::new());
        let auth_sdk = sdk.clone();
        let auth_failure = load_more_auth_failure;
        spawn_local(async move {
            let result = load_records(sdk, Section::Audit, page.next_sequence).await;
            if load_revision.get_untracked() != revision
                || session_revision.get_untracked() != session
                || screen.get_untracked() != Screen::Workspace
                || section.get_untracked() != Section::Audit
            {
                return;
            }
            match result {
                Ok((data, _, next_page)) => {
                    rows.update(|items| {
                        items.extend(data.rows);
                        if items.len() > 500 {
                            items.drain(..items.len() - 500);
                        }
                    });
                    let next_page = next_page.map(|mut next| {
                        next.history_pruned |= page.history_pruned;
                        next.pruned_through = next.pruned_through.max(page.pruned_through);
                        next
                    });
                    audit_page.set(next_page);
                    if let Some(page) = next_page.filter(|page| page.history_pruned) {
                        notice.set(localized_format!("更早的部分审计记录已按保留策略清理（序号至 {}）。", "Earlier audit records were removed under the retention policy (through sequence {}).",
                            page.pruned_through
                        ));
                    }
                }
                Err(problem) if problem.requires_sign_in => {
                    auth_failure.run(auth_sdk);
                    return;
                }
                Err(problem) => error.set(nestlink_web::localized_detail!(
                    "读取更早审计记录失败：{}",
                    "Could not load earlier audit records: {}",
                    problem.message
                )),
            }
            busy.set(false);
        });
    });

    let display_origin = StoredValue::new_local(origin);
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
        screen.set(Screen::Restoring);
        busy.set(true);
        let server_origin = display_origin.get_value();
        spawn_local(async move {
            let result = Sdk::connect_origin(&server_origin, false).await;
            if session_revision.try_get_untracked() != Some(session) {
                return;
            }
            match result {
                Ok(mut sdk) => {
                    #[cfg(target_arch = "wasm32")]
                    if let Some(saved) = browser_session_selector(None) {
                        let restored = sdk.restore_browser_session(saved).await;
                        if session_revision.try_get_untracked() != Some(session) {
                            return;
                        }
                        match restored {
                            Ok(()) => {
                                principal.set(sdk.principal().cloned());
                                api.set_value(Some(Rc::new(futures_util::lock::Mutex::new(sdk))));
                                screen.set(Screen::Workspace);
                                busy.set(false);
                                let page = web_sys::window()
                                    .and_then(|window| window.session_storage().ok().flatten())
                                    .and_then(|storage| {
                                        storage
                                            .get_item("nestlink.management-section")
                                            .ok()
                                            .flatten()
                                    })
                                    .map(|key| Section::from_key(&key))
                                    .unwrap_or(Section::Desktop);
                                let page = if spaces_panel::invitation_pending() {
                                    Section::Spaces
                                } else {
                                    page
                                };
                                load.run(page.key().to_owned());
                                return;
                            }
                            Err(problem)
                                if matches!(problem, SdkError::SignIn)
                                    || matches!(&problem, SdkError::Api(status, _) if status.as_u16() == 401) =>
                            {
                                browser_session_selector(Some(None));
                            }
                            Err(problem) => {
                                error.set(i18n::sdk_error(&problem).into());
                                screen.set(Screen::Trust);
                                busy.set(false);
                                return;
                            }
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = &mut sdk;
                    api.set_value(Some(Rc::new(futures_util::lock::Mutex::new(sdk))));
                    screen.set(Screen::SignIn);
                }
                Err(problem) => {
                    error.set(i18n::sdk_error(&problem).into());
                    screen.set(Screen::Trust);
                }
            }
            busy.set(false);
        });
    });
    #[cfg(target_arch = "wasm32")]
    verify_server.run(());
    #[cfg(not(target_arch = "wasm32"))]
    screen.set(Screen::Trust);

    let sign_in = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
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
                    {
                        browser_session_selector(Some(Some(user.session_id.clone())));
                        if let Some(storage) = web_sys::window()
                            .and_then(|window| window.local_storage().ok().flatten())
                        {
                            if remember_login.get_untracked() {
                                let _ = storage
                                    .set_item("nestlink.remembered-session", &user.session_id);
                            } else {
                                let _ = storage.remove_item("nestlink.remembered-session");
                            }
                        }
                    }
                    principal.set(Some(user));
                    screen.set(Screen::Workspace);
                    busy.set(false);
                    let page = if spaces_panel::invitation_pending() {
                        Section::Spaces
                    } else {
                        Section::Desktop
                    };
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

    let sign_out = Callback::new(move |(): ()| {
        if busy.get_untracked() {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        browser_session_selector(Some(None));
        clear_workspace.run(());
        error.set(String::new());
        notice.set(String::new());
        if let Some(sdk) = api.get_value() {
            busy.set(true);
            screen.set(Screen::SignIn);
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
            screen.set(Screen::Trust);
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
        let current_key = section.get_untracked().key().to_owned();
        let auth_sdk = sdk.clone();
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
            match result {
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
                    error.set(nestlink_web::localized_detail!(
                        "撤销未完成：{}",
                        "Revocation did not complete: {}",
                        problem.message
                    ));
                }
            }
            busy.set(false);
            load.run(current_key);
        });
    };

    let policy_auth_failure = auth_failure;
    let policy_clear_workspace = clear_workspace;
    let save_policy = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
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
        spawn_local(async move {
            match sdk.lock().await.set_policy(update).await {
                Ok(revision) => {
                    notice.set(localized_format!("策略已保存为版本 {revision}。节点仍按各自的应用版本显示状态。", "Policy revision {revision} was saved. Each node still reports the revision it has applied."
                    ));
                    busy.set(false);
                    load.run(Section::Network.key().to_owned());
                }
                Err(problem) => {
                    let problem = UiError::from(problem);
                    if problem.requires_sign_in {
                        policy_auth_failure.run(auth_sdk);
                        return;
                    }
                    error.set(nestlink_web::localized_detail!(
                        "策略未保存：{}",
                        "Policy was not saved: {}",
                        problem.message
                    ));
                    busy.set(false);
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
        spawn_local(async move {
            match sdk
                .lock()
                .await
                .create_account(name, nestlink_auth::Secret::from_text(pass))
                .await
            {
                Ok(_) => {
                    account_name.set(String::new());
                    account_create_open.set(false);
                    notice.set(t("账号已创建。", "Account created.").into());
                    busy.set(false);
                    load.run(Section::Accounts.key().to_owned());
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
                    busy.set(false);
                }
            }
        });
    };

    view! {
        <header class="app-topbar" inert=move || nav_open.get() class:entry-topbar=move || screen.get() != Screen::Workspace>
            <Show when=move || screen.get() == Screen::Workspace>
                <div class="topbar-context">
                    <button class="server-origin" type="button" popovertarget="current-server" aria-label=move || t("当前服务器", "Current server") title=move || display_origin.get_value()>
                        <WorkspaceIcon kind=Section::Nodes />
                        <span>{move || display_origin.with_value(|origin| origin.strip_prefix("https://").unwrap_or(origin).to_owned())}</span>
                    </button>
                    <div class="server-popover" id="current-server" popover="auto">
                        <strong>{move || t("当前服务器", "Current server")}</strong><code>{move || display_origin.get_value()}</code>
                    </div>
                </div>
            </Show>
            <LanguageSelector />
        </header>
        <Show when=move || screen.get() == Screen::Restoring>
            <main class="entry-shell"><EntryBrand /><section class="entry-panel" role="status"><h1>{move || t("正在连接…", "Connecting…")}</h1></section></main>
        </Show>
        <Show when=move || screen.get() == Screen::Trust>
            <main class="entry-shell">
                <EntryBrand />
                <section class="entry-panel" aria-labelledby="trust-title">
                    <h1 id="trust-title">{move || t("连接未完成", "Connection incomplete")}</h1>
                    <form on:submit=move |event: leptos::ev::SubmitEvent| { event.prevent_default(); verify_server.run(()); } class="form-stack">
                        <div class="entry-server"><span>{move || t("服务器地址", "Server address")}</span><code>{move || display_origin.get_value()}</code></div>
                        <button class="primary" type="submit" disabled=move || busy.get()>
                            {move || if busy.get() { t("正在验证…", "Verifying…") } else { t("重试连接", "Retry connection") }}
                        </button>
                    </form>
                </section>
                <Feedback error notice />
            </main>
        </Show>

        <Show when=move || screen.get() == Screen::SignIn>
            <main class="entry-shell">
                <EntryBrand />
                <section class="entry-panel" aria-labelledby="signin-title">
                    <h1 id="signin-title">{move || t("账号登录", "Sign in")}</h1>
                    <div class="entry-server verified-origin">
                        <WorkspaceIcon kind=Section::Nodes />
                        <span class="visually-hidden">{move || t("当前服务器", "Current server")}</span><code>{move || display_origin.get_value()}</code>
                    </div>
                    <form on:submit=sign_in class="form-stack">
                        <div class="entry-field"><label for="username">{move || t("账号", "Account")}</label>
                            <input id="username" required maxlength="128" disabled=move || busy.get() autocomplete="username" autocapitalize="off" spellcheck="false" prop:value=move || username.get() on:input=move |event| username.set(event_target_value(&event)) /></div>
                        <div class="entry-field"><label for="password">{move || t("密码", "Password")}</label>
                            <input id="password" required maxlength="1024" disabled=move || busy.get() type="password" autocomplete="current-password" prop:value=move || password.get() on:input=move |event| password.set(event_target_value(&event)) /></div>

                        <label class="checkbox-row"><input type="checkbox" prop:checked=move || remember_login.get() on:change=move |event| remember_login.set(event_target_checked(&event)) />{move || t("在此浏览器保持登录", "Keep me signed in on this browser")}</label>
                        <button class="primary" type="submit" disabled=move || busy.get()>
                            {move || if busy.get() { t("正在登录…", "Signing in…") } else { t("登录", "Sign in") }}
                        </button>
                    </form>
                </section>
                <Feedback error notice />
            </main>
        </Show>

        <Show when=move || screen.get() == Screen::Workspace>
            {move || {
                let user = workspace_user.get();
                let is_admin = user.as_ref().is_some_and(|value| value.2);
                let group = move || section.get().navigation_group();
                let refresh_label = move || if list_problem.with(|message| !message.is_empty()) { t("重试", "Retry") } else { t("刷新", "Refresh") };
                view! {
                    <div class="workspace" class:device-selected=move || section.get() == Section::Desktop && selected.with(Option::is_some)
                        on:keydown=move |event: leptos::ev::KeyboardEvent| {
                            if event.key() == "Escape" && nav_open.get_untracked() {
                                event.prevent_default();
                                close_menu();
                            }
                        }>
                        <a class="skip-link" inert=move || nav_open.get() href="#workspace-main">{move || t("跳到页面内容", "Skip to page content")}</a>
                        <aside class="sidebar" class:nav-open=move || nav_open.get()>
                            <Brand />
                            <button class="mobile-nav-shade" type="button" tabindex="-1" aria-label=move || t("关闭导航", "Close navigation") on:click=move |_| close_menu()></button>
                            <button class="mobile-nav-toggle" type="button" node_ref=nav_toggle aria-controls="workspace-navigation" aria-expanded=move || nav_open.get().to_string()
                                on:click=move |_| nav_open.update(|open| *open = !*open)>
                                <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M4 6h16M4 12h16M4 18h16" /></svg>
                                <span>{move || t("全部页面", "All pages")}</span>
                            </button>
                            <nav id="workspace-navigation" aria-label=move || t("主导航", "Main navigation")>
                                <NavButton section current=Section::Desktop load busy />
                                <NavButton section current=Section::Services load busy />
                                <NavButton section current=Section::Spaces load busy />
                                <NavButton section current=Section::Devices load busy />
                                {if is_admin {
                                    view! {
                                        <p class="nav-label nav-group">{move || t("管理控制台", "Administration")}</p>
                                        <NavButton section current=Section::Accounts load busy />
                                        <NavButton section current=Section::Network load busy />
                                        <NavButton section current=Section::Nodes load busy />
                                        <NavButton section current=Section::Audit load busy />
                                    }.into_any()
                                } else { ().into_any() }}
                            </nav>
                            <div class="sidebar-foot">
                                <button class="text-button" type="button" data-section="diagnostics" title=move || Section::Diagnostics.title() aria-label=move || Section::Diagnostics.title() aria-current=move || (section.get() == Section::Diagnostics).then_some("page") on:click=move |_| load.run(Section::Diagnostics.key().into())><WorkspaceIcon kind=Section::Diagnostics /><span>{move || Section::Diagnostics.title()}</span></button>
                                <div class="sidebar-account"><WorkspaceIcon kind=Section::Accounts /><div><span class="user-name">{user.as_ref().map(|v| v.1.clone()).unwrap_or_default()}</span>
                                    <span class="user-role">{move || if is_admin { t("管理员", "Administrator") } else { t("普通账号", "Standard account") }}</span></div></div>
                                <button class="text-button" type="button" data-section="security" title=move || Section::Security.title() aria-label=move || Section::Security.title() aria-current=move || (section.get() == Section::Security).then_some("page") disabled=move || busy.get() on:click=move |_| load.run(Section::Security.key().to_owned())><WorkspaceIcon kind=Section::Security /><span>{move || Section::Security.title()}</span></button>
                                <button class="text-button" type="button" on:click=move |_| sign_out.run(()) disabled=move || busy.get()>{move || t("退出登录", "Sign out")}</button>
                            </div>
                        </aside>
                        <main node_ref=workspace_main class="content" id="workspace-main" tabindex="-1" inert=move || nav_open.get()>
                            <header class="page-head" class:has-tabs=move || group().is_some()>
                                <div class="page-heading">
                                    <h1>{move || group().unwrap_or_else(|| section.get()).title()}</h1>
                                </div>
                                <Show when=move || group() == Some(Section::Desktop)>
                                    <nav class="workspace-tabs" aria-label=move || t("远程桌面页面", "Remote desktop pages")>
                                        <NavButton section current=Section::Desktop load busy workspace_tab=true />
                                        <NavButton section current=Section::Hosts load busy workspace_tab=true />
                                        <NavButton section current=Section::Requests load busy workspace_tab=true />
                                    </nav>
                                </Show>
                                <Show when=move || group() == Some(Section::Network)>
                                    <nav class="workspace-tabs" aria-label=move || t("策略与配额页面", "Policy and quota pages")><NavButton section current=Section::Network load busy workspace_tab=true /><NavButton section current=Section::Quotas load busy workspace_tab=true /></nav>
                                </Show>
                                <button class="refresh-button" type="button" hidden=move || {
                                    let current = section.get();
                                    matches!(current, Section::Spaces | Section::Diagnostics) || (current.live_list() && list_problem.with(String::is_empty))
                                } title=refresh_label aria-label=refresh_label on:click=move |_| load.run(section.get_untracked().key().to_owned()) disabled=move || busy.get()>
                                    <svg class="workspace-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 4v5h-5 M20 9a8 8 0 1 0 .4 5" /></svg>
                                </button>
                            </header>
                            <Show when=move || list_problem.with(|message| !message.is_empty())>
                                <p class="list-sync-error" role="status">{move || nestlink_web::localized_detail!("列表更新失败：{}", "Could not update the list: {}", i18n::feedback_text(&list_problem.get()))}</p>
                            </Show>
                            <Feedback error notice />
                            <div hidden=move || section.get() != Section::Diagnostics><setup_panel::SetupPanel api session_revision auth_failure load is_admin /></div>
                            <Show when=move || section.get() == Section::Devices>
                                <login_devices_panel::LoginDevicesPanel api session_revision refresh=load_revision auth_failure sign_out error notice />
                            </Show>
                            <Show when=move || section.get() == Section::Spaces>
                                <spaces_panel::SpacesPanel api session_revision auth_failure is_admin />
                            </Show>
                            <Show when=move || section.get() == Section::Desktop>
                                <DesktopWorkspace rows query=record_query selected busy list_loaded list_problem remote_target />
                            </Show>
                            <div hidden=move || section.get() != Section::Services>
                                <services_panel::ServicesPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Services) auth_failure error notice />
                            </div>
                            <div hidden=move || section.get() != Section::Quotas>
                                <service_quota_panel::ServiceQuotaPanel api session_revision refresh=load_revision active=Signal::derive(move || section.get() == Section::Quotas) auth_failure error notice />
                            </div>
                            <Show when=move || section.get() == Section::Security>
                                <account_security_panel::AccountSecurityPanel api session_revision refresh=load_revision auth_failure password_changed error notice />
                            </Show>
                            <Show when=move || !matches!(section.get(), Section::Desktop | Section::Services | Section::Quotas | Section::Security | Section::Spaces | Section::Devices | Section::Diagnostics)>
                            <div class="content-grid" class:policy-workspace=move || section.get() == Section::Network>
                                <section class="list-pane" aria-label=move || t("当前列表", "Current list")>
                                    {move || (section.get() == Section::Network).then(|| view! {
                                        <form class="policy-form" on:submit=save_policy>
                                            <div class="section-heading">
                                                <div><h2>{move || t("转发策略", "Forwarding policy")}</h2><p>{move || t("版本 ", "Revision ")} {move || policy_revision.get()}</p></div>
                                                <button class="secondary" type="submit" disabled=move || busy.get()>{move || t("保存策略", "Save policy")}</button>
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
                                            <p class="muted">{move || t("提交后立即拒绝新违规请求；在线节点按撤销事件或当前租约边界停止。", "New requests that violate this policy are rejected immediately. Online nodes stop on revocation or when their current lease ends.")}</p>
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
                                        <input id="record-filter" type="search" autocomplete="off" placeholder=move || t("名称、标识或状态", "Name, identifier or status") prop:value=move || record_query.get() on:input=move |ev| {
                                            let value = event_target_value(&ev);
                                            let query = value.trim().to_lowercase();
                                            if selected.with_untracked(|record| record.as_ref().is_some_and(|record| !record.matches_filter(&query))) {
                                                selected.set(None);
                                            }
                                            record_query.set(value);
                                        } />
                                    </label>
                                    <div class="records" aria-live="polite">
                                        <Show when=move || list_loaded.get() && list_problem.with(String::is_empty) && visible_records.with(Vec::is_empty)><p class="empty-state">{move || if rows.with(Vec::is_empty) { empty_text.get().current() } else { t("没有匹配的记录。", "No matching records.").to_owned() }}</p></Show>
                                        <ForEnumerate each=move || visible_records.with(|rows| rows.iter().map(|row| row.key.clone()).collect::<Vec<_>>()) key=Clone::clone children={move |index: ReadSignal<usize>, key: String| {
                                            let record = listed_record(visible_records, index, key.clone());
                                            let active = Memo::new(move |_| selected.with(|row| row.as_ref().is_some_and(|row| row.key == key)));
                                            view! {
                                                <button class="record" class:selected=move || active.get() type="button" aria-pressed=move || active.get().to_string() on:click=move |_| {
                                                    if let Some(row) = record.get_untracked()
                                                        && !selected.with_untracked(|chosen| chosen.as_ref().is_some_and(|chosen| chosen.key == row.key)) {
                                                        selected.set(Some(row));
                                                    }
                                                }>
                                                    <span class="record-main"><strong>{move || record.with(|row| row.as_ref().map(|row| row.title.clone()).unwrap_or_default())}</strong><small>{move || record.with(|row| row.as_ref().map(|row| row.detail.current()).unwrap_or_default())}</small></span>
                                                    <span class="record-status">{move || record.with(|row| row.as_ref().map(|row| row.status.current()).unwrap_or_default())}</span>
                                                </button>
                                            }
                                        }} />
                                    </div>
                                    {move || (section.get() == Section::Audit).then(|| view! {
                                        <div class="audit-pagination" aria-live="polite">
                                            {move || audit_page.get().map(|page| {
                                                let status = if page.history_pruned {
                                                    localized_format!("保留策略已清理到序号 {}；当前最新序号 {}。", "Retention removed records through sequence {}; the latest sequence is {}.", page.pruned_through, page.high_watermark)
                                                } else {
                                                    localized_format!("当前最新审计序号 {}。", "Latest audit sequence: {}.", page.high_watermark)
                                                };
                                                view! { <p class="muted">{status}</p> }
                                            })}
                                            {move || audit_page.get().is_some_and(|page| page.more).then(|| view! {
                                                <button class="secondary" type="button" on:click=move |_| load_more_audit.run(()) disabled=move || busy.get()>
                                                    {move || if busy.get() { t("正在读取…", "Loading…") } else { t("加载更早记录", "Load earlier records") }}
                                                </button>
                                            })}
                                        </div>
                                    })}
                                    </div>
                                </section>
                                <aside hidden=move || section.get() == Section::Network class="detail-pane" aria-label=move || t("所选项目详情", "Selected item details") aria-live="polite" aria-atomic="true">
                                    {move || if let Some(item) = selected.get().filter(|record| record.matches_filter(&record_query.get().trim().to_lowercase())) {
                                        let device_resource = item.kind == "device";
                                        let resource_label = item.visible_id().to_owned();
                                        let revocable = matches!(item.kind, "device" | "node" | "account");
                                        let detail = item.detail.clone();
                                        let status = item.status.clone();
                                        view! {
                                            <h2>{item.title.clone()}</h2>
                                            <p class="record-status detail-status">{move || status.current()}</p>
                                            <dl>
                                                <dt>{move || t("说明", "Description")}</dt><dd>{move || detail.current()}</dd>
                                                <dt>{move || if device_resource { t("设备编号", "Device number") } else { t("资源 ID", "Resource ID") }}</dt><dd><code>{resource_label}</code></dd>
                                            </dl>
                                            {(is_admin && item.is_edge_node).then(|| view! { <edge_namespace_panel::EdgeNamespacePanel api node_id=item.id.clone() session_revision auth_failure /> })}
                                            {(is_admin && item.is_relay_node).then(|| view! {
                                                <node_relay_attributes_panel::TurnEndpointsPanel api node_id=item.id.clone() session_revision auth_failure />
                                                <node_relay_attributes_panel::NodeRelayAttributesPanel api node_id=item.id.clone() session_revision auth_failure />
                                            })}
                                            {item.connectable.then(|| {
                                                let id = item.id.clone();
                                                let name = item.title.clone();
                                                let options = RwSignal::new(SessionOptions::default());
                                                let draft = RwSignal::new(SessionOptions::default());
                                                let editing = RwSignal::new(false);
                                                let close = Callback::new(move |()| editing.set(false));
                                                view! {
                                                    <button class="text-button options-trigger" type="button" aria-haspopup="dialog" on:click=move |_| {
                                                        draft.set(options.get_untracked());
                                                        editing.set(true);
                                                    }>{move || t("访问权限与连接方式", "Session access and route")}</button>
                                                    <TaskDialog open=Signal::derive(move || editing.get()) label=Signal::derive(move || t("访问权限与连接方式", "Session access and route").to_owned()) on_close=close>
                                                        <h2>{move || t("访问权限与连接方式", "Session access and route")}</h2>
                                                        <AccessFields options=draft disabled=Signal::derive(move || busy.get()) inline_route=true />
                                                        <div class="confirmation-actions">
                                                            <button class="secondary" type="button" on:click=move |_| close.run(())>{move || t("取消", "Cancel")}</button>
                                                            <button class="primary" type="button" disabled=move || busy.get() on:click=move |_| {
                                                                options.set(draft.get_untracked());
                                                                close.run(());
                                                            }>{move || t("保存", "Save")}</button>
                                                        </div>
                                                    </TaskDialog>
                                                    <button class="primary" type="button" disabled=move || busy.get() on:click=move |_| remote_target.set(Some(RemoteTarget {id: id.clone(), name: name.clone(), options: options.get_untracked()}))>{move || t("请求连接", "Request connection")}</button>
                                                }
                                            })}
                                            {revocable.then(|| view! {
                                                <button class="danger" type="button" on:click=move |_| pending_revoke.set(selected.get_untracked()) disabled=move || busy.get()>{move || t("撤销授权", "Revoke access")}</button>
                                            })}
                                        }.into_any()
                                    } else {
                                        view! { <div class="detail-empty"><BrandMark small=true /><h2>{move || t("选择一项查看详情", "Select an item for details")}</h2></div> }.into_any()
                                    }}
                                </aside>
                            </div>
                            </Show>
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
        {remote_panel_view(api, remote_target, session_revision)}
    }
}

fn remote_panel_view(
    api: Api,
    target: RwSignal<Option<RemoteTarget>>,
    session_revision: RwSignal<u64>,
) -> AnyView {
    #[cfg(target_arch = "wasm32")]
    {
        view! { <remote_panel::RemotePanel api target session_revision /> }.into_any()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (api, target, session_revision);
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
fn EntryBrand() -> impl IntoView {
    view! {
        <header class="entry-brand">
            <div class="entry-brand-name"><BrandMark /><strong>"NestLink"</strong></div>
        </header>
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
        Section::Security => "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5z M8 12l3 3 5-6",
        Section::Accounts => "M8 3h8v8H8z M4 22v-5l4-3h8l4 3v5",
        Section::Audit => "M5 2h10l4 4v16H5z M14 2v5h5 M8 11h8 M8 15h8 M8 19h5",
    };
    view! { <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d=path /></svg> }
}

#[cfg(target_arch = "wasm32")]
fn restore_removed_device_focus(rows: &[Record], query: &str, selected: Option<&Record>) {
    use wasm_bindgen::JsCast;
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    let Some(active) = document.active_element() else {
        return;
    };
    let id = if let Ok(Some(card)) = active.closest(".device-record") {
        card.id().strip_prefix("host-row-").map(str::to_owned)
    } else if active.closest("#device-detail").ok().flatten().is_some() {
        selected.map(|row| row.id.clone())
    } else {
        None
    };
    if let Some(id) = id
        && !rows
            .iter()
            .any(|row| row.id == id && row.connectable && row.matches_device_query(query))
    {
        request_animation_frame(move || {
            // Removing a focused card or hiding the permission pane normally
            // leaves focus on body. Respect a user who has already moved on.
            if document.active_element().is_some_and(|element| {
                element.tag_name() == "BODY"
                    || element
                        .closest("#device-detail[hidden]")
                        .ok()
                        .flatten()
                        .is_some()
            }) && let Some(input) = document
                .get_element_by_id("device-search")
                .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
            {
                let _ = input.focus();
            }
        });
    }
}

// A keyboard submission explicitly opens its result. Pointer selection only
// transfers focus when the responsive layout hides the previous pane.
fn focus_device_pane(previous: Option<&'static str>, destination: String) {
    #[cfg(target_arch = "wasm32")]
    spawn_local(async move {
        use wasm_bindgen::JsCast;
        gloo_timers::future::TimeoutFuture::new(0).await;
        let Some(document) = web_sys::window().and_then(|window| window.document()) else {
            return;
        };
        let move_focus = previous.is_none_or(|id| {
            document
                .get_element_by_id(id)
                .is_some_and(|pane| pane.get_bounding_client_rect().width() == 0.0)
        });
        if move_focus
            && let Some(target) = document
                .get_element_by_id(&destination)
                .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = target.focus();
        }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (previous, destination);
}

#[component]
fn DeviceNumber(number: Signal<Option<String>>) -> impl IntoView {
    let copied = RwSignal::new(None::<bool>);
    let copy = move |_| {
        #[cfg(target_arch = "wasm32")]
        if let (Some(number), Some(window)) = (number.get_untracked(), web_sys::window()) {
            let clipboard = window.navigator().clipboard();
            if clipboard.is_undefined() || clipboard.is_null() {
                copied.set(Some(false));
                return;
            }
            let write = clipboard.write_text(&number);
            spawn_local(async move {
                let result = wasm_bindgen_futures::JsFuture::from(write).await.is_ok();
                let _ = copied.try_set(Some(result));
            });
        }
    };
    view! {
        <span class="device-number">
            <code>{move || number.get().unwrap_or_else(|| "—".into())}</code>
            <button class="number-copy" type="button" hidden=move || number.with(Option::is_none) on:click=copy
                title=move || t("复制设备编号", "Copy device number") aria-label=move || t("复制设备编号", "Copy device number")>
                <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><rect x="8" y="8" width="12" height="13" rx="2" /><path d="M15 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3" /></svg>
            </button>
            <small role="status">{move || match copied.get() {
                Some(true) => t("已复制", "Copied"),
                Some(false) => t("请选中编号复制", "Select the number to copy"),
                None => "",
            }}</small>
        </span>
    }
}

#[component]
fn DesktopWorkspace(
    rows: RwSignal<Vec<Record>>,
    query: RwSignal<String>,
    selected: RwSignal<Option<Record>>,
    busy: RwSignal<bool>,
    list_loaded: RwSignal<bool>,
    list_problem: RwSignal<String>,
    remote_target: RwSignal<Option<RemoteTarget>>,
) -> impl IntoView {
    let hosts = Memo::new(move |_| {
        let query = query.get().trim().to_lowercase();
        rows.with(|rows| {
            rows.iter()
                .filter(|row| row.connectable && row.matches_device_query(&query))
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let search_target = Memo::new(move |_| {
        let value = query.get();
        let term = value.trim();
        if term.is_empty() {
            return None;
        }
        hosts.with(|matches| {
            if term.bytes().all(|byte| byte.is_ascii_digit()) {
                return matches
                    .iter()
                    .find(|host| host.display_id.as_deref() == Some(term))
                    .cloned();
            }
            match matches.as_slice() {
                [host] => Some(host.clone()),
                _ => None,
            }
        })
    });
    // Keep the mounted permission draft and keyboard focus on a host rename.
    let selected_id =
        Memo::new(move |_| selected.with(|row| row.as_ref().map(|row| row.id.clone())));
    let open_device = move |row: &Record, previous| {
        if selected.with_untracked(|chosen| chosen.as_ref() != Some(row)) {
            selected.set(Some(row.clone()));
        }
        focus_device_pane(previous, "selected-device-title".into());
    };
    view! {
        <div class="desktop-workspace" class:has-selection=move || selected.with(Option::is_some)>
            <section class="desktop-directory" id="device-directory" aria-label=move || t("可连接设备", "Remote devices")>
                <header class="directory-head">
                    <h2>{move || t("我的设备", "My devices")}</h2>
                    <span class="directory-count" aria-live="polite">{move || hosts.with(Vec::len)}<span class="visually-hidden">{move || t(" 台设备", " devices")}</span></span>
                    <form class="device-open" role="search" aria-label=move || t("查找设备", "Find a device") on:submit=move |event: leptos::ev::SubmitEvent| {
                        event.prevent_default();
                        if let Some(host) = search_target.get_untracked() {
                            open_device(&host, None);
                        }
                    }>
                        <label class="device-search" for="device-search">
                            <svg class="device-search-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true" focusable="false"><circle cx="10" cy="10" r="6.5" /><path d="m15 15 5 5" /></svg>
                            <span class="visually-hidden">{move || t("搜索设备名或六位编号", "Search device name or six-digit number")}</span>
                            <input id="device-search" type="search" enterkeyhint="go" placeholder=move || t("六位设备编号或名称", "Device number or name") autocomplete="off" prop:value=move || query.get() on:input=move |event| {
                                let value = event_target_value(&event);
                                let search = value.trim().to_lowercase();
                                if selected.with_untracked(|record| record.as_ref().is_some_and(|row| !row.matches_device_query(&search))) {
                                    selected.set(None);
                                }
                                query.set(value);
                            } />
                        </label>
                        <button class="secondary" type="submit" title=move || t("打开设备", "Open device") disabled=move || search_target.with(Option::is_none)>
                            <span class="visually-hidden">{move || t("打开设备", "Open device")}</span>
                            <svg class="workspace-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 12h15m-6-6 6 6-6 6" /></svg>
                        </button>
                    </form>
                </header>
                <div class="device-records records" aria-busy=move || busy.get().to_string() hidden=move || {
                    hosts.with(Vec::is_empty) && !busy.get() && (!list_loaded.get() || !list_problem.with(String::is_empty))
                }>
                    <Show when=move || hosts.with(Vec::is_empty)>
                        <div class="empty-state"><WorkspaceIcon kind=Section::Desktop /><h3>{move || if busy.get() { t("正在读取设备", "Loading devices") } else if !query.get().is_empty() { t("没有匹配的设备", "No matching devices") } else { t("还没有被控主机", "No remote hosts yet") }}</h3>
                            <Show when=move || list_loaded.get() && !busy.get() && list_problem.with(String::is_empty) && query.with(String::is_empty)><p>{move || t("在 Windows 客户端登记第一台设备。", "Enroll your first host in the Windows client.")}</p></Show>
                        </div>
                    </Show>
                    <ForEnumerate each=move || hosts.with(|hosts| hosts.iter().map(|row| row.key.clone()).collect::<Vec<_>>()) key=Clone::clone children={move |index: ReadSignal<usize>, id: String| {
                        let host = listed_record(hosts, index, id.clone());
                        let title = move || host.with(|row| row.as_ref().map(|row| row.title.clone()).unwrap_or_default());
                        let active_id = id.clone();
                        let device_row_id = format!("host-row-{id}");
                        let number = move || host.with(|row| row.as_ref().and_then(|row| row.display_id.clone()).unwrap_or_else(|| "—".into()));
                        let active = Memo::new(move |_| selected.with(|row| row.as_ref().is_some_and(|row| row.key == active_id)));
                        view! {
                            <button id=device_row_id class="record device-record" class:selected=move || active.get() type="button" aria-controls="device-detail" aria-pressed=move || active.get().to_string() on:click=move |_| {
                                if let Some(row) = host.get_untracked() {
                                    open_device(&row, Some("device-directory"));
                                }
                            }>
                                <span class="device-symbol"><WorkspaceIcon kind=Section::Desktop /></span><span class="record-main"><strong title=title>{title}</strong><span class="directory-device-id"><span>{move || t("编号", "No.")}</span><code>{number}</code></span></span><small class="device-availability">{move || host.with(|row| row.as_ref().map(|row| row.status.current()).unwrap_or_default())}</small>
                                <svg class="device-chevron" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><path d="m9 6 6 6-6 6" /></svg>
                            </button>
                        }
                    }} />
                </div>
            </section>
            <section class="desktop-detail detail-pane" id="device-detail" hidden=move || selected.with(Option::is_none) aria-label=move || t("连接工作区", "Connection workspace")>
                {move || if let Some(id) = selected_id.get() {
                    let name = move || selected.with(|row| row.as_ref().map(|row| row.title.clone()).unwrap_or_default());
                    let options = RwSignal::new(SessionOptions::default());
                    let file_session = move || selected.with(|row| row.as_ref().is_some_and(|row| row.file_session));
                    Effect::new(move |_| {
                        if !file_session() && options.with_untracked(|draft| draft.permissions.files_only) {
                            options.set(SessionOptions::default());
                        }
                    });
                    let files_only = move || options.with(|v| v.permissions.files_only);
                    let set_mode = move |files_only| {
                        options.update(|draft| {
                            if draft.permissions.files_only != files_only {
                                draft.permissions = remote_access::RequestedPermissions {
                                    files_only,
                                    file_read: files_only,
                                    ..Default::default()
                                };
                            }
                        });
                    };
                    let launch = move |_| {
                        let draft = options.get_untracked();
                        if let Some(host) = selected.get_untracked().filter(|host| host.connectable
                            && (!draft.permissions.files_only || host.file_session) && draft.permissions.valid()) {
                            remote_target.set(Some(RemoteTarget { id: host.id, name: host.title, options: draft }));
                        }
                    };
                    let status = move || selected.with(|row| row.as_ref().map(|row| row.status.current()).unwrap_or_default());
                    let detail = move || selected.with(|row| row.as_ref().map(|row| row.detail.current()).unwrap_or_default());
                    let row_id = format!("host-row-{id}");
                    let info = RwSignal::new(false);
                    let close_info = Callback::new(move |()| info.set(false));
                    let number = Signal::derive(move || selected.with(|row| row.as_ref().and_then(|row| row.display_id.clone())));
                    view! {
                        <header class="desktop-detail-head">
                            <button class="text-button back-to-devices" type="button" on:click=move |_| {
                                selected.set(None);
                                focus_device_pane(Some("device-detail"), row_id.clone());
                            } title=move || t("返回设备", "Back to devices")>
                                <svg class="workspace-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m13 5-7 7 7 7M6 12h14" /></svg>
                                <span class="visually-hidden">{move || t("返回设备", "Back to devices")}</span>
                            </button>
                            <div class="device-identity"><span class="device-symbol"><WorkspaceIcon kind=Section::Desktop /></span><div>
                                <h2 id="selected-device-title" tabindex="-1" title=name>{name}</h2><p class="device-availability">{status}</p>
                            </div></div>
                        </header>
                        <div class="desktop-detail-body">
                            <div class="session-mode" hidden=move || !file_session() role="group" aria-label=move || t("会话类型", "Session type")>
                                <button type="button" aria-pressed=move || (!files_only()).to_string() on:click=move |_| set_mode(false)><WorkspaceIcon kind=Section::Desktop /><span>{move || t("远程桌面", "Remote desktop")}</span></button>
                                <button type="button" disabled=move || !file_session() aria-pressed=move || files_only().to_string() on:click=move |_| set_mode(true)><svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><path d="M3 6h7l2 2h9v11H3z" /></svg><span>{move || t("仅传文件", "Files only")}</span></button>
                            </div>
                            <AccessFields options disabled=Signal::derive(move || busy.get()) />
                            <div class="connection-facts">
                                <button class="text-button options-trigger" type="button" aria-haspopup="dialog" on:click=move |_| info.set(true)>
                                    <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 11v6 M12 7v1"/></svg>
                                    {move || t("设备信息", "Device details")}
                                </button>
                                <TaskDialog open=Signal::derive(move || info.get()) label=Signal::derive(move || t("设备信息", "Device details").to_owned()) on_close=close_info>
                                    <h2>{move || t("设备信息", "Device details")}</h2>
                                    <dl class="device-facts"><dt>{move || t("设备编号", "Device number")}</dt><dd><DeviceNumber number /></dd><dt>{move || t("说明", "Description")}</dt><dd>{detail}</dd></dl>
                                </TaskDialog>
                            </div>
                        </div>
                        <footer class="desktop-detail-actions"><span class="request-summary" aria-live="polite">{move || options.with(|draft| {
                            if draft.permissions.valid() {
                                format!("{}{}", t("将请求：", "Requesting: "), permission_summary(&draft.permissions.scope(), i18n::english()))
                            } else {
                                t("请选择下载或上传。", "Choose download or upload access.").into()
                            }
                        })}</span><button class="primary" type="button" disabled=move || busy.get() || !options.with(|draft| draft.permissions.valid()) on:click=launch>{move || t("请求连接", "Request connection")}</button></footer>
                    }.into_any()
                } else {
                    ().into_any()
                }}
            </section>
        </div>
    }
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
fn NavButton(
    section: RwSignal<Section>,
    current: Section,
    load: Callback<String>,
    busy: RwSignal<bool>,
    #[prop(optional)] workspace_tab: bool,
) -> impl IntoView {
    let _ = busy;
    let label = move || {
        if workspace_tab && current == Section::Desktop {
            t("设备目录", "Device directory")
        } else {
            current.title()
        }
    };
    let in_group = move || !workspace_tab && section.get().navigation_group() == Some(current);
    view! {
        <button
            type="button"
            data-section=current.key()
            title=label
            class=move || if section.get() == current || in_group() { "nav-item active" } else { "nav-item" }
            aria-current=move || if section.get() == current { Some("page") } else if in_group() { Some("location") } else { None }
            on:click=move |_| load.run(current.key().to_owned())
        >
            <WorkspaceIcon kind=current /><span>{label}</span>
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
                        file_session: view.device.capabilities.iter().any(|capability| {
                            capability == nestlink_protocol::files::FILE_SESSION_CAPABILITY
                        }),
                        connectable: !view.revoked
                            && view
                                .device
                                .capabilities
                                .iter()
                                .any(|capability| capability == "host"),
                        display_id: view.display_id,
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
                        status: if view.revoked {
                            UiCopy::new("已撤销", "Revoked")
                        } else {
                            UiCopy::new("在线状态未知", "Availability unknown")
                        },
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
            let result: Vec<RemoteView> = sdk
                .lock()
                .await
                .pending_remote()
                .await
                .map_err(UiError::from)?;
            let numbers = if result.is_empty() {
                HashMap::new()
            } else {
                device_numbers(&sdk).await?
            };
            PanelData {
                rows: result
                    .into_iter()
                    .map(|request| Record {
                        display_id: None,
                        id: request.id.clone(),
                        key: request.id.clone(),
                        title: format!(
                            "{} → {}",
                            numbers
                                .get(&request.controller_device_id)
                                .map(String::as_str)
                                .unwrap_or("—"),
                            numbers
                                .get(&request.host_device_id)
                                .map(String::as_str)
                                .unwrap_or("—")
                        ),
                        detail: UiCopy::new(
                            format!(
                                "{} / 策略版本 {} / 连接代次 {}",
                                permission_summary(&request.permissions, false),
                                request.policy_revision,
                                request.connection_generation
                            ),
                            format!(
                                "{} / policy revision {} / connection generation {}",
                                permission_summary(&request.permissions, true),
                                request.policy_revision,
                                request.connection_generation
                            ),
                        ),
                        status: remote_status(&request.status),
                        kind: "request",
                        is_relay_node: false,
                        is_edge_node: false,
                        connectable: false,
                        file_session: false,
                    })
                    .collect(),
                empty: UiCopy::new(
                    "当前没有远控请求。需要设备密钥签名的批准，应在被控设备上完成。",
                    "No remote access requests. Approval signed with the host device key must be completed on that device.",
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
                    .map(|view| Record {
                        display_id: None,
                        id: view.node.id.clone(),
                        key: view.node.id.clone(),
                        title: view.node.name,
                        detail: UiCopy::new(
                            format!(
                                "{} 个连接上限 / {} B/s",
                                view.node.max_connections, view.node.bytes_per_second
                            ),
                            format!(
                                "Up to {} connections / {} B/s",
                                view.node.max_connections, view.node.bytes_per_second
                            ),
                        ),
                        status: if view.revoked {
                            UiCopy::new("已撤销", "Revoked")
                        } else if view.runtime_id.is_some() {
                            UiCopy::new("已登记运行实例", "Runtime registered")
                        } else {
                            UiCopy::new("等待节点", "Waiting for node")
                        },
                        kind: "node",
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
                        display_id: None,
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
            let result = sdk
                .lock()
                .await
                .audit_page(audit_after_sequence, 50)
                .await
                .map_err(UiError::from)?;
            let numbers = if result.entries.is_empty() {
                HashMap::new()
            } else {
                device_numbers(&sdk).await?
            };
            audit_page = Some(AuditPageInfo {
                next_sequence: result.next_sequence,
                high_watermark: result.high_watermark,
                pruned_through: result.pruned_through,
                history_pruned: result.history_pruned,
                more: result.more,
            });
            PanelData {
                rows: result
                    .entries
                    .into_iter()
                    .map(|entry| Record {
                        display_id: numbers
                            .get(&entry.resource_id)
                            .cloned()
                            .or_else(|| entry.event.starts_with("device_").then(|| "—".to_owned())),
                        id: entry.resource_id,
                        key: entry.sequence.to_string(),
                        title: entry.event,
                        detail: UiCopy::new(
                            format!(
                                "{} / 安全代次 {} / 序号 {}",
                                actor_summary(&entry.actor, false, &numbers),
                                entry.security_epoch,
                                entry.sequence
                            ),
                            format!(
                                "{} / security epoch {} / sequence {}",
                                actor_summary(&entry.actor, true, &numbers),
                                entry.security_epoch,
                                entry.sequence
                            ),
                        ),
                        status: format_time(entry.created_at_unix_ms),
                        kind: "audit",
                        is_relay_node: false,
                        is_edge_node: false,
                        connectable: false,
                        file_session: false,
                    })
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
        Section::Requests => t("近期请求", "Recent requests"),
        Section::Network => t("部署策略", "Deployment policy"),
        Section::Nodes => t("数据节点", "Data nodes"),
        Section::Hosts => t("已登记主机", "Registered hosts"),
        Section::Spaces => t("网络空间", "Network spaces"),
        Section::Diagnostics => t("连接诊断", "Connection diagnostics"),
        Section::Security => t("账号与安全", "Account and security"),
        Section::Accounts => t("账号目录", "Accounts"),
        Section::Audit => t("最近事件", "Recent events"),
    }
}

async fn device_numbers(sdk: &SdkHandle) -> Result<HashMap<String, String>, UiError> {
    match sdk.lock().await.devices().await {
        Ok(devices) => Ok(devices
            .into_iter()
            .filter_map(|view| view.display_id.map(|number| (view.device.id, number)))
            .collect()),
        Err(error) => {
            let error = UiError::from(error);
            if error.requires_sign_in {
                Err(error)
            } else {
                Ok(HashMap::new())
            }
        }
    }
}

fn short_id(value: &str) -> String {
    value.get(..8).unwrap_or(value).to_owned()
}

fn copy_language(english: bool, chinese: &'static str, english_text: &'static str) -> &'static str {
    if english { english_text } else { chinese }
}

fn permission_summary(values: &[i32], english: bool) -> String {
    values
        .iter()
        .map(|value| match value {
            1 => copy_language(english, "观看画面", "View screen"),
            2 => copy_language(english, "控制输入", "Control input"),
            3 => copy_language(english, "音频", "Audio"),
            4 => copy_language(english, "读取文件", "Read files"),
            5 => copy_language(english, "写入文件", "Write files"),
            6 => copy_language(english, "读取剪贴板", "Read clipboard"),
            7 => copy_language(english, "写入剪贴板", "Write clipboard"),
            _ => copy_language(english, "其他权限", "Other permission"),
        })
        .collect::<Vec<_>>()
        .join(if english { ", " } else { "、" })
}

fn actor_summary(
    actor: &nestlink_protocol::api::AuditActor,
    english: bool,
    numbers: &HashMap<String, String>,
) -> String {
    match actor {
        nestlink_protocol::api::AuditActor::Legacy => {
            copy_language(english, "历史记录", "Historical record").into()
        }
        nestlink_protocol::api::AuditActor::LocalOperator => {
            copy_language(english, "本机操作员", "Local operator").into()
        }
        nestlink_protocol::api::AuditActor::Unauthenticated => {
            copy_language(english, "未认证请求", "Unauthenticated request").into()
        }
        nestlink_protocol::api::AuditActor::Management { account_id, .. } => {
            format!(
                "{} {}",
                copy_language(english, "管理账号", "Management account"),
                short_id(account_id)
            )
        }
        nestlink_protocol::api::AuditActor::Device { device_id, .. } => {
            format!(
                "{} {}",
                copy_language(english, "设备", "Device"),
                numbers.get(device_id).map(String::as_str).unwrap_or("—")
            )
        }
        nestlink_protocol::api::AuditActor::DeviceCredential { device_id, .. } => {
            format!(
                "{} {}",
                copy_language(english, "设备凭据", "Device credential"),
                numbers.get(device_id).map(String::as_str).unwrap_or("—")
            )
        }
        nestlink_protocol::api::AuditActor::Node { node_id, .. } => {
            format!(
                "{} {}",
                copy_language(english, "节点", "Node"),
                short_id(node_id)
            )
        }
    }
}

fn format_time(unix_ms: u64) -> UiCopy {
    if let Some(value) = utc_timestamp(unix_ms) {
        UiCopy::new(value.clone(), value)
    } else {
        UiCopy::new("时间不可用", "Time unavailable")
    }
}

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

#[component]
fn TaskDialog(
    open: Signal<bool>,
    label: Signal<String>,
    on_close: Callback<()>,
    children: Children,
) -> impl IntoView {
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
    view! {
        <dialog class="task-dialog" node_ref=dialog aria-label=move || label.get()
            on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); event.stop_propagation(); on_close.run(()); }>
            <button type="button" class="dialog-close" aria-label=move || t("关闭对话框", "Close dialog") on:click=move |_| on_close.run(())>"×"</button>
            {children()}
        </dialog>
    }
}

#[cfg(target_arch = "wasm32")]
fn browser_session_selector(update: Option<Option<String>>) -> Option<String> {
    let window = web_sys::window()?;
    let storage = window.session_storage().ok()??;
    if let Some(value) = update {
        if let Some(value) = value {
            let _ = storage.set_item("nestlink.management-session", &value);
        } else {
            let _ = storage.remove_item("nestlink.management-session");
            if let Ok(Some(local)) = window.local_storage() {
                let _ = local.remove_item("nestlink.remembered-session");
            }
        }
    }
    let selected = storage
        .get_item("nestlink.management-session")
        .ok()
        .flatten()
        .or_else(|| {
            window
                .local_storage()
                .ok()
                .flatten()
                .and_then(|local| local.get_item("nestlink.remembered-session").ok().flatten())
        })
        .filter(|id| nestlink_protocol::valid_id(id));
    if let Some(selected) = &selected {
        let _ = storage.set_item("nestlink.management-session", selected);
    }
    selected
}
