mod spaces;
mod tunnels;

use super::{device_home::DeviceHome, message, native, set_language, t};
use leptos::{html, prelude::*};
use nestlink_ui_model::{
    ActivityState, ConnectionStage, DeploymentPolicy, DesktopAction, LoadState, LocalDeviceState,
    LocalNetwork, PageView, Problem, Workspace, WorkspacePage,
};
use nestlink_web_ui::{
    AboutSettings, AdminTable, Glyph, Icon, ScreenArt, SessionHistoryRow, SettingsGroup,
    SettingsNav, SettingsRow,
};
use std::cell::Cell;
use zeroize::Zeroizing;

thread_local! { static ATTEMPT: Cell<u32> = const { Cell::new(0) }; }

fn next_attempt() -> u32 {
    ATTEMPT.with(|value| {
        let next = value.get().wrapping_add(1);
        value.set(next);
        next
    })
}

#[derive(Clone, Copy)]
struct Context {
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    language: RwSignal<bool>,
    busy: RwSignal<bool>,
    problem: Signal<Option<Problem>>,
    settings_group: RwSignal<SettingsGroup>,
}

impl Context {
    fn go(self, page: WorkspacePage) {
        self.submit.run(DesktopAction::OpenPage { page });
    }

    fn pending(self) -> bool {
        self.busy.get()
            || self.model.with(|view| {
                view.as_ref()
                    .and_then(|view| view.activity.as_ref())
                    .is_some_and(|activity| activity.state == ActivityState::Pending)
            })
    }

    fn finished(self, attempt: Option<u32>) -> bool {
        attempt.is_some_and(|attempt| {
            self.model.with(|view| {
                view.as_ref()
                    .and_then(|view| view.activity.as_ref())
                    .is_some_and(|entry| {
                        entry.attempt == attempt && entry.state == ActivityState::Succeeded
                    })
            })
        })
    }
}

pub(super) fn active_page(model: RwSignal<Option<Workspace>>) -> Memo<WorkspacePage> {
    Memo::new(move |_| {
        model.with(|model| {
            model
                .as_ref()
                .map_or(WorkspacePage::Devices, |model| model.page.page())
        })
    })
}

#[component]
pub(super) fn MainNavigation(
    current: Memo<WorkspacePage>,
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
) -> impl IntoView {
    let account = move || {
        model.with(|value| {
            value
                .as_ref()
                .and_then(|value| value.account_name.clone())
                .unwrap_or_default()
        })
    };
    let account_open = RwSignal::new(false);
    view! {
        <aside class="sidebar"><nav aria-label=t("主导航", "Main navigation")>
            {[
                (WorkspacePage::Devices, Icon::Monitor, "远程控制", "Remote control"),
                (WorkspacePage::Tunnels, Icon::Link, "内网穿透", "Tunnels"),
                (WorkspacePage::Spaces, Icon::Network, "虚拟组网", "Spaces"),
                (WorkspacePage::History, Icon::History, "连接记录", "History"),
                (WorkspacePage::Settings, Icon::Settings, "设置", "Settings"),
            ].into_iter().map(|(page, icon, zh, en)| {
                let selected = move || current.get() == page;
                view! {
                    <button class="nav-item" class:active=selected type="button"
                        aria-current=move || selected().then_some("page")
                        on:click=move |_| { if current.get_untracked() != page { submit.run(DesktopAction::OpenPage { page }); } }>
                        <Glyph icon />{t(zh, en)}
                    </button>
                }
            }).collect_view()}
        </nav>
        <div class="rail-tools">
            <Show when=move || model.with(|view| view.as_ref().is_some_and(|v| v.is_admin))>
                <button type="button" class:active=move || current.get() == WorkspacePage::Administration
                    aria-current=move || (current.get() == WorkspacePage::Administration).then_some("page") aria-label=t("管理中心", "Administration") title=t("管理中心", "Administration") on:click=move |_| submit.run(DesktopAction::OpenPage { page: WorkspacePage::Administration })><Glyph icon=Icon::Shield /><span>{t("管理中心", "Admin")}</span></button>
            </Show>
        </div>
        <button type="button" class="my-account" aria-haspopup="dialog" on:click=move |_| account_open.set(true)>
            <span class="account-avatar" aria-hidden="true">{move || account().chars().next().unwrap_or('N').to_uppercase().to_string()}</span>
            <span>{account}</span><Glyph icon=Icon::More />
        </button>
        </aside>
        <Modal open=Signal::derive(move || account_open.get()) label=t("当前账号", "Account") close=UnsyncCallback::new(move |()| account_open.set(false))>
            <h2>{t("当前账号", "Account")}</h2><p>{account}</p>
            <div class="dialog-actions"><button type="button" class="secondary" on:click=move |_| {
                account_open.set(false);
                submit.run(DesktopAction::SignOut);
            }>{t("退出登录", "Sign out")}</button></div>
        </Modal>
    }
}

#[component]
pub(super) fn ShellWorkspace(
    current: Memo<WorkspacePage>,
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    language: RwSignal<bool>,
    busy: RwSignal<bool>,
    search_request: RwSignal<Option<String>>,
    tunnel_query: RwSignal<String>,
    settings_group: RwSignal<SettingsGroup>,
    problem: Signal<Option<Problem>>,
) -> impl IntoView {
    let context = Context {
        model,
        submit,
        language,
        busy,
        problem,
        settings_group,
    };
    let password_editor = RwSignal::new(false);
    let main = NodeRef::<html::Main>::new();
    // Keep settings mounted when switching to administration, but invalidate the
    // body on every other navigation, including transitions between two tasks.
    let body_page = Memo::new(move |_| match current.get() {
        WorkspacePage::Administration => WorkspacePage::Settings,
        page => page,
    });
    Effect::new(move |_| {
        current.track();
        if let Some(main) = main.get() {
            main.set_scroll_top(0);
        }
    });
    view! {
        <div class="workspace shell-workspace">
            <main class="content" id="workspace-main" node_ref=main>
                {move || match body_page.get() {
                    WorkspacePage::Devices => view! { <DeviceHome model submit problem language search_request password_editor settings_group /> }.into_any(),
                    WorkspacePage::Tunnels => view! { <tunnels::Tunnels context search=tunnel_query /> }.into_any(),
                    WorkspacePage::Spaces => view! { <spaces::Spaces context /> }.into_any(),
                    WorkspacePage::History => view! { <History context /> }.into_any(),
                    WorkspacePage::Settings | WorkspacePage::Administration => view! {
                        <SettingsWorkspace context main current=Signal::derive(move || current.get()) password_editor />
                    }.into_any(),
                }}
            </main>
            <ConnectionProgress context />
            <LocalPasswordEditor context open=password_editor />
        </div>
    }
}

#[component]
fn ConnectionProgress(context: Context) -> impl IntoView {
    let connection = Memo::new(move |_| {
        context
            .model
            .with(|view| view.as_ref().and_then(|view| view.connection.clone()))
    });
    let stage = move || connection.with(|view| view.as_ref().map(|view| view.stage));
    let relay = move || connection.with(|view| view.as_ref().is_some_and(|v| v.relay));
    let route_failed =
        move || connection.with(|view| view.as_ref().is_some_and(|v| v.route_failed));
    let can_switch = move || connection.with(|view| view.as_ref().is_some_and(|v| v.can_switch));
    let switch_label = move || {
        if relay() {
            t("切回 P2P", "Use P2P")
        } else {
            t("改用中转", "Use relay")
        }
    };
    let confirm_switch = RwSignal::new(false);
    let needs_password = move || {
        matches!(
            stage(),
            Some(ConnectionStage::PasswordRequired | ConnectionStage::CodePasswordRejected)
        )
    };
    let password_input = NodeRef::<html::Input>::new();
    Effect::new(move |_| {
        if !can_switch() || route_failed() {
            confirm_switch.set(false);
        }
    });
    Effect::new(move |_| {
        if needs_password()
            && let Some(input) = password_input.get()
        {
            let _ = input.focus();
        }
    });
    let failed = move || {
        matches!(
            stage(),
            Some(
                ConnectionStage::AccessEnded
                    | ConnectionStage::CleanupFailed
                    | ConnectionStage::TimedOut
                    | ConnectionStage::ViewerFailed
                    | ConnectionStage::CodePasswordRejected
                    | ConnectionStage::Failed
            )
        )
    };
    let may_close = move || {
        !context.pending()
            && (failed()
                || stage() == Some(ConnectionStage::Finished)
                || connection.with(|view| view.as_ref().is_some_and(|view| view.can_cancel)))
    };
    let close = UnsyncCallback::new(move |()| {
        if confirm_switch.get_untracked() {
            confirm_switch.set(false);
        } else if may_close() {
            context.submit.run(DesktopAction::DismissConnection);
        }
    });
    let progress = move || match stage() {
        Some(ConnectionStage::Requesting | ConnectionStage::Approval) => 0,
        Some(ConnectionStage::Connecting) => 1,
        Some(ConnectionStage::OpeningViewer) => 2,
        _ => 3,
    };
    view! {
        <Modal open=Signal::derive(move || stage().is_some_and(|stage| stage != ConnectionStage::InViewer))
            label=t("远程连接", "Remote connection") close show_close=false>
            <div class="shell-connection">
                <div class="shell-connection-art"><ScreenArt /></div>
                <h2>{move || connection.with(|view| view.as_ref().map(|view| {
                    if route_failed() && !relay() { t("P2P 直连失败，是否改用中转？", "P2P connection failed. Use a relay?").into() }
                    else if confirm_switch.get() { if relay() { t("切回 P2P 直连？", "Switch back to P2P?") } else { t("改用中转连接？", "Switch to a relay?") }.into() }
                    else if failed() || matches!(stage(), Some(ConnectionStage::Finished | ConnectionStage::Switching | ConnectionStage::PasswordRequired)) { view.device_name.clone() }
                    else { format!("{} {}", t("正在连接", "Connecting to"), view.device_name) }
                }))}</h2>
                <p role="status">{move || match stage() {
                    _ if route_failed() && !relay() => t("中转会通过服务器转发加密数据，仅用于本次连接。", "A server will forward encrypted traffic for this connection only."),
                    _ if route_failed() => t("中转连接失败，可以切回 P2P 直连。", "The relay failed. You can switch back to P2P."),
                    _ if confirm_switch.get() => t("将取消当前请求并重新申请访问，可能需要重新输入密码。", "This cancels the current request and requests access again. You may need to re-enter the password."),
                    Some(ConnectionStage::Switching) => t("正在结束上一连接并撤销授权…", "Closing the previous session and revoking access…"),
                    Some(ConnectionStage::PasswordRequired) => t("输入对方提供的密码，或请求对方确认。", "Enter the device password or ask the other person to confirm."),
                    Some(ConnectionStage::CleanupFailed) => t("未能确认上一会话已安全结束。没有发起新连接。", "Could not confirm cleanup. No new connection was started."),
                    Some(ConnectionStage::Requesting) => t("正在申请访问…", "Requesting access…"),
                    Some(ConnectionStage::Approval) => t("等待对方接受请求…", "Waiting for the other device to accept…"),
                    Some(ConnectionStage::Connecting) => t("正在建立加密通道…", "Establishing an encrypted connection…"),
                    Some(ConnectionStage::OpeningViewer) => t("正在打开远控视窗…", "Opening the remote viewer…"),
                    Some(ConnectionStage::Finished) => t("会话已结束。", "The session has ended."),
                    Some(ConnectionStage::AccessEnded) => t("对方拒绝了访问，或请求已过期。", "Access was denied or the request expired."),
                    Some(ConnectionStage::TimedOut) => t("连接超时。请确认设备在线后重试。", "The connection timed out. Check that the device is online and retry."),
                    Some(ConnectionStage::ViewerFailed) => t("远控视窗未能启动。", "The remote viewer could not start."),
                    Some(ConnectionStage::CodePasswordRejected) => t("无法验证设备识别码和临时密码。请检查后重试。", "Couldn't verify the device code and temporary password. Check both and try again."),
                    Some(ConnectionStage::Failed) => t("连接未完成。", "The connection could not be completed."),
                    _ => "",
                }}</p>
                <Show when=move || !confirm_switch.get() && progress() < 3>
                    <ol class="connection-steps">
                        {["验证访问", "建立加密通道", "加载画面"].into_iter().zip(["Verify access", "Encrypted connection", "Load desktop"])
                            .enumerate().map(move |(step, (zh, en))| view! {
                                <li class:reached={move || progress() > step}
                                    aria-current=move || (progress() == step).then_some("step")>
                                    <span aria-hidden="true"></span>{move || {
                                        if step == 2 && connection.with(|view| view.as_ref().is_some_and(|view| view.files)) {
                                            t("打开文件传输", "Open file transfer")
                                        } else { t(zh, en) }
                                    }}
                                </li>
                            }).collect_view()}
                    </ol>
                    <div class="connection-timer" aria-label=t("等待时间", "Elapsed time")>{move || {
                        let seconds = connection.with(|view| view.as_ref().map_or(0, |view| view.elapsed_seconds));
                        let path = if relay() { t("中转", "Relay") } else { "P2P" };
                        format!("{path} · {:02}:{:02}", seconds / 60, seconds % 60)
                    }}</div>
                </Show>
                <Show when=needs_password>
                    <form class="shell-connection-password device-search" on:submit=move |event: leptos::ev::SubmitEvent| {
                        event.prevent_default();
                        if !context.pending() && let Some(input) = password_input.get_untracked() {
                            let password = Zeroizing::new(input.value());
                            input.set_value("");
                            context.submit.run(DesktopAction::ReconnectByCode { password });
                        }
                    }>
                        <input type="password" id="shell-code-password-value" node_ref=password_input minlength="12" maxlength="1024" required autocomplete="off"
                            placeholder=t("临时密码", "Temporary password") aria-label=t("临时密码", "Temporary password") />
                        <button class="primary" type="submit" disabled=move || context.pending()>{t("连接", "Connect")}</button>
                    </form>
                </Show>
                {move || context.problem.get().map(|problem| view! {
                    <p class="form-error" role="status">{message(problem)}</p>
                })}
                <div class="shell-connection-actions">
                    <button class="secondary" type="button" disabled=move || !may_close()
                        on:click=move |_| close.run(())>
                        {move || if failed() || stage() == Some(ConnectionStage::Finished) {
                            t("关闭", "Close")
                        } else { t("取消", "Cancel") }}
                    </button>
                    <Show when=move || failed() && connection.with(|view| view.as_ref().is_some_and(|view| view.can_retry))>
                        <button class=move || if route_failed() { "secondary" } else { "primary" } type="button" disabled=move || context.pending()
                            on:click=move |_| context.submit.run(DesktopAction::RetryConnection)>
                            {move || if route_failed() && !relay() { t("重试 P2P", "Retry P2P") } else { t("重试", "Retry") }}
                        </button>
                    </Show>
                    <Show when=can_switch>
                        <button class=move || if confirm_switch.get() || route_failed() { "primary switch-route" } else { "secondary switch-route" }
                            type="button" disabled=move || context.pending() on:click=move |_| {
                                if confirm_switch.get_untracked() || untrack(route_failed) {
                                    confirm_switch.set(false);
                                    context.submit.run(DesktopAction::SwitchConnection { relay: !untrack(relay) });
                                } else {
                                    confirm_switch.set(true);
                                }
                            }>{switch_label}</button>
                    </Show>
                    <Show when=needs_password>
                        <button type="button" class="secondary request-confirmation" disabled=move || context.pending()
                            on:click=move |_| {
                                if let Some(input) = password_input.get_untracked() { input.set_value(""); }
                                context.submit.run(DesktopAction::RequestCodeConfirmation);
                            }>{t("请求确认", "Request confirmation")}</button>
                    </Show>
                </div>
            </div>
        </Modal>
    }
}

#[component]
pub(super) fn Modal(
    open: Signal<bool>,
    label: &'static str,
    close: UnsyncCallback<()>,
    #[prop(optional)] drawer: bool,
    #[prop(default = true)] show_close: bool,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<html::Dialog>::new();
    let dialogs = use_context::<crate::OpenDialogs>();
    let counted = StoredValue::new(false);
    // Cleanup can run while the owner is being disposed, so nothing here panics.
    let count = move |is_open: bool| {
        if let Some(crate::OpenDialogs(dialogs)) = dialogs
            && counted
                .try_get_value()
                .is_some_and(|value| value != is_open)
        {
            let _ = counted.try_set_value(is_open);
            dialogs.try_update(|value| {
                *value = if is_open {
                    *value + 1
                } else {
                    value.saturating_sub(1)
                };
            });
        }
    };
    on_cleanup(move || count(false));
    Effect::new(move |_| {
        let is_open = open.get();
        count(is_open);
        if let Some(dialog) = dialog.get() {
            if is_open && !dialog.open() {
                let _ = dialog.show_modal();
            } else if !is_open && dialog.open() {
                dialog.close();
            }
        }
    });
    view! {
        <dialog class="task-dialog" class:task-drawer=drawer node_ref=dialog aria-label=label
            on:cancel=move |event: leptos::ev::Event| { event.prevent_default(); close.run(()); }>
            {show_close.then(|| view! {
                <button class="dialog-close" type="button" aria-label=t("关闭", "Close") on:click=move |_| close.run(())>"×"</button>
            })}
            {children()}
        </dialog>
    }
}

fn load_notice(state: LoadState) -> Option<&'static str> {
    match state {
        LoadState::Ready => None,
        LoadState::Loading => Some(t("正在读取…", "Loading…")),
        LoadState::Unavailable => Some(t(
            "无法读取，请刷新后重试。",
            "Couldn't load this page. Refresh to try again.",
        )),
    }
}

fn local_time(context: Context, millis: u64) -> String {
    if millis > 8_640_000_000_000_000 {
        return "—".into();
    }
    native::short_time(millis as f64, context.language.get())
}

#[component]
fn History(context: Context) -> impl IntoView {
    let sessions = Memo::new(move |_| {
        context
            .model
            .with(|view| match view.as_ref().map(|view| &view.page) {
                Some(PageView::History { sessions, .. }) => sessions.clone(),
                _ => Vec::new(),
            })
    });
    view! {
        <header class="shell-page-heading"><div><h1>{t("连接记录", "Connection history")}</h1></div>
            <button class="secondary" type="button" on:click=move |_| context.go(WorkspacePage::History)>{t("刷新", "Refresh")}</button>
        </header>
        <Show when=move || sessions.with(Vec::is_empty) fallback=move || view! {
            <h2 class="shell-section-title">{t("最近会话", "Recent sessions")}</h2>
            <ol class="session-history-list" aria-label=t("已建立的会话", "Established sessions")>
                {move || sessions.get().into_iter().map(|record| {
                    let timestamp = if record.started_unix_ms <= 253_402_300_799_999 {
                        native::short_time(record.started_unix_ms as f64, context.language.get())
                    } else {
                        t("时间不可用", "Time unavailable").into()
                    };
                    let id = StoredValue::new(record.device_id.clone());
                    let image_key = Memo::new(move |_| context.model.with(|view| {
                        let view = view.as_ref()?;
                        id.with_value(|id| {
                            let device = view.devices.iter().find(|device| Some(&device.id) == id.as_ref())?;
                            Some((view.generation, device.id.clone(), device.thumbnail_unix_ms?))
                        })
                    }));
                    let image = LocalResource::new(move || {
                        let key = image_key.get();
                        async move {
                            let (generation, id, timestamp) = key.clone()?;
                            let jpeg = native::NativeBackend::device_thumbnail(generation, id, timestamp).await?;
                            Some((key, jpeg))
                        }
                    });
                    view! { <SessionHistoryRow record timestamp now_unix_ms=native::now() as u64 translate=t
                        thumbnail=Signal::derive_local(move || image.get().flatten().and_then(|(key, jpeg)| (image_key.get() == key).then_some(jpeg))) /> }
                }).collect_view()}
            </ol>
        }>
            <div class="empty-state"><Glyph icon=Icon::List /><h2>{t("这台电脑还没有连接记录", "No connection history on this PC yet")}</h2>
                <button class="secondary" type="button" on:click=move |_| context.go(WorkspacePage::Devices)>{t("查看设备", "View devices")}</button>
            </div>
        </Show>
        {move || context.model.get().and_then(|view| if let PageView::History { state, entries, .. } = view.page {
            let no_requests = entries.is_empty();
            Some(view! {
                {load_notice(state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
                <div class="shell-history" hidden=no_requests>
                    <h2 class="shell-section-title">{t("访问请求", "Access requests")}</h2>
                    {entries.into_iter().enumerate().map(|(index, entry)| {
                        let name = |name: Option<String>| name.unwrap_or_else(|| t("其他设备", "Other device").into());
                        let title = format!("{} → {}", name(entry.controller), name(entry.host));
                        view! {
                            <article class="shell-history-row">
                                <div class="shell-history-art"><ScreenArt palette=index /></div>
                                <div><h2>{title}</h2><p>{if entry.files_only { t("文件传输", "File transfer") } else { t("远程桌面", "Remote desktop") }}</p></div>
                                <span class="tunnel-pill"><i></i>{match entry.status.as_str() {
                                    "pending" => t("等待批准", "Awaiting approval"),
                                    "approved" => t("已批准", "Approved"),
                                    "denied" | "rejected" => t("已拒绝", "Denied"),
                                    "revoked" => t("已撤销", "Revoked"),
                                    "expired" => t("已过期", "Expired"),
                                    _ => t("已记录", "Recorded"),
                                }}</span>
                            </article>
                        }
                    }).collect_view()}
                </div>
            })
        } else { None })}
    }
}

#[component]
fn SettingsWorkspace(
    context: Context,
    main: NodeRef<html::Main>,
    current: Signal<WorkspacePage>,
    password_editor: RwSignal<bool>,
) -> impl IntoView {
    let admin_page = move || current.get() == WorkspacePage::Administration;
    let active = Signal::derive(move || {
        if admin_page() {
            SettingsGroup::Administration
        } else {
            context.settings_group.get()
        }
    });
    let choose = UnsyncCallback::new(move |group| {
        if active.get_untracked() == group {
            return;
        }
        if let Some(main) = main.get_untracked() {
            main.set_scroll_top(0);
        }
        if group == SettingsGroup::Administration {
            context.go(WorkspacePage::Administration);
        } else {
            context.settings_group.set(group);
            if current.get_untracked() == WorkspacePage::Administration {
                context.go(WorkspacePage::Settings);
            }
        }
    });
    let admin = Signal::derive(move || {
        context
            .model
            .with(|model| model.as_ref().is_some_and(|model| model.is_admin))
    });
    view! {
        <header class="shell-page-heading">
            <h1>{move || active.get().label(t)}</h1>
            <button class="secondary" type="button" on:click=move |_| context.go(current.get_untracked())>{t("刷新", "Refresh")}</button>
        </header>
        <div class="settings-layout">
            <SettingsNav active admin translate=t choose />
            <div class="settings-body">
                <Show when=admin_page fallback=move || view! { <Settings context password_editor /> }>
                    <Administration context />
                </Show>
            </div>
        </div>
    }
}

#[component]
fn Settings(context: Context, password_editor: RwSignal<bool>) -> impl IntoView {
    let selection = RwSignal::new(None::<(String, String)>);
    let attempt = RwSignal::new(None::<u32>);
    Effect::new(move |_| {
        if context.finished(attempt.get()) {
            selection.set(None);
            attempt.set(None);
        }
    });
    let close = UnsyncCallback::new(move |()| {
        if !context.pending() {
            selection.set(None);
        }
    });
    view! {

        <div class="settings-group" hidden=move || context.settings_group.get() != SettingsGroup::General>
            <section id="shell-language" class="detail-pane shell-surface">
                <h2>{t("语言", "Language")}</h2>
                <SettingsRow title=t("界面语言", "Display language")>
                    <div class="language-selector" role="group" aria-label=t("界面语言", "Display language")>
                        <button type="button" class="text-button" lang="zh-CN"
                            aria-pressed=move || (!context.language.get()).to_string()
                            on:click=move |_| set_language(context.language, false)>"简体中文"</button>
                        <button type="button" class="text-button" lang="en"
                            aria-pressed=move || context.language.get().to_string()
                            on:click=move |_| set_language(context.language, true)>"English"</button>
                    </div>
                </SettingsRow>
            </section>
            <section id="shell-startup" class="detail-pane shell-surface">
                <h2>{t("启动", "Startup")}</h2>
                <div class="shell-setting-row">
                    <div><strong>{t("登录 Windows 时启动 NestLink", "Start NestLink when I sign in to Windows")}</strong>
                        <p class="muted">{t("NestLink 会在系统托盘中启动。", "NestLink starts in the notification area.")}</p>
                    </div>
                    <div class="shell-switch-field">
                        <span class="shell-switch-state" aria-hidden="true">{move || match context.model.with(|view| view.as_ref().and_then(|view| view.autostart)) {
                            Some(true) => t("已开启", "On"),
                            Some(false) => t("已关闭", "Off"),
                            None => t("不可用", "Unavailable"),
                        }}</span>
                        <button type="button" class="shell-switch" role="switch"
                            aria-label=t("登录 Windows 时启动 NestLink", "Start NestLink when I sign in to Windows")
                            aria-checked=move || context.model.with(|view| view.as_ref().and_then(|view| view.autostart).unwrap_or(false)).to_string()
                            disabled=move || context.pending() || context.model.with(|view| view.as_ref().and_then(|view| view.autostart).is_none())
                            on:click=move |_| {
                                if let Some(enabled) = context.model.with_untracked(|view| view.as_ref().and_then(|view| view.autostart)) {
                                    context.submit.run(DesktopAction::SetAutostart { enabled: !enabled });
                                }
                            }></button>
                    </div>
                </div>
            </section>
        </div>

        <div class="settings-group" hidden=move || context.settings_group.get() != SettingsGroup::LocalSecurity>
            <LocalDeviceSettings context />
            <section id="shell-remote-password" class="detail-pane shell-surface">
                <h2>{t("无人值守访问", "Unattended access")}</h2>
                <p class="muted">{t("在已登录、未锁定的桌面上，使用有效密码或已受信的设备重新连接，无需逐次批准。可随时暂停远控或撤销授权。", "An active password or trusted controller can reconnect to this signed-in, unlocked desktop without another prompt. Pause control or revoke access at any time.")}</p>
                <div class="shell-setting-row">
                    <p class="muted">{move || {
                        context.model.with(|model| match model.as_ref().and_then(|view| view.local_device.password) {
                            Some(password) if password.active => format!("{} {}", t("有效期至", "Expires"), local_time(context, password.expires_at_unix_ms)),
                            Some(_) => t("未设置", "Not set").into(),
                            None => t("设备登记后可设置", "Available after device registration").into(),
                        })
                    }}</p>
                    <button type="button" class="secondary" on:click=move |_| password_editor.set(true)
                        disabled=move || context.pending() || context.model.with(|model| model.as_ref().is_none_or(|view| view.local_device.password.is_none()))>
                        {t("管理临时密码", "Manage temporary password")}
                    </button>
                </div>
            </section>
            <section class="detail-pane shell-surface">
                <h2>{t("受信的控制端", "Trusted controllers")}</h2>
                {move || {
                    let rows = context.model.with(|model| match model.as_ref().map(|v| &v.page) {
                        Some(PageView::Settings { trusted, .. }) => trusted.clone(), _ => None,
                    });
                    match rows {
                        None => view! { <p class="muted">{t("暂无信任列表。请确认本机已登记并刷新。", "No list available. Check registration and refresh.")}</p> }.into_any(),
                        Some(rows) if rows.is_empty() => view! { <p class="muted">{t("暂无有效授权。首次连接时可在批准窗口选择信任。", "No active grants. Trust a controller when approving its first connection.")}</p> }.into_any(),
                        Some(rows) => rows.into_iter().map(move |grant| {
                            let id = grant.device.id;
                            view! { <div class="shell-setting-row"><div><strong>{grant.device.name}</strong><p class="muted">{local_time(context, grant.expires_at_unix_ms)}</p></div>
                                <button type="button" class="secondary" disabled=move || context.pending() on:click=move |_| context.submit.run(DesktopAction::RevokeController { id: id.clone(), revision: grant.revision, attempt: next_attempt() })>{t("撤销信任", "Revoke trust")}</button>
                            </div> }
                        }).collect_view().into_any(),
                    }
                }}
            </section>
            <LocalNetworkSettings context />
        </div>

        <div class="settings-group" hidden=move || context.settings_group.get() != SettingsGroup::Account>
            <section id="shell-account" class="detail-pane shell-surface">
                <h2>{t("账号", "Account")}</h2>
                <dl><dt>{t("已登录", "Signed in as")}</dt><dd>{move || context.model.with(|model| model.as_ref().and_then(|view| view.account_name.clone()))}</dd>
                    <dt>{t("服务器", "Server")}</dt><dd>{move || context.model.with(|model| model.as_ref().and_then(|view| view.origin.clone()))}</dd></dl>
                <button class="secondary" type="button" on:click=move |_| context.submit.run(DesktopAction::SignOut)>{t("退出登录", "Sign out")}</button>
            </section>
        </div>

        <div class="settings-group" hidden=move || context.settings_group.get() != SettingsGroup::Devices>
            <section id="shell-logins" class="detail-pane shell-surface">
                <h2>{t("登录设备", "Login devices")}</h2>
                {move || context.model.get().and_then(|view| if let PageView::Settings { state, sessions, can_manage_sessions, .. } = view.page {
                    Some(view! {
                        {load_notice(state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
                        {if state == LoadState::Ready && !can_manage_sessions {
                            view! { <p class="muted">{t("此服务器尚未提供登录设备管理。", "This server doesn't support login device management.")}</p> }.into_any()
                        } else { ().into_any() }}
                        {sessions.into_iter().map(|session| {
                            let label = session.device_name.or(session.client.map(|client| nestlink_web_ui::login_client_label(&client, t))).unwrap_or_else(|| t("其他设备", "Another device").into());
                            let shown = label.clone();
                            view! {
                                <div class="shell-setting-row">
                                    <div><strong>{shown}</strong>
                                        <p class="muted">{session.last_used_unix_ms.map(|at| local_time(context, at))}</p></div>
                                    {if session.current { view! { <span class="tunnel-pill running">{t("此设备", "This device")}</span> }.into_any() }
                                    else if can_manage_sessions { view! {
                                        <button class="secondary" type="button" disabled=move || context.pending()
                                            on:click=move |_| { attempt.set(None); selection.set(Some((session.id.clone(), label.clone()))); }>{t("退出设备", "Sign out device")}</button>
                                    }.into_any() } else { ().into_any() }}
                                </div>
                            }
                        }).collect_view()}
                    })
                } else { None })}
            </section>
        </div>

        <div hidden=move || context.settings_group.get() != SettingsGroup::About>
            <AboutSettings version=env!("CARGO_PKG_VERSION") translate=t />
        </div>
        <Modal open=Signal::derive(move || selection.with(Option::is_some)) label=t("退出设备", "Sign out device") close>
            <h2>{t("退出此设备？", "Sign out this device?")}</h2>
            <p>{move || selection.with(|selection| selection.as_ref().map(|(_, label)| label.clone()))}</p>
            <p class="form-error" role="status">{move || context.problem.get().map(message)}</p>
            <div class="confirmation-actions">
                <button class="secondary" type="button" on:click=move |_| close.run(())>{t("取消", "Cancel")}</button>
                <button type="button" class="danger" disabled=move || context.pending() on:click=move |_| {
                    if let Some((id, _)) = selection.get_untracked() {
                        let token = next_attempt();
                        attempt.set(Some(token));
                        context.submit.run(DesktopAction::RevokeLogin { attempt: token, session_id: id });
                    }
                }>{t("退出设备", "Sign out device")}</button>
            </div>
        </Modal>
    }
}

#[component]
fn LocalPasswordEditor(context: Context, open: RwSignal<bool>) -> impl IntoView {
    let field = NodeRef::<html::Input>::new();
    let days = RwSignal::new(1u8);
    let attempt = RwSignal::new(None::<u32>);
    let showing = RwSignal::new(false);
    let generation_failed = RwSignal::new(false);
    let active = move || {
        context.model.with(|model| {
            model
                .as_ref()
                .and_then(|view| view.local_device.password)
                .is_some_and(|password| password.active)
        })
    };
    let confirming = RwSignal::new(false);
    let reset = move || {
        if let Some(input) = field.get_untracked() {
            input.set_value("");
        }
        showing.set(false);
        generation_failed.set(false);
        confirming.set(false);
        days.set(1);
        attempt.set(None);
        open.set(false);
    };
    let close = UnsyncCallback::new(move |()| {
        if !context.pending() {
            reset();
        }
    });
    Effect::new(move |_| {
        if context.finished(attempt.get()) {
            reset();
        }
    });
    view! {
        <Modal open=open.into() label=t("临时密码", "Temporary password") close>
            <form class="shell-password-editor" on:submit=move |event: leptos::ev::SubmitEvent| {
                event.prevent_default();
                if context.pending() || confirming.get_untracked() { return; }
                let Some(input) = field.get_untracked() else { return };
                let password = Zeroizing::new(input.value());
                if !(12..=1024).contains(&password.len()) { return; }
                let token = next_attempt();
                attempt.set(Some(token));
                input.set_value("");
                showing.set(false);
                context.submit.run(DesktopAction::ConfigureLocalPassword { attempt: token, days: days.get_untracked(), password });
            }>
                <h2>{t("临时密码", "Temporary password")}</h2>
                <p class="muted">{move || if confirming.get() {
                    t("撤销密码会结束通过该密码获得的会话。", "Revoking the password ends the sessions it authorized.")
                } else if active() {
                    t("更换后，旧密码及其会话会立即失效。", "Changing the password invalidates the old password and its sessions.")
                } else {
                    t("使用密码可访问画面、键鼠、剪贴板和声音。", "The password grants screen, keyboard, mouse, clipboard, and audio access.")
                }}</p>
                <fieldset class="form-stack" hidden=move || confirming.get() disabled=move || context.pending() || confirming.get()>
                    <label for="shell-host-password">{t("新密码（至少 12 个字符）", "New password (at least 12 characters)")}</label>
                    <div class="shell-password-input">
                        <input id="shell-host-password" node_ref=field type=move || if showing.get() { "text" } else { "password" }
                            minlength="12" maxlength="256" required autocomplete="new-password" spellcheck="false"
                            on:input=move |_| generation_failed.set(false) />
                        <button class="reference-icon-button" type="button" aria-pressed=move || showing.get().to_string()
                            aria-label=t("显示输入的密码", "Show the entered password") on:click=move |_| showing.update(|shown| *shown = !*shown)>
                            <Glyph icon=Icon::Eye />
                        </button>
                    </div>
                    <div class="host-preference-actions">
                        <button type="button" class="secondary" on:click=move |_| {
                            let Some(input) = field.get_untracked() else { return };
                            match native::new_temporary_password() {
                                Ok(value) => {
                                    let value = Zeroizing::new(value);
                                    input.set_value(&value);
                                    showing.set(false);
                                    generation_failed.set(false);
                                }
                                Err(_) => generation_failed.set(true),
                            }
                        }>{t("生成密码", "Generate password")}</button>
                        <Show when=move || generation_failed.get()>
                            <span role="status">{t("无法生成密码，请手动输入。", "Could not generate a password. Enter one to continue.")}</span>
                        </Show>
                    </div>
                    <label for="shell-password-expiry">{t("有效期", "Expires after")}</label>
                    <select id="shell-password-expiry" prop:value=move || days.get().to_string()
                        on:change=move |event| days.set(if event_target_value(&event) == "7" { 7 } else { 1 })>
                        <option value="1">{t("1 天", "1 day")}</option>
                        <option value="7">{t("7 天", "7 days")}</option>
                    </select>
                </fieldset>
                // The window notice is hidden while a dialog is open, so a failed change shows here.
                <p class="form-error" role="status">{move || attempt.get().and(context.problem.get()).map(message)}</p>
                <div class="confirmation-actions shell-password-actions">
                    <button class="secondary" type="button" disabled=move || context.pending() on:click=move |_| {
                        if confirming.get_untracked() { confirming.set(false); } else { close.run(()); }
                    }>{t("取消", "Cancel")}</button>
                    <Show when=move || !confirming.get()>
                        <button class="primary" type="submit" disabled=move || context.pending()>
                            {move || if active() { t("更换密码", "Change password") } else { t("设置密码", "Set password") }}
                        </button>
                    </Show>
                    <Show when=move || active()>
                        <button class="danger" type="button" disabled=move || context.pending() on:click=move |_| {
                            if !confirming.get_untracked() {
                                confirming.set(true);
                                return;
                            }
                            let token = next_attempt();
                            attempt.set(Some(token));
                            context.submit.run(DesktopAction::RevokeLocalPassword { attempt: token });
                        }>{move || if confirming.get() { t("确认撤销", "Confirm revoke") } else { t("撤销密码", "Revoke password") }}</button>
                    </Show>
                </div>
            </form>
        </Modal>
    }
}

#[component]
fn LocalDeviceSettings(context: Context) -> impl IntoView {
    let device = Memo::new(move |_| {
        context.model.with(|view| {
            view.as_ref()
                .map(|view| view.local_device.clone())
                .unwrap_or_default()
        })
    });
    let name = RwSignal::new(None::<String>);
    let display_name = move || {
        name.get()
            .unwrap_or_else(|| device.with(|device| device.name.clone()))
    };
    view! {
        <section id="shell-local-device" class="detail-pane shell-surface">
            <h2>{t("本机", "This PC")}</h2>
            {move || match device.with(|device| device.state) {
                LocalDeviceState::Registered => view! {
                    <p>{device.with(|device| device.name.clone())} " · " {t("已登记", "Registered")}</p>
                    <div class="shell-setting-row">
                        <div><strong id="share-device-thumbnail-label">{t("设备缩略图", "Device thumbnail")}</strong>
                            <p class="muted">{move || if context.model.with(|v|v.as_ref().is_some_and(|v| v.host_screen.selected!=Some(nestlink_ui_model::ScreenChoice::Standard))) {
                                t("仅常规共享支持设备缩略图。", "Thumbnails are only available with standard sharing.")
                            }else{t(
                                "解锁时每五分钟更新，仅当前账号可见。",
                                "Updates every five minutes while unlocked and is visible to this account."
                            )}}</p>
                        </div>
                        <div class="shell-switch-field">
                            <span class="shell-switch-state" aria-hidden="true">{move || if context.model.with(|view| view.as_ref().is_some_and(|view| view.share_device_thumbnail)) {
                                t("已开启", "On")
                            } else {
                                t("已关闭", "Off")
                            }}</span>
                            <button class="shell-switch" type="button" role="switch" aria-labelledby="share-device-thumbnail-label"
                                aria-checked=move || context.model.with(|view| view.as_ref().is_some_and(|view| view.share_device_thumbnail)).to_string()
                                disabled=move || context.pending() || context.model.with(|v|v.as_ref().is_none_or(|v|!v.share_device_thumbnail && v.host_screen.selected!=Some(nestlink_ui_model::ScreenChoice::Standard)))
                                on:click=move |_| {
                                    let enabled = context.model.with_untracked(|view| view.as_ref().is_some_and(|view| view.share_device_thumbnail));
                                    context.submit.run(DesktopAction::ShareDeviceThumbnail { enabled: !enabled });
                                }></button>
                        </div>
                    </div>
                }.into_any(),
                LocalDeviceState::Revoked => view! {
                    <p>{t("此设备的登记已撤销。", "This device’s registration has been revoked.")}</p>
                }.into_any(),
                LocalDeviceState::Unavailable => view! {
                    <p class="muted">{t("设备状态暂不可用。", "Device status is unavailable.")}</p>
                }.into_any(),
                LocalDeviceState::Unregistered => view! {
                    <form class="form-stack" on:submit=move |event: leptos::ev::SubmitEvent| {
                        event.prevent_default();
                        if !context.pending() {
                            context.submit.run(DesktopAction::RegisterLocalDevice {
                                attempt: next_attempt(),
                                name: display_name(),
                            });
                        }
                    }>
                        <label for="shell-device-name">{t("设备名称", "Device name")}</label>
                        <input id="shell-device-name" required maxlength="128" prop:value=display_name
                            on:input=move |event| name.set(Some(event_target_value(&event))) />
                        <button class="secondary" type="submit" disabled=move || context.pending()>
                            {t("登记这台设备", "Register this device")}
                        </button>
                    </form>
                }.into_any(),
            }}
        </section>
    }
}

#[component]
fn LocalNetworkSettings(context: Context) -> impl IntoView {
    let current = Memo::new(move |_| {
        context
            .model
            .with(|view| match view.as_ref().map(|view| &view.page) {
                Some(PageView::Settings { local_network, .. }) => Some(local_network.clone()),
                _ => None,
            })
    });
    let saved = move || {
        context.model.with(|view| {
            !matches!(
                view.as_ref().map(|view| &view.page),
                Some(PageView::Settings {
                    network_saved: false,
                    ..
                })
            )
        })
    };
    let revision = RwSignal::new(None::<u64>);
    let stun = RwSignal::new(false);
    let prefixes = RwSignal::new(String::new());
    let gateway = RwSignal::new(String::new());
    let attempt = RwSignal::new(None::<u32>);
    let complete = RwSignal::new(false);
    let reset = UnsyncCallback::new(move |()| {
        if let Some(settings) = current.get_untracked() {
            revision.set(Some(settings.revision));
            stun.set(settings.use_deployment_stun);
            prefixes.set(settings.prefixes.join("\n"));
            gateway.set(settings.pcp_gateway.unwrap_or_default());
        }
    });
    Effect::new(move |_| {
        if current.get().is_some()
            && (revision.get_untracked().is_none() || context.finished(attempt.get()))
        {
            complete.set(attempt.get_untracked().is_some());
            attempt.set(None);
            reset.run(());
        }
    });
    let stale = move || {
        current.with(|settings| settings.as_ref().map(|settings| settings.revision))
            != revision.get()
    };
    let changed = move || {
        current.with(|current| {
            current.as_ref().is_some_and(|current| {
                current.use_deployment_stun != stun.get()
                    || current.prefixes.join("\n") != prefixes.get()
                    || current.pcp_gateway.as_deref().unwrap_or("") != gateway.get()
            })
        })
    };
    view! {
        <section id="shell-network" class="detail-pane shell-surface">
            <h2>{t("本机网络", "Local network")}</h2>
            <form class="form-stack shell-network-form" on:submit=move |event: leptos::ev::SubmitEvent| {
                event.prevent_default();
                if (changed() || !saved()) && !stale() && !context.pending() && let Some(revision) = revision.get_untracked() {
                    let token = next_attempt();
                    attempt.set(Some(token));
                    complete.set(false);
                    let settings = LocalNetwork {
                        revision, use_deployment_stun: stun.get_untracked(),
                        pcp_gateway: { let value = gateway.get_untracked().trim().to_owned(); (!value.is_empty()).then_some(value) },
                        prefixes: prefixes.get_untracked().lines().map(str::trim).filter(|line| !line.is_empty()).map(str::to_owned).collect(),
                    };
                    context.submit.run(DesktopAction::SaveLocalNetwork { attempt: token, settings });
                }
            }>
                <label class="checkbox-row"><input id="shell-use-stun" type="checkbox" prop:checked=move || stun.get()
                    on:change=move |event| { stun.set(event_target_checked(&event)); complete.set(false); } />
                    {t("使用已验证服务器提供的 STUN 发现", "Use STUN discovery from the verified server")}</label>
                <label for="shell-pcp-gateway">{t("允许的 PCP 网关（选填）", "Approved PCP gateway (optional)")}</label>
                <input id="shell-pcp-gateway" type="text" maxlength="15" placeholder="192.168.1.1"
                    prop:value=move || gateway.get()
                    on:input=move |event| { gateway.set(event_target_value(&event)); complete.set(false); } />
                <label for="shell-private-prefixes">{t("允许本机访问的私有网段，用于直连和中继（每行一项）", "Private subnets approved for direct and relay connections (one per line)")}</label>
                <textarea id="shell-private-prefixes" rows="3" maxlength="2048" placeholder="192.168.1.0/24"
                    prop:value=move || prefixes.get()
                    on:input=move |event| { prefixes.set(event_target_value(&event)); complete.set(false); }></textarea>
                <Show when=stale>
                    <button class="secondary" type="button" on:click=move |_| reset.run(())>{t("读取当前设置", "Load current settings")}</button>
                </Show>
                <button class="primary" type="submit" disabled=move || stale() || context.pending() || (!changed() && saved())>
                    {t("批准并应用网络设置", "Approve and apply network settings")}</button>
                <p role="status" class="muted">{move || if !saved() {
                    Some(t("设置已生效，尚未确认持久保存。", "Settings are active, but persistence is unconfirmed."))
                } else { complete.get().then(|| t("本机网络设置已保存。", "Local network settings saved.")) }}</p>
            </form>
        </section>
    }
}

#[component]
fn Administration(context: Context) -> impl IntoView {
    let tab = RwSignal::new(0u8);
    view! {
        <nav class="settings-subnav" aria-label=t("管理分类", "Administration sections")>
            {[(0, "用户", "Users"), (1, "网络策略与中继", "Network policy and relays"), (2, "审计", "Audit")].into_iter()
                .map(|(id, zh, en)| view! { <button class="nav-item" class:active=move || tab.get() == id
                    aria-current=move || (tab.get() == id).then_some("page")
                    type="button" on:click=move |_| tab.set(id)>{t(zh, en)}</button> }).collect_view()}
        </nav>
        {move || context.model.get().and_then(|view| if let PageView::Administration {
            deployment_policy, accounts_state, accounts, relays_state, relays, audit_state, audit, more_audit,
        } = view.page {
            let (state, labels, rows) = match tab.get() {
                0 => (accounts_state, [t("账号", "Account"), t("权限", "Role"), t("状态", "Status")],
                    accounts.into_iter().map(|row| [row.name,
                        if row.is_admin { t("管理员", "Administrator") } else { t("成员", "Member") }.into(),
                        if row.disabled { t("已停用", "Disabled") } else { t("正常", "Active") }.into()]).collect::<Vec<_>>()),
                1 => (relays_state, [t("节点", "Node"), t("状态", "Status"), ""],
                    relays.into_iter().map(|row| [row.name,
                        if row.revoked { t("已撤销", "Revoked") } else { t("已登记", "Registered") }.into(), String::new()]).collect::<Vec<_>>()),
                _ => (audit_state, [t("事件", "Event"), t("操作者", "Actor"), t("时间", "Time")],
                    audit.into_iter().map(|row| [row.event, row.actor.unwrap_or_else(|| "—".into()),
                         local_time(context, row.at_unix_ms)]).collect::<Vec<_>>()),
            };
            Some(view! {
                <div class="settings-group">
                {(tab.get() == 1).then(|| deployment_policy.map(|policy| view! { <DeploymentPolicyCard policy /> }))}
                <section class="detail-pane shell-surface">
                    {load_notice(state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
                    {if rows.is_empty() && state == LoadState::Ready {
                        view! { <div class="empty-state"><Glyph icon=Icon::List /><p>{t("暂无记录", "No entries")}</p></div> }.into_any()
                    } else { view! {
                        <AdminTable headings=Signal::derive(move || labels)>
                            {rows.into_iter().map(|row| view! { <tr>
                                {row.into_iter().zip(labels).filter(|(_, heading)| !heading.is_empty())
                                    .map(|(cell, _)| view! { <td>{cell}</td> }).collect_view()}
                            </tr> }).collect_view()}
                        </AdminTable>
                    }.into_any() }}
                    {if tab.get() == 2 && more_audit {
                        view! { <button class="secondary" type="button" disabled=state == LoadState::Loading
                            on:click=move |_| context.submit.run(DesktopAction::EarlierAudit)>{t("较早记录", "Older records")}</button> }.into_any()
                    } else { ().into_any() }}
                </section>
                </div>
            })
        } else { None })}
    }
}

#[component]
fn DeploymentPolicyCard(policy: DeploymentPolicy) -> impl IntoView {
    view! {
        <section class="detail-pane settings-card shell-surface" aria-labelledby="deployment-policy-title">
            <h2 id="deployment-policy-title">{t("服务器网络策略", "Server network policy")}</h2>
            {load_notice(policy.state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
            {policy.settings.map(|settings| view! {
                <SettingsRow title=t("服务器转发", "Server forwarding")>
                    {match settings.forwarding.as_str() {
                        "allow" => t("允许", "Allowed"),
                        "deny" => t("禁止", "Denied"),
                        _ => t("未知", "Unknown"),
                    }}
                </SettingsRow>
                <SettingsRow title=t("连接路径", "Connection path")>
                    {match settings.peer_path.as_str() {
                        "direct_only" => t("仅直连", "Direct only"),
                        "direct_preferred" => t("直连优先，可中继", "Prefer direct, allow relay"),
                        "relay_only" => t("仅中继", "Relay only"),
                        _ => t("未知", "Unknown"),
                    }}
                </SettingsRow>
                <SettingsRow title=t("公网服务入口", "Public service ingress")>
                    {match settings.public_ingress.as_str() {
                        "enabled" => t("启用", "Enabled"),
                        "disabled" => t("关闭", "Disabled"),
                        _ => t("未知", "Unknown"),
                    }}
                </SettingsRow>
            })}
        </section>
    }
}
