mod device_home;
mod device_options;
mod host;
mod native;
mod palette;
mod panels;

use leptos::{
    leptos_dom::helpers::set_timeout, mount::mount_to_body, prelude::*, task::spawn_local,
};
use native::NativeBackend;
use nestlink_ui_model::{DesktopAction, Problem, SessionStatus, WindowControl, Workspace};
use nestlink_web_ui::{Glyph, Icon, SettingsGroup, SignInPage, SignInState, WorkspaceBackend};
use std::{cell::Cell, rc::Rc, time::Duration};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

thread_local! { static ENGLISH: Cell<bool> = const { Cell::new(false) }; }

/// How many task dialogs are open. A dialog shows its own errors inline, so
/// the window-level notice stays hidden instead of repeating them behind it.
#[derive(Clone, Copy)]
struct OpenDialogs(RwSignal<u32>);

/// How long the notice for a failed action stays up on its own.
const ACTION_NOTICE: Duration = Duration::from_secs(6);

fn t(chinese: &'static str, english: &'static str) -> &'static str {
    if ENGLISH.get() { english } else { chinese }
}

fn set_language(language: RwSignal<bool>, english: bool) {
    ENGLISH.set(english);
    language.set(english);
}

fn message(problem: Problem) -> &'static str {
    match problem {
        Problem::DaemonUnavailable => t(
            "无法连接本机服务。",
            "Can't reach the local NestLink service.",
        ),
        Problem::ServerNotVerified => t(
            "无法验证服务器，请检查地址后重试。",
            "The server could not be verified. Check the address and try again.",
        ),
        Problem::InvalidOrigin => t(
            "请输入完整的 HTTPS 服务器地址。",
            "Enter a complete HTTPS server address.",
        ),
        Problem::PleaseSignIn => t("请先登录。", "Sign in first."),
        Problem::SignInRejected => t(
            "登录未成功，请检查账号或密码。",
            "Sign-in failed. Check your account and password.",
        ),
        Problem::Busy => t(
            "上一项操作仍在进行。",
            "The previous action is still in progress.",
        ),
        Problem::StaleView => t(
            "账号状态已更新，请重试。",
            "The account state changed. Try again.",
        ),
        Problem::LocalPreferencesUnavailable => t(
            "无法保存登录偏好。",
            "Couldn't save your sign-in preference.",
        ),
        Problem::DevicesUnavailable => t("无法读取设备列表。", "Couldn't load your devices."),
        Problem::InvalidTunnel => t(
            "请检查运行设备、入口和访问范围。",
            "Check the host, ingress, and access settings.",
        ),
        Problem::InvalidTunnelTarget => t(
            "请输入有效的内网 IP 地址和端口，并检查本地协议。",
            "Enter a valid local IP address and port, and check the local protocol.",
        ),
        Problem::InvalidTunnelCertificate => t(
            "请选择有效的本机 CA 证书。",
            "Choose a valid local CA certificate.",
        ),
        Problem::TunnelReviewExpired => t(
            "批准内容已更新或过期，请重新审阅。",
            "The review changed or expired. Review the target again.",
        ),
        Problem::InvalidNetwork => t(
            "请输入规范的私有网段或网关。",
            "Enter canonical private subnets and a valid private gateway.",
        ),
        Problem::InvalidDeviceName => t("请输入有效的设备名称。", "Enter a valid device name."),
        Problem::RegisterDeviceFirst => t(
            "请先在设置中登记这台电脑。",
            "Register this PC in Settings first.",
        ),
        Problem::DeviceUnavailable => {
            t("所选设备暂不可用。", "The selected device is unavailable.")
        }
        Problem::ViewerUnavailable => t("无法打开远控视窗。", "The remote viewer is unavailable."),
        Problem::ConnectionPasswordRejected => t(
            "密码未获接受。请确认密码仍然有效后重试。",
            "The password was rejected. Check that it is still valid and try again.",
        ),
        Problem::AccessDenied => t(
            "此账号没有操作权限。",
            "This account does not have access to that action.",
        ),
        Problem::OperationFailed => t(
            "操作未完成，请重试。",
            "The action couldn't be completed. Try again.",
        ),
    }
}

#[wasm_bindgen(start)]
pub fn start() {
    match native::host_window() {
        1 => mount_to_body(|| view! { <host::HostWindow session=false /> }),
        2 => mount_to_body(|| view! { <host::HostWindow session=true /> }),
        _ => mount_to_body(|| view! { <App /> }),
    }
}

#[component]
fn App() -> impl IntoView {
    let model = RwSignal::new(None::<Workspace>);
    let active_page = panels::active_page(model);
    let transport_error = RwSignal::new(None::<Problem>);
    let busy = RwSignal::new(false);
    let changing_server = RwSignal::new(false);
    let address = RwSignal::new(String::new());
    let language = RwSignal::new(false);
    let search_request = RwSignal::new(None::<String>);
    let tunnel_query = RwSignal::new(String::new());
    let search_open = RwSignal::new(false);
    let settings_group = RwSignal::new(SettingsGroup::General);
    let dialogs = RwSignal::new(0u32);
    provide_context(OpenDialogs(dialogs));
    let sequence = Rc::new(Cell::new(0u64));
    let refresh = UnsyncCallback::new(move |()| {
        let current = sequence.get() + 1;
        sequence.set(current);
        let sequence = sequence.clone();
        spawn_local(async move {
            let result = NativeBackend.snapshot().await;
            if sequence.get() != current {
                return;
            }
            match result {
                Ok(value) => model.set(Some(value)),
                Err(error) => {
                    transport_error.set(Some(error));
                    model.set(None);
                }
            }
        });
    });
    spawn_local(async move {
        if let Err(problem) = NativeBackend::observe(move |_| refresh.run(())).await {
            transport_error.set(Some(problem));
        }
        refresh.run(());
    });
    let submit = UnsyncCallback::new(move |action: DesktopAction| {
        let Some(generation) =
            model.with_untracked(|value| value.as_ref().map(|view| view.generation))
        else {
            return;
        };
        if busy.get_untracked() && !matches!(&action, DesktopAction::SignOut) {
            return;
        }
        busy.set(true);
        transport_error.set(None);
        spawn_local(async move {
            if let Err(problem) = NativeBackend.submit(generation, action).await {
                transport_error.set(Some(problem));
            }
            busy.set(false);
            refresh.run(());
        });
    });
    let session_status = Memo::new(move |_| {
        model.with(|value| {
            value
                .as_ref()
                .map(|value| value.status)
                .unwrap_or(SessionStatus::Connecting)
        })
    });
    let status = move || session_status.get();
    let problem = move || {
        transport_error
            .get()
            .or_else(|| model.with(|value| value.as_ref().and_then(|value| value.problem)))
    };
    // A dismissed notice stays hidden until that problem clears or changes.
    let dismissed = RwSignal::new(None::<Problem>);
    let notice = Memo::new(move |_| problem().filter(|current| dismissed.get() != Some(*current)));
    let notice_round = Rc::new(Cell::new(0u64));
    Effect::new(move |_| match problem() {
        None => dismissed.set(None),
        Some(current) if transport_error.get().is_some() => {
            // A failed action fades on its own; account and service problems
            // stay until they are resolved or dismissed.
            let round = notice_round.get().wrapping_add(1);
            notice_round.set(round);
            let notice_round = notice_round.clone();
            set_timeout(
                move || {
                    if notice_round.get() == round
                        && transport_error.get_untracked() == Some(current)
                    {
                        dismissed.set(Some(current));
                    }
                },
                ACTION_NOTICE,
            );
        }
        Some(_) => {}
    });
    let dismiss_notice = move |_| {
        if transport_error.get_untracked().is_some() {
            transport_error.set(None);
        } else {
            dismissed.set(notice.get_untracked());
        }
    };
    let sign_in = SignInState {
        username: RwSignal::new(String::new()),
        password: RwSignal::new(String::new()),
        remember: RwSignal::new(false),
        busy: RwSignal::new(false),
        server_ready: RwSignal::new(false),
        origin: Signal::derive(move || {
            model.with(|value| {
                value
                    .as_ref()
                    .and_then(|value| value.origin.clone())
                    .unwrap_or_default()
            })
        }),
    };
    Effect::new(move |_| {
        let status = status();
        sign_in
            .busy
            .set(busy.get() || status == SessionStatus::SigningIn);
        sign_in.server_ready.set(matches!(
            status,
            SessionStatus::SignInRequired | SessionStatus::SigningIn
        ));
        if status == SessionStatus::VerifyingServer {
            changing_server.set(false);
        }
        if status == SessionStatus::SignedIn {
            sign_in.username.set(String::new());
            sign_in.password.update(|password| {
                let _ = Zeroizing::new(std::mem::take(password));
            });
        } else {
            search_open.set(false);
            search_request.set(None);
            tunnel_query.set(String::new());
            settings_group.set(SettingsGroup::General);
        }
    });
    let submit_sign_in = UnsyncCallback::new(move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !sign_in.busy.get_untracked() && sign_in.server_ready.get_untracked() {
            let mut password = String::new();
            sign_in
                .password
                .update(|value| password = std::mem::take(value));
            submit.run(DesktopAction::SignIn {
                username: sign_in.username.get_untracked(),
                password: Zeroizing::new(password),
                remember: sign_in.remember.get_untracked(),
            });
        }
    });
    let edit_server = UnsyncCallback::new(move |()| {
        address.set(sign_in.origin.get_untracked());
        transport_error.set(None);
        sign_in.password.update(|password| {
            let _ = Zeroizing::new(std::mem::take(password));
        });
        changing_server.set(true);
    });
    let language_button = move |english| set_language(language, english);
    let account = move || {
        model.with(|value| {
            value
                .as_ref()
                .and_then(|value| value.account_name.clone())
                .unwrap_or_default()
        })
    };
    let keyboard = window_event_listener(leptos::ev::keydown, move |event| {
        if (event.ctrl_key() || event.meta_key())
            && !event.alt_key()
            && !event.is_composing()
            && event.key().eq_ignore_ascii_case("k")
            && session_status.get_untracked() == SessionStatus::SignedIn
        {
            event.prevent_default();
            search_open.update(|open| *open = !*open);
        }
    });
    on_cleanup(move || keyboard.remove());
    let window_control = move |control| {
        spawn_local(async move {
            if let Err(problem) = NativeBackend::control(control).await
                && control != WindowControl::Drag
            {
                transport_error.set(Some(problem));
            }
        });
    };
    view! {
        <header class="shell-topbar">
            <span class="brand" on:pointerdown=move |event| {
                if event.button() == 0 { window_control(WindowControl::Drag); }
            }><img src="icon.svg" class="brand-mark" alt="" />"NestLink"</span>
            <Show when=move || status() == SessionStatus::SignedIn>
                <button type="button" class="shell-search" aria-keyshortcuts="Control+k"
                    title=move || { language.track(); t("搜索设备、隧道或操作 (Ctrl+K)", "Search devices, tunnels or actions (Ctrl+K)") }
                    aria-label=move || { language.track(); t("搜索设备、隧道或操作", "Search devices, tunnels or actions") }
                    on:click=move |_| search_open.set(true)>
                    <Glyph icon=Icon::Search />
                </button>
            </Show>
            <div class="shell-drag-area" aria-hidden="true" on:pointerdown=move |event| {
                if event.button() == 0 { window_control(WindowControl::Drag); }
            } on:dblclick=move |_| window_control(WindowControl::ToggleMaximize)></div>
            <Show when=move || status() != SessionStatus::SignedIn>
                <div class="language-selector">
                    <button type="button" class="text-button" lang="zh-CN" aria-pressed=move || (!language.get()).to_string()
                        on:click=move |_| language_button(false)>"简体中文"</button>
                    <button type="button" class="text-button" lang="en" aria-pressed=move || language.get().to_string()
                        on:click=move |_| language_button(true)>"English"</button>
                </div>
            </Show>
            <Show when=move || status() == SessionStatus::SignedIn>
                <details class="account-menu">
                    <summary>
                        <span class="account-avatar" aria-hidden="true">{move || account().chars().next().unwrap_or('N').to_uppercase().to_string()}</span>
                        <span>{account}</span><Glyph icon=Icon::Chevron />
                    </summary>
                    <div><button type="button" class="text-button" on:click=move |_| submit.run(DesktopAction::SignOut)>
                        {move || { language.track(); t("退出登录", "Sign out") }}
                    </button></div>
                </details>
            </Show>
            <div class="shell-window-controls" role="group"
                aria-label=move || { language.track(); t("窗口控制", "Window controls") }>
                {[
                    (WindowControl::Minimize, Icon::Minus, "最小化", "Minimize"),
                    (WindowControl::ToggleMaximize, Icon::Square, "最大化或还原", "Maximize or restore"),
                    (WindowControl::Close, Icon::Close, "关闭", "Close"),
                ].into_iter().map(|(control, icon, zh, en)| view! {
                    <button type="button" class:close=control == WindowControl::Close
                        aria-label=move || { language.track(); t(zh, en) }
                        title=move || { language.track(); t(zh, en) }
                        on:click=move |_| window_control(control)><Glyph icon /></button>
                }).collect_view()}
            </div>
        </header>
        {move || {
            language.track();
            match status() {
                SessionStatus::SignedIn => view! {
                    <panels::MainNavigation current=active_page model submit />
                    <panels::ShellWorkspace current=active_page model submit language busy search_request tunnel_query settings_group problem=Signal::derive(problem) />
                    <palette::CommandPalette model submit open=search_open search_request tunnel_query />
                }.into_any(),
                SessionStatus::SignInRequired | SessionStatus::SigningIn if !changing_server.get() => view! {
                    <SignInPage state=sign_in translate=t submit=submit_sign_in retry=edit_server desktop=true>
                        <button type="button" class="text-button" disabled=move || sign_in.busy.get()
                            on:click=move |_| edit_server.run(())>{t("更换服务器", "Change server")}</button>
                    </SignInPage>
                }.into_any(),
                SessionStatus::ChooseServer | SessionStatus::VerifyingServer | SessionStatus::SignInRequired => view! {
                    <main class="shell-entry">
                        <section class="detail-pane">
                            <h1>{t("连接服务器", "Connect to your server")}</h1>
                            <p>{t("输入你部署的 NestLink 服务器地址，之后即可用账号登录。", "Enter the address of your NestLink server, then sign in with your account.")}</p>
                            <form class="form-stack" on:submit=move |event: leptos::ev::SubmitEvent| {
                                event.prevent_default();
                                submit.run(DesktopAction::ChooseServer { origin: address.get_untracked() });
                            }>
                                <label for="shell-server">{t("服务器地址", "Server address")}</label>
                                <input id="shell-server" type="url" required maxlength="2048" placeholder="https://nestlink.example"
                                    prop:value=move || address.get() on:input=move |event| address.set(event_target_value(&event)) />
                                <button type="submit" class="primary" disabled=move || busy.get() || status() == SessionStatus::VerifyingServer>
                                    {move || if status() == SessionStatus::VerifyingServer { t("正在验证服务器…", "Verifying the server…") } else { t("连接", "Connect") }}
                                </button>
                            </form>
                        </section>
                    </main>
                }.into_any(),
                _ => {
                    // Starting normally needs no action; offer a retry only
                    // once the local service is known to be unreachable.
                    let stuck = move || status() == SessionStatus::Unavailable || (model.with(Option::is_none) && transport_error.get().is_some());
                    view! {
                        <main class="shell-entry">
                            <section class="detail-pane">
                                <div class="shell-entry-status">
                                    <Show when=move || !stuck()><span class="shell-spinner" aria-hidden="true"></span></Show>
                                    <div>
                                        <h1>{move || if stuck() { t("本机服务已断开", "Local service disconnected") }
                                            else { t("正在启动 NestLink", "Starting NestLink") }}</h1>
                                        <p role="status">{move || if stuck() {
                                            t("NestLink 后台服务没有响应。它通常会自动恢复，也可以立即重试。", "The NestLink background service isn't responding. It usually recovers on its own, or you can retry now.")
                                        } else { t("正在连接本机服务…", "Connecting to the local service…") }}</p>
                                    </div>
                                </div>
                                <Show when=stuck>
                                    <button type="button" class="primary shell-entry-retry" on:click=move |_| {
                                        if model.with_untracked(Option::is_some) { submit.run(DesktopAction::Reconnect); }
                                        else { refresh.run(()); }
                                    }>{t("重试", "Retry")}</button>
                                </Show>
                            </section>
                        </main>
                    }.into_any()
                }
            }
        }}
        <Show when=move || notice.get().is_some() && dialogs.get() == 0>
            <aside class="shell-feedback" role="alert">
                <Glyph icon=Icon::Alert />
                <p>{move || { language.track(); notice.get().map(message).unwrap_or_default() }}</p>
                <button type="button" class="shell-feedback-close" on:click=dismiss_notice
                    aria-label=move || { language.track(); t("关闭提示", "Dismiss") }
                    title=move || { language.track(); t("关闭提示", "Dismiss") }><Glyph icon=Icon::Close /></button>
            </aside>
        </Show>
    }
}
