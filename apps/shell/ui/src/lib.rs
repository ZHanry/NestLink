mod device_options;
mod host;
mod native;
mod palette;
mod panels;

use leptos::{
    html, leptos_dom::helpers::set_timeout, mount::mount_to_body, prelude::*, task::spawn_local,
};
use native::NativeBackend;
use nestlink_ui_model::{
    DesktopAction, Device, DeviceFilter, LocalDeviceState, Problem, SessionStatus, WindowControl,
    Workspace, WorkspacePage, format_device_code, parse_device_code,
};
use nestlink_web_ui::{
    DeviceCard, Glyph, Icon, SettingsGroup, SignInPage, SignInState, WorkspaceBackend,
};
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
                    on:click=move |_| search_open.set(true)>
                    <Glyph icon=Icon::Search />
                    <span>{move || { language.track(); t("搜索设备、隧道或操作", "Search devices, tunnels or actions") }}</span>
                    <kbd>"Ctrl K"</kbd>
                </button>
            </Show>
            <div class="shell-drag-area" aria-hidden="true" on:pointerdown=move |event| {
                if event.button() == 0 { window_control(WindowControl::Drag); }
            } on:dblclick=move |_| window_control(WindowControl::ToggleMaximize)></div>
            <Show when=move || status() == SessionStatus::SignedIn>
                <span class="shell-connected"><i class="presence-dot online" aria-hidden="true"></i>
                    {move || { language.track(); t("已连接", "Connected") }}
                </span>
            </Show>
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
                    <panels::ShellWorkspace model submit language busy search_request tunnel_query settings_group problem=Signal::derive(problem) />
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

#[component]
fn DeviceHome(
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    language: RwSignal<bool>,
    search_request: RwSignal<Option<String>>,
    password_editor: RwSignal<bool>,
    settings_group: RwSignal<SettingsGroup>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let directory_query = RwSignal::new(String::new());
    let filtering = RwSignal::new(false);
    let directory_filter = RwSignal::new(DeviceFilter::All);
    let selected = RwSignal::new(None::<String>);
    // Esc closes the device panel, unless a dialog above it owns the key.
    let dialogs = use_context::<OpenDialogs>();
    let escape = window_event_listener(leptos::ev::keydown, move |event| {
        if event.key() == "Escape"
            && selected.with_untracked(Option::is_some)
            && dialogs.is_none_or(|OpenDialogs(open)| open.get_untracked() == 0)
        {
            selected.set(None);
        }
    });
    on_cleanup(move || escape.remove());
    let copying = RwSignal::new(false);
    let list = RwSignal::new(false);
    let files = RwSignal::new(false);
    let code_prompt = RwSignal::new(None::<(u32, bool)>);
    let search = NodeRef::<html::Input>::new();
    let directory_search = NodeRef::<html::Input>::new();
    Effect::new(move |_| {
        let request = search_request.get();
        if let Some(id) = request
            && let Some(input) = search.get()
        {
            if let Some(device) = model.with_untracked(|view| {
                view.as_ref()?
                    .devices
                    .iter()
                    .find(|device| device.id == id)
                    .cloned()
            }) {
                query.set(
                    device
                        .connection_code
                        .map(format_device_code)
                        .unwrap_or(device.name),
                );
                selected.set(Some(id));
            }
            let _ = input.focus();
            search_request.set(None);
        }
    });
    Effect::new(move |_| {
        if filtering.get()
            && let Some(input) = directory_search.get()
        {
            let _ = input.focus();
        }
    });
    let devices = Memo::new(move |_| {
        model.with(|value| {
            value
                .as_ref()
                .map(|value| value.devices.clone())
                .unwrap_or_default()
        })
    });
    let found = Memo::new(move |_| {
        let query = directory_query.get().trim().to_lowercase();
        let short_code = parse_device_code(&query);
        let filter = directory_filter.get();
        devices.with(|devices| {
            let mut matching = devices
                .iter()
                .filter(|device| {
                    filter.includes(Some(device.online), device.preferences)
                        && (device.name.to_lowercase().contains(&query)
                            || short_code.is_some_and(|code| device.connection_code == Some(code)))
                })
                .collect::<Vec<_>>();
            if filter == DeviceFilter::Recent {
                matching.sort_by_key(|device| {
                    std::cmp::Reverse(device.preferences.last_connected_unix_ms)
                });
            }
            matching
                .into_iter()
                .map(|device| device.id.clone())
                .collect()
        })
    });
    let local_device = Memo::new(move |_| {
        model.with(|value| {
            value
                .as_ref()
                .map(|value| value.local_device.clone())
                .unwrap_or_default()
        })
    });
    let code = Memo::new(move |_| {
        if local_device.with(|value| value.state != LocalDeviceState::Registered) {
            return None;
        }
        let code = local_device.with(|value| value.connection_code)?;
        devices
            .with(|devices| {
                devices
                    .iter()
                    .all(|device| device.connection_code != Some(code))
            })
            .then(|| format_device_code(code))
    });
    let counts = Memo::new(move |_| {
        devices.with(|rows| (rows.len(), rows.iter().filter(|row| row.online).count()))
    });
    let open_settings = move || {
        settings_group.set(SettingsGroup::LocalSecurity);
        submit.run(DesktopAction::OpenPage {
            page: WorkspacePage::Settings,
        })
    };
    let viewer_ready = move || {
        model.with(|view| {
            view.as_ref()
                .is_some_and(|view| view.viewer_available && view.connection.is_none())
        })
    };
    let connection_ready = move || {
        viewer_ready() && local_device.with(|device| device.state == LocalDeviceState::Registered)
    };
    let destination = Memo::new(move |_| {
        let term = query.get().trim().to_lowercase();
        if term.is_empty() {
            return None;
        }
        devices.with(|rows| {
            if let Some(device) = rows
                .iter()
                .find(|device| device.id.eq_ignore_ascii_case(&term))
            {
                return Some(device.clone());
            }
            let short_code = parse_device_code(&term);
            if let Some(code) = short_code {
                return only_device(
                    rows.iter()
                        .filter(|device| device.connection_code == Some(code)),
                );
            }
            let mut exact = rows
                .iter()
                .filter(|device| device.name.to_lowercase() == term);
            if let Some(device) = exact.next() {
                return exact.next().is_none().then(|| device.clone());
            }
            only_device(
                rows.iter()
                    .filter(|device| device.name.to_lowercase().contains(&term)),
            )
        })
    });
    let connect = move |device: &Device, files: bool| {
        if connection_ready() && device.online && (!files || device.file_access) {
            submit.run(DesktopAction::ConnectDevice {
                options: None,
                device_id: device.id.clone(),
                files,
            });
        }
    };
    let external_code = move || {
        let code = query.with(|text| parse_device_code(text))?;
        let own_code = local_device.with(|local| local.connection_code);
        (Some(code) != own_code).then_some(code)
    };
    let rdp_address = RwSignal::new(String::new());
    let selected_device = move || {
        selected.with(|selected| {
            devices.with(|devices| {
                devices
                    .iter()
                    .find(|device| Some(&device.id) == selected.as_ref())
                    .cloned()
            })
        })
    };
    view! {
                <div class="desktop-workspace">
                    <div class="home-hero">
                        <article class="home-identity shell-identity">
                            <header>
                                <strong>{move || local_device.with(|device| {
                                    if device.name.is_empty() { t("本机", "This PC").into() }
                                    else { format!("{} · {}", t("本机", "This PC"), device.name) }
                                })}</strong>
                                <span class="shell-identity-os">"Windows"</span>
                                <span class="identity-badge"><i class:online=move || local_device.with(|device| device.online && device.state == LocalDeviceState::Registered)></i>
                                    {move || local_device.with(|device| match device.state {
                                        LocalDeviceState::Registered if device.online => t("在线", "Online"),
                                        LocalDeviceState::Registered => t("离线", "Offline"),
                                        LocalDeviceState::Revoked => t("设备已撤销", "Device revoked"),
                                        _ => t("待登记", "Registration needed"),
                                    })}
                                </span>
                            </header>
                            <div class="identity-stats">
                                <div><span>{t("设备识别码", "Device code")}</span>
                                    <div class="shell-identity-code">
                                        <strong>{move || code.get().unwrap_or_else(|| "—".into())}</strong>
                                        <button type="button" class="reference-icon-button" disabled=move || code.with(Option::is_none)
                                            aria-label=t("复制识别码", "Copy device code") title=t("复制识别码", "Copy device code")
                                            on:click=move |_| if let Some(value) = code.get_untracked() {
                                                spawn_local(async move {
                                                    let copied = NativeBackend::copy(value).await.is_ok();
                                                    copying.set(copied);
                                                    if copied {
                                                        set_timeout(move || copying.set(false), Duration::from_secs(2));
                                                    }
                                                });
                                            }>
                                            <Glyph icon=Icon::Copy />
                                        </button>
                                        <span class="shell-copied" aria-hidden="true" class:visible=move || copying.get()>{t("已复制", "Copied")}</span>
                                    </div>
                                </div>
                                <div><span>{t("无人值守密码", "Unattended password")}</span>
                                    <div class="shell-identity-code">
                                        <strong>{move || if local_device.with(|device| device.password.is_some_and(|password| password.active)) {
                                            "••••••"
                                        } else { "—" }}</strong>
                                        <button type="button" class="reference-icon-button"
                                            disabled=move || local_device.with(|device| device.password.is_none())
                                            aria-label=t("管理临时密码", "Manage temporary password")
                                            title=t("管理临时密码", "Manage temporary password")
                                            on:click=move |_| password_editor.set(true)><Glyph icon=Icon::Lock /></button>
                                    </div>
                                </div>
                            </div>
                            <footer>
                                <div class="shell-password-switch-row">
                                    <button type="button" class="shell-password-switch" role="switch" id="shell-remote-switch"
                                        aria-label=t("允许远程控制本机", "Allow remote control of this PC")
                                        aria-checked=move || model.with(|view| view.as_ref().is_some_and(|view| !view.remote_control_paused)).to_string()
                                        disabled=move || local_device.with(|device| device.state != LocalDeviceState::Registered)
                                        on:click=move |_| {
                                            let paused = model.with_untracked(|view| view.as_ref().is_some_and(|view| view.remote_control_paused));
                                            submit.run(DesktopAction::AllowRemoteControl { enabled: paused });
                                        }></button>
                                    // The text toggles the switch too; the switch itself carries the accessible name and state.
                                    <label for="shell-remote-switch" class="shell-remote-label" aria-hidden="true">
                                        <span>{t("允许远程控制本机", "Allow remote control of this PC")}</span>
                                        <Show when=move || model.with(|view| view.as_ref().is_some_and(|view| view.remote_control_paused))>
                                            <small>{t("已暂停，其他设备暂时无法连接", "Paused. Other devices can't connect for now")}</small>
                                        </Show>
                                    </label>
                                </div>
                                <span class="visually-hidden" role="status">{move || if copying.get() { t("已复制识别码", "Device code copied") } else { "" }}</span>
                                <button type="button" on:click=move |_| open_settings()>
                                    {move || if local_device.with(|device| device.state == LocalDeviceState::Unregistered) {
                                        t("登记这台设备", "Register this device")
                                    } else { t("安全设置", "Security settings") }}<Glyph icon=Icon::ChevronRight />
                                </button>
                            </footer>
                        </article>
                        <form class="device-open shell-connect" on:submit=move |event: leptos::ev::SubmitEvent| {
                            event.prevent_default();
                            if let Some(device) = destination.get_untracked() {
                                connect(&device, files.get_untracked());
                            } else if connection_ready() && let Some(code) = external_code() {
                                code_prompt.set(Some((code, files.get_untracked())));
                            }
                        }>
                            <div class="launch-heading"><h2>{t("远程控制设备", "Control a device")}</h2>
                                <button type="button" class="text-button" on:click=move |_| open_settings()><Glyph icon=Icon::Lock />{t("无人值守", "Unattended")}</button>
                            </div>
                            <label class="device-search">
                                <Glyph icon=Icon::Monitor />
                                <span class="visually-hidden">{t("设备名称或识别码", "Device name or code")}</span>
                                <input type="search" node_ref=search placeholder=t("输入设备识别码或名称", "Enter a device code or name")
                                    list="shell-device-suggestions" autocomplete="off"
                                    on:input=move |event| query.set(event_target_value(&event)) prop:value=move || query.get() />
                            </label>
                            <datalist id="shell-device-suggestions">
                                {move || devices.with(|rows| rows.iter()
                                    .filter(|row| row.online && (!files.get() || row.file_access))
                                    .map(|row| view! { <option value=row.name.clone()></option> })
                                    .collect_view())}
                            </datalist>
                            <div class="home-segment" role="group" aria-label=t("会话类型", "Session type")>
                                <button type="button" aria-pressed=move || (!files.get()).to_string()
                                    on:click=move |_| files.set(false)><Glyph icon=Icon::Monitor />{t("远程桌面", "Remote desktop")}</button>
                                <button type="button" aria-pressed=move || files.get().to_string()
                                    on:click=move |_| files.set(true)><Glyph icon=Icon::Folder />{t("文件传输", "File transfer")}</button>
                            </div>
                            <button type="submit" class="primary connect-submit"
                                disabled=move || !connection_ready() || !destination.with(|device| match device.as_ref() {
                                    Some(device) => device.online && (!files.get() || device.file_access),
                                    None => external_code().is_some(),
                                })>
                                {t("连接", "Connect")}<Glyph icon=Icon::Arrow />
                            </button>
                            <p class="muted" aria-live="polite">
                                <Glyph icon=Icon::Shield />
                                {move || {
                                    if local_device.with(|device| device.state == LocalDeviceState::Unregistered) {
                                        t("请先登记这台电脑。", "Register this PC first.")
                                    } else if destination.with(|device| device.as_ref().is_some_and(|device| !device.online)) {
                                        t("所选设备已离线。", "The selected device is offline.")
                                    } else if files.get() && destination.with(|device| device.as_ref().is_some_and(|device| !device.file_access)) {
                                        t("所选设备暂不支持文件传输。", "The selected device does not support file transfer.")
                                    } else {
                                        t("可直接向同账号设备发起连接。连接其他设备需输入临时密码。",
                                            "Connect to devices on this account directly. Other devices require a temporary password.")
                                    }
                                }}
                            </p>
                        </form>
                    </div>
                    <details class="os-handoff">
                        <summary>{t("目标已锁屏？使用 Windows 远程桌面", "Locked PC? Use Windows Remote Desktop")}</summary>
                        <p>{t("仅限已启用远程桌面且你有登录权限的电脑。通过可达的私网地址交给 Windows 验证账号；不是 NestLink 画面共享，可能断开本地桌面。", "For PCs configured for Remote Desktop that you are allowed to sign in to. Windows authenticates you over the private network. This is not screen sharing and can disconnect the local desktop.")}</p>
                        <form on:submit=move |ev: leptos::ev::SubmitEvent| {
                            ev.prevent_default(); submit.run(DesktopAction::OpenWindowsDesktop { address: rdp_address.get_untracked() });
                        }>
                            <input required aria-label=t("目标私网 IPv4", "Private IPv4") placeholder="192.168.1.20" prop:value=move || rdp_address.get() on:input=move |ev| rdp_address.set(event_target_value(&ev)) />
                            <button type="submit" class="secondary" disabled={move || !rdp_address.get().trim().parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private())}>{t("在 Windows 中连接", "Connect in Windows")}</button>
                        </form>
                    </details>
                    <section class="desktop-directory">
                        <header class="directory-head">
                            <h2>{t("我的设备", "My devices")}</h2>
                            <span class="directory-count">{move || counts.get().0}</span>
                            <div class="host-filters" role="group" aria-label=t("设备筛选", "Device filters")>
                                {[(DeviceFilter::All, "全部", "All"),
                                    (DeviceFilter::Online, "在线", "Online"),
                                    (DeviceFilter::Offline, "离线", "Offline"),
                                    (DeviceFilter::Pinned, "已置顶", "Pinned"),
                                    (DeviceFilter::Recent, "最近连接", "Recent")].into_iter()
                                    .map(|(value, zh, en)| view! {
                                        <button type="button" aria-pressed=move || (directory_filter.get() == value).to_string()
                                            on:click=move |_| directory_filter.set(value)>
                                            {move || {
                                                let (total, connected) = counts.get();
                                                match value {
                                                    DeviceFilter::Online => format!("{} {connected}", t(zh, en)),
                                                    DeviceFilter::Offline => format!("{} {}", t(zh, en), total - connected),
                                                    _ => t(zh, en).into(),
                                                }
                                            }}
                                        </button>
                                    }).collect_view()}
                            </div>
                            <div class="directory-controls">
                                <button type="button" class="reference-icon-button"
                                    aria-expanded=move || filtering.get().to_string() aria-controls="shell-directory-search"
                                    aria-label=t("搜索设备", "Search devices") title=t("搜索设备", "Search devices")
                                    on:click=move |_| {
                                        filtering.update(|value| *value = !*value);
                                        if !filtering.get_untracked() { directory_query.set(String::new()); }
                                    }><Glyph icon=Icon::Search /></button>
                                <div class="home-segment" role="group" aria-label=t("显示方式", "View layout")>
                                    <button type="button" aria-pressed=move || (!list.get()).to_string()
                                        aria-label=t("卡片", "Cards") on:click=move |_| list.set(false)><Glyph icon=Icon::Grid /></button>
                                    <button type="button" aria-pressed=move || list.get().to_string()
                                        aria-label=t("列表", "List") on:click=move |_| list.set(true)><Glyph icon=Icon::List /></button>
                                </div>
                            </div>
                            <Show when=move || filtering.get()>
                                <input id="shell-directory-search" node_ref=directory_search type="search"
                                    aria-label=t("筛选设备", "Filter devices") placeholder=t("筛选设备名称或识别码", "Filter by device name or code")
                                    prop:value=move || directory_query.get() on:input=move |event| directory_query.set(event_target_value(&event))
                                    on:keydown=move |event| if event.key() == "Escape" {
                                        filtering.set(false);
                                        directory_query.set(String::new());
                                    } />
                            </Show>
                        </header>
                        <div class="host-grid" class:list-mode=move || list.get()>
                            <Show when=move || found.with(Vec::is_empty)>
                                <div class="empty-state"><Glyph icon=Icon::Monitor /><h3>{move || {
                                    if model.with(|value| value.as_ref().is_some_and(|value| value.reading_devices)) {
                                        t("正在读取设备", "Loading devices")
                                    } else if devices.with(Vec::is_empty) {
                                        t("还没有远程设备", "No remote devices yet")
                                    } else { t("没有匹配的设备", "No matching devices") }
                                }}</h3>
                                <Show when=move || devices.with(|devices| !devices.is_empty())>
                                    <p>{t("换个名称或识别码试试，或切换上方的筛选。", "Try another name or device code, or change the filter above.")}</p>
                                </Show></div>
                            </Show>
                            <For each=move || found.get() key=String::clone children=move |id| {
                                let key = StoredValue::new(id.clone());
                                let card = Memo::new(move |_| devices.with(|devices| devices.iter().find(|device| key.with_value(|id| id == &device.id)).cloned()));
                                let image_key = Memo::new(move |_| {
                                    let generation = model.with(|view| view.as_ref().map(|view| view.generation))?;
                                    let timestamp = card.with(|card| card.as_ref()?.thumbnail_unix_ms)?;
                                    Some((generation, timestamp))
                                });
                                let thumbnail = LocalResource::new(move || {
                                    let image_key = image_key.get();
                                    let id = key.get_value();
                                    async move {
                                        let (generation, timestamp) = image_key?;
                                        let jpeg = NativeBackend::device_thumbnail(generation, id, timestamp).await?;
                                        Some((generation, timestamp, jpeg))
                                    }
                                });
                                view! {
                                    <DeviceCard
                                        row_id=format!("host-row-{id}")
                                        palette=id.bytes().map(usize::from).sum()
                                        thumbnail=Signal::derive_local(move || thumbnail.get().flatten().and_then(|(generation, timestamp, jpeg)| {
                                            (image_key.get() == Some((generation, timestamp))).then_some(jpeg)
                                        }))
                                        name=Signal::derive(move || card.with(|card| card.as_ref().map(|card| card.name.clone()).unwrap_or_default()))
                                        status=Signal::derive(move || {
                                            language.track();
                                            card.with(|card| card.as_ref().map(device_status).unwrap_or_default())
                                        })
                                        online=Signal::derive(move || card.with(|card| card.as_ref().is_some_and(|device| device.online)))
                                        pinned=Signal::derive(move || card.with(|card| card.as_ref().is_some_and(|device| device.preferences.pinned)))
                                        selected=Signal::derive(move || selected.with(|selected| key.with_value(|id| selected.as_ref() == Some(id))))
                                        can_connect=Signal::derive(move || connection_ready() && card.with(|card| card.as_ref().is_some_and(|device| device.online)))
                                        can_transfer=Signal::derive(move || card.with(|card| card.as_ref().is_some_and(|device| device.file_access)))
                                        translate=t details=Callback::new(move |()| selected.set(Some(key.get_value())))
                                        connect=Callback::new(move |files| if let Some(device) = card.get_untracked() { connect(&device, files); }) />
                                }
                            } />
                            <button type="button" class="add-host" on:click=move |_| submit.run(DesktopAction::OpenDownloads)>
                                <span><Glyph icon=Icon::Plus /></span>
                                <strong>{t("添加设备", "Add device")}</strong>
                                <small>{t("在另一台电脑安装 NestLink", "Install NestLink on another computer")}<br/>
                                    {t("并登录同一账号", "and sign in to the same account")}</small>
                            </button>
                        </div>
                    </section>
                    <section class="desktop-detail detail-pane" id="device-detail" hidden=move || selected_device().is_none()
                        aria-label=t("设备详情", "Device details")>
                        <For each=move || {
                            let generation = model.with(|view| view.as_ref().map(|view| view.generation));
                            selected_device().zip(generation).map(|(device, generation)| (generation, device.id))
                        } key=Clone::clone
                            children=move |(_, id)| view! {
                                <device_options::DeviceDetail id model selected submit
                                    connection_ready=Signal::derive(connection_ready)
                                    />
                            } />
                    </section>
                </div>
                <panels::DeviceCodePrompt selection=code_prompt submit />
    }
}

fn only_device<'a>(mut matches: impl Iterator<Item = &'a Device>) -> Option<Device> {
    let device = matches.next()?;
    matches.next().is_none().then(|| device.clone())
}

fn device_status(device: &Device) -> String {
    let status = if device.online {
        t("在线", "Online")
    } else {
        t("离线", "Offline")
    };
    if !device.online
        && let Some(last_seen) = device.last_seen_unix_ms
    {
        let minutes = ((native::now() as u64).saturating_sub(last_seen)) / 60_000;
        let seen = match minutes {
            0 => t("刚刚在线", "Seen just now").into(),
            1..60 => format!("{minutes} {}", t("分钟前在线", "min ago")),
            60..1440 => format!("{} {}", minutes / 60, t("小时前在线", "h ago")),
            _ => format!("{} {}", minutes / 1440, t("天前在线", "d ago")),
        };
        return seen;
    }
    let platform = match device.platform.as_str() {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        platform => platform,
    };
    format!("{status} · {platform}")
}
