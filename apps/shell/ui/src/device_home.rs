//! Keep both directions of a desktop connection visible while browsing saved PCs.
use crate::{device_options, native, native::NativeBackend, panels, t};
use leptos::{html, leptos_dom::helpers::set_timeout, prelude::*, task::spawn_local};
use nestlink_ui_model::{
    DesktopAction, Device, DeviceFilter, LocalDeviceState, Workspace, WorkspacePage,
    format_device_code, parse_device_code,
};
use nestlink_web_ui::{DeviceMatch, Glyph, Icon, SettingsGroup, jpeg_data_url, resolve_device};
use std::time::Duration;

#[component]
pub(super) fn DeviceHome(
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    problem: Signal<Option<nestlink_ui_model::Problem>>,
    language: RwSignal<bool>,
    search_request: RwSignal<Option<String>>,
    password_editor: RwSignal<bool>,
    settings_group: RwSignal<SettingsGroup>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let directory_query = RwSignal::new(String::new());
    let directory_filter = RwSignal::new(DeviceFilter::All);
    let selected = RwSignal::new(None::<String>);
    let rdp_open = RwSignal::new(false);
    let rdp_full = RwSignal::new(false);
    let files = RwSignal::new(false);
    let directory_search = NodeRef::<html::Input>::new();
    // A palette result must not replace an in-progress quick connection.
    Effect::new(move |_| {
        if let Some(id) = search_request.get() {
            if model.with_untracked(|view| {
                view.as_ref()
                    .is_some_and(|view| view.devices.iter().any(|device| device.id == id))
            }) {
                directory_query.set(String::new());
                directory_filter.set(DeviceFilter::All);
                selected.set(Some(id));
            }
            search_request.set(None);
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
            } else {
                matching.sort_by_key(|device| (!device.preferences.pinned, !device.online));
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
    let counts = Memo::new(move |_| {
        devices.with(|rows| (rows.len(), rows.iter().filter(|row| row.online).count()))
    });
    let viewer_ready = move || {
        model.with(|view| {
            view.as_ref()
                .is_some_and(|view| view.viewer_available && view.connection.is_none())
        })
    };
    let connection_ready = move || {
        viewer_ready() && local_device.with(|device| device.state == LocalDeviceState::Registered)
    };
    let lookup = Memo::new(move |_| {
        let own_code = local_device.with(|local| local.connection_code);
        devices.with(|rows| {
            resolve_device(
                &query.get(),
                own_code,
                rows.iter().map(|row| {
                    (
                        row.id.as_str(),
                        row.name.as_str(),
                        row.connection_code,
                        true,
                    )
                }),
            )
        })
    });
    let destination = Memo::new(move |_| match lookup.get() {
        DeviceMatch::Directory(index) => devices.with(|rows| rows.get(index).cloned()),
        _ => None,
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
    // A missing name and an external code both have no directory row. Track the
    // match itself so changing between them always updates the submit button.
    let quick_target = Memo::new(move |_| {
        if !connection_ready() {
            return None;
        }
        let target = lookup.get();
        match target {
            DeviceMatch::External(_) => Some(target),
            DeviceMatch::Directory(_) => {
                let device = destination.get()?;
                (device.online && (!files.get() || device.file_access)).then_some(target)
            }
            _ => None,
        }
    });
    let rdp_address = RwSignal::new(String::new());
    let selected_device = Memo::new(move |_| {
        selected.with(|selected| {
            devices.with(|devices| {
                devices
                    .iter()
                    .find(|device| Some(&device.id) == selected.as_ref())
                    .cloned()
            })
        })
    });
    view! {
        <div class="remote-desk">
            <LocalAccess model local_device devices password_editor settings_group submit problem />
                    <form class="quick-connect" on:submit=move |event: leptos::ev::SubmitEvent| {
                        event.prevent_default();
                        match quick_target.get_untracked() {
                            Some(DeviceMatch::Directory(_)) => {
                                if let Some(device) = destination.get_untracked() {
                                    connect(&device, files.get_untracked());
                                }
                            }
                            Some(DeviceMatch::External(code)) => submit.run(DesktopAction::ConnectDeviceCode { code, files: files.get_untracked() }),
                            _ => {}
                        }
                    }>
                        <header class="task-caption"><h2>{t("控制远程设备", "Control another device")}</h2>
                            <button type="button" class="text-button rdp-button" aria-haspopup="dialog" on:click=move |_| rdp_open.set(true)>
                                <Glyph icon=Icon::Lock />{t("Windows 远程桌面", "Windows Remote Desktop")}
                            </button>
                        </header>
                        <div class="connect-field">
                            <label>
                                <span class="visually-hidden">{t("设备名称或识别码", "Device name or code")}</span>
                                <input type="search" aria-describedby="connection-hint" placeholder=t("输入对方的 9 位识别码或设备名", "Enter a 9-digit code or device name")
                                    autocomplete="off"
                                    on:input=move |event| query.set(event_target_value(&event)) prop:value=move || query.get() />
                            </label>
                            <button type="submit" class="primary connect-submit"
                                disabled=move || quick_target.with(Option::is_none)>
                                {t("连接", "Connect")}<Glyph icon=Icon::Arrow />
                            </button>
                        </div>
                        <div class="session-modes" role="group" aria-label=t("会话类型", "Session type")>
                            <button type="button" aria-pressed=move || (!files.get()).to_string()
                                on:click=move |_| files.set(false)><Glyph icon=Icon::Monitor />{t("远程桌面", "Remote desktop")}</button>
                            <button type="button" aria-pressed=move || files.get().to_string()
                                on:click=move |_| files.set(true)><Glyph icon=Icon::Folder />{t("文件传输", "File transfer")}</button>
                        </div>
                        <p class="muted" id="connection-hint" aria-live="polite">
                            {move || if local_device.with(|device| device.state != LocalDeviceState::Registered) {
                                t("请先在本机安全设置中登记这台电脑。", "Register this PC in local security settings first.").to_owned()
                            } else if !viewer_ready() {
                                t("远控窗口不可用或已有会话。", "Viewer unavailable or another session is active.").to_owned()
                            } else if let Some(device) = destination.get() {
                                let action = if !device.online { t("离线，请先在该电脑登录", "Offline. Sign in on that PC first.") }
                                else if files.get() && !device.file_access { t("请切换为远程桌面", "Switch to Remote desktop.") }
                                else { t("在线，点击连接发起请求", "Online. Connect to request access.") };
                                format!("{} · {}", device.name, action)
                            } else if lookup.get() == DeviceMatch::Empty {
                                if files.get() {
                                    t("仅传输文件，不会打开远程桌面", "Transfer files without opening the remote desktop.")
                                } else if devices.with(Vec::is_empty) {
                                    t("输入对方的 9 位识别码即可请求连接。", "Enter the other computer’s 9-digit code to request access.")
                                } else {
                                    ""
                                }.to_owned()
                            } else { nestlink_web_ui::lookup_hint(lookup.get(), t).to_owned() }}
                        </p>
                        <Show when=move || lookup.get() == DeviceMatch::Ambiguous>
                            <button type="button" class="text-button matching-devices" on:click=move |_| {
                                directory_query.set(query.get_untracked().trim().to_owned());
                                directory_filter.set(DeviceFilter::All);
                                if let Some(input) = directory_search.get_untracked() {
                                    let _ = input.focus();
                                }
                            }>{move || t("在列表中查看匹配设备", "Show matches in the directory")}</button>
                        </Show>
                    </form>
            <section class="address-book" aria-label=t("我的设备", "My devices")>
                <header class="book-heading">
                    <h2>{t("我的设备", "My devices")}</h2>
                    <span class="book-count">{move || { let (total, online) = counts.get(); format!("{online}/{total} {}", t("在线", "online")) }}</span>
                    <button type="button" class="reference-icon-button" aria-label=t("添加设备", "Add device") title=t("添加设备", "Add device") on:click=move |_| submit.run(DesktopAction::OpenDownloads)>
                        <Glyph icon=Icon::Plus />
                    </button>
                <label class="book-search">
                    <Glyph icon=Icon::Search />
                    <input id="shell-directory-search" node_ref=directory_search type="search"
                        aria-label=t("筛选设备", "Filter devices") placeholder=t("搜索设备", "Search devices")
                        prop:value=move || directory_query.get() on:input=move |event| directory_query.set(event_target_value(&event))
                        on:keydown=move |event| if event.key() == "Escape" && !directory_query.get_untracked().is_empty() {
                            event.stop_propagation();
                            directory_query.set(String::new());
                        } />
                </label>
                </header>
                <div class="book-filter" role="group" aria-label=t("设备筛选", "Device filters")>
                    {[(DeviceFilter::All,"全部","All"), (DeviceFilter::Recent,"最近连接","Recent"),
                        (DeviceFilter::Pinned,"已置顶","Pinned"),(DeviceFilter::Online,"在线","Online"),(DeviceFilter::Offline,"离线","Offline")]
                        .into_iter().map(|(filter,zh,en)| view! {
                            <button type="button" aria-pressed=move || (directory_filter.get()==filter).to_string()
                                on:click=move |_| directory_filter.set(filter)>{t(zh,en)}</button>
                        }).collect_view()}
                </div>
                <div class="contacts">
                    <Show when=move || found.with(Vec::is_empty)>
                        <div class="empty-state"><Glyph icon=Icon::Monitor /><h3>{move || {
                            if model.with(|value| value.as_ref().is_some_and(|value| value.reading_devices)) {
                                t("正在读取设备", "Loading devices")
                            } else if devices.with(Vec::is_empty) {
                                t("在另一台电脑安装 NestLink，登录同一账号后即可在这里找到它。", "Install NestLink on the other PC and sign in with this account to see it here.")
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
                        let online = move || card.with(|card| card.as_ref().is_some_and(|device| device.online));
                        let name = move || card.with(|card| card.as_ref().map(|device| device.name.clone()).unwrap_or_default());
                        view! {
                            <div class="pc-line">
                            <button type="button" class="pc-row" id=format!("host-row-{id}") aria-haspopup="dialog"
                                on:click=move |_| selected.set(Some(key.get_value()))>
                                <span class="pc-icon" class:available=online>
                                    {move || thumbnail.get().flatten().and_then(|(generation, timestamp, jpeg)| {
                                        (image_key.get() == Some((generation, timestamp))).then_some(jpeg)
                                    }).and_then(jpeg_data_url).map(|src| view! { <img src=src alt="" decoding="async" /> }.into_any())
                                        .unwrap_or_else(|| view! { <Glyph icon=Icon::Monitor /> }.into_any())}
                                </span>
                                <span class="pc-caption">
                                    <strong title=name>{name}</strong>
                                    <small>{move || { language.track(); card.with(|card| card.as_ref().map(device_status).unwrap_or_default()) }}</small>
                                </span>
                                <Show when=move || card.with(|card| card.as_ref().is_some_and(|device| device.preferences.pinned))>
                                    <span class="host-pinned" role="img" aria-label=t("已置顶", "Pinned")><Glyph icon=Icon::Pin /></span>
                                </Show>
                            </button>
                            <button type="button" class="text-button pc-options" aria-haspopup="dialog"
                                on:click=move |_| selected.set(Some(key.get_value()))>{t("选项", "Options")}</button>
                            <button type="button" class="pc-connect" disabled=move || !connection_ready() || !online() || (files.get() && !card.with(|row| row.as_ref().is_some_and(|row| row.file_access)))
                                on:click=move |_| if let Some(device)=card.get_untracked() { connect(&device, files.get_untracked()); }>
                                {move || if files.get() {t("传文件","Transfer")} else {t("连接","Connect")}}
                            </button>
                            </div>
                        }
                    } />
                </div>
            </section>
        </div>
        <panels::Modal open=Signal::derive(move || rdp_open.get()) label=t("Windows 远程桌面", "Windows Remote Desktop")
            close=UnsyncCallback::new(move |()| rdp_open.set(false))>
            <div class="os-handoff"><h2>{t("连接已锁屏的 Windows 电脑", "Connect to a locked Windows PC")}</h2>
                <p>{t("仅限已启用远程桌面且你有登录权限的电脑。通过可达的私网地址交给 Windows 验证账号；不是 NestLink 画面共享，可能断开本地桌面。", "For PCs configured for Remote Desktop that you are allowed to sign in to. Windows authenticates you over the private network. This is not screen sharing and can disconnect the local desktop.")}</p>
                <form on:submit=move |ev: leptos::ev::SubmitEvent| {
                    ev.prevent_default(); rdp_open.set(false); submit.run(DesktopAction::OpenWindowsDesktop { address: rdp_address.get_untracked(),full_screen:rdp_full.get_untracked() });
                }>
                    <input required aria-label=t("目标私网 IPv4", "Private IPv4") placeholder="192.168.1.20" prop:value=move || rdp_address.get() on:input=move |ev| rdp_address.set(event_target_value(&ev)) />
                    <label class="rdp-virtual-size"><input type="checkbox" prop:checked=move ||rdp_full.get() on:change=move |ev|rdp_full.set(event_target_checked(&ev)) />
                        {t("按本机屏幕大小打开全屏远程桌面", "Use this screen’s size for a full-screen desktop")}
                    </label>
                    <button type="submit" class="primary" disabled={move || !rdp_address.get().trim().parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private())}>{t("在 Windows 中连接", "Connect in Windows")}</button>
                </form>
            </div>
        </panels::Modal>
        <panels::Modal open=Signal::derive(move || selected_device.with(Option::is_some)) label=t("设备详情", "Device details")
            close=UnsyncCallback::new(move |()| selected.set(None))>
                <For each=move || {
                    let generation = model.with(|view| view.as_ref().map(|view| view.generation));
                    selected_device.get().zip(generation).map(|(device, generation)| (generation, device.id))
                } key=Clone::clone
                    children=move |(_, id)| view! {
                        <device_options::DeviceDetail id model submit problem close=UnsyncCallback::new(move |()| selected.set(None))
                            connection_ready=Signal::derive(connection_ready)
                            />
                    } />
        </panels::Modal>
    }
}

#[component]
fn LocalAccess(
    model: RwSignal<Option<Workspace>>,
    local_device: Memo<nestlink_ui_model::LocalDevice>,
    devices: Memo<Vec<Device>>,
    password_editor: RwSignal<bool>,
    settings_group: RwSignal<SettingsGroup>,
    submit: UnsyncCallback<DesktopAction>,
    problem: Signal<Option<nestlink_ui_model::Problem>>,
) -> impl IntoView {
    let screen_open = RwSignal::new(false);
    let copying = RwSignal::new(None::<bool>);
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
    let open_settings = move || {
        settings_group.set(SettingsGroup::LocalSecurity);
        submit.run(DesktopAction::OpenPage {
            page: WorkspacePage::Settings,
        })
    };
    view! {
        <article class="shell-identity" aria-label=t("本机访问", "Access to this PC")>
            <header>
                <h1>{t("本机设备", "This PC")}</h1>
                <div class="local-status">
                <strong>{move || local_device.with(|device| {
                    if device.name.is_empty() { t("本机", "This PC").into() }
                    else { device.name.clone() }
                })}</strong>
                <span class="identity-badge"><i class:online=move || local_device.with(|device| device.online && device.state == LocalDeviceState::Registered)></i>
                    {move || local_device.with(|device| match device.state {
                        LocalDeviceState::Registered if device.online => t("在线", "Online"),
                        LocalDeviceState::Registered => t("离线", "Offline"),
                        LocalDeviceState::Revoked => t("设备已撤销", "Device revoked"),
                        _ => t("待登记", "Registration needed"),
                    })}
                </span>
                </div>
                <div class="shell-password-switch-row">
                    <button type="button" class="shell-password-switch" role="switch" id="shell-remote-switch"
                        aria-label=t("允许远程控制本机", "Allow remote control")
                        aria-checked=move || model.with(|view| view.as_ref().is_some_and(|view| view.local_device.state == LocalDeviceState::Registered && !view.remote_control_paused)).to_string()
                        disabled=move || local_device.with(|device| device.state != LocalDeviceState::Registered)
                        on:click=move |_| {
                            let paused = model.with_untracked(|view| view.as_ref().is_some_and(|view| view.remote_control_paused));
                            submit.run(DesktopAction::AllowRemoteControl { enabled: paused });
                        }></button>
                    // The text toggles the switch too; the switch itself carries the accessible name and state.
                    <label for="shell-remote-switch" class="shell-remote-label" aria-hidden="true">
                        <span>{t("允许远程控制本机", "Allow remote control")}</span>
                        <Show when=move || model.with(|view| view.as_ref().is_some_and(|view| view.remote_control_paused))>
                            <small>{t("已暂停", "Paused")}</small>
                        </Show>
                    </label>
                </div>
            </header>
            <div class="local-credentials">
            <div class="local-code"><span>{t("本机识别码", "This PC’s code")}</span>
                <div class="shell-identity-code">
                    <strong>{move || code.get().unwrap_or_else(|| "—".into())}</strong>
                    <button type="button" class="reference-icon-button" disabled=move || code.with(Option::is_none)
                        aria-label=t("复制识别码", "Copy device code") title=t("复制识别码", "Copy device code")
                        on:click=move |_| if let Some(value) = code.get_untracked() {
                            spawn_local(async move {
                                let copied = NativeBackend::copy(value).await.is_ok();
                                if copying.try_set(Some(copied)).is_none() {
                                    set_timeout(move || { let _ = copying.try_set(None); }, Duration::from_secs(2));
                                }
                            });
                        }>
                        <Glyph icon=Icon::Copy />
                    </button>
                    <span role="status" class="shell-copied">{move || match copying.get() {
                        Some(true) => t("已复制", "Copied"), Some(false) => t("复制失败", "Copy failed"), None => "",
                    }}</span>
                </div>
            </div>
            <div class="password-field"><span>{t("无人值守密码", "Unattended password")}</span>
            <button type="button" class="password-link" aria-haspopup="dialog"
                disabled=move || local_device.with(|device| device.password.is_none())
                on:click=move |_| password_editor.set(true)>
                <span>{move || if local_device.with(|device| device.password.is_some_and(|password| password.active)) {
                    t("已设置", "Set")
                } else { t("未设置", "Not set") }}</span><Glyph icon=Icon::Settings />
            </button>
            </div>
                <div class="access-links">
                <button type="button" class="access-settings-link" aria-haspopup="dialog" on:click=move |_| {
                    screen_open.set(true);
                    submit.run(DesktopAction::InspectHostScreen);
                }>
                    {move || match model.with(|view|view.as_ref().and_then(|v|v.host_screen.selected)) {
                        Some(nestlink_ui_model::ScreenChoice::Virtual)=>t("共享：虚拟屏","Share: Virtual"),
                        Some(nestlink_ui_model::ScreenChoice::Private)=>t("共享：隐私屏","Share: Private"),
                        _=>t("共享屏幕","Shared screen"),
                    }}<Glyph icon=Icon::ChevronRight />
                </button>
                <button type="button" class="access-settings-link" on:click=move |_| open_settings()>
                    {move || if local_device.with(|device| device.state == LocalDeviceState::Unregistered) {
                        t("登记这台设备", "Register this device")
                    } else { t("管理授权与安全", "Access and security") }}<Glyph icon=Icon::ChevronRight />
                </button>
                </div>
            </div>
        </article>
        <crate::screen::ScreenDialog model submit problem open=screen_open />
    }
}

pub(super) fn device_status(device: &Device) -> String {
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
