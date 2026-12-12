use super::{
    AccessFields, Api, Record, RemoteDestination, RemoteTarget, Section, SessionOptions,
    WorkspaceIcon, format_device_code, i18n, open_remote_target, parse_device_code,
    permission_summary, remote_access, t,
};
use crate::device_activity::DeviceActivity;
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use nestlink_web::localized_format;
use nestlink_web_ui::{ConnectionPath, DeviceCard, DeviceFilter, Glyph, Icon};

// Pointer selection transfers focus if the responsive layout hides the list.
pub(super) fn focus_page_element(previous: Option<&'static str>, destination: String) {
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
pub(super) fn DesktopWorkspace(
    rows: RwSignal<Vec<Record>>,
    selected: RwSignal<Option<Record>>,
    loading: RwSignal<bool>,
    remote_target: RwSignal<Option<RemoteTarget>>,
    connected: RwSignal<bool>,
    load: Callback<String>,
    api: Api,
    session_revision: RwSignal<u64>,
    activity: DeviceActivity,
) -> impl IntoView {
    let device = Memo::new(move |_| {
        selected.with(|selection| {
            selection.as_ref().map(|record| {
                (
                    record.id.clone(),
                    record.title.clone(),
                    record.file_session,
                    record.key.clone(),
                    record.detail.clone(),
                    record.connection_code,
                )
            })
        })
    });
    let status = move || {
        selected.with(|selection| {
            selection
                .as_ref()
                .map(|record| record.status.current())
                .unwrap_or_default()
        })
    };
    let offline = move || {
        selected.with(|selection| {
            selection
                .as_ref()
                .is_some_and(|record| record.online == Some(false))
        })
    };
    let query = RwSignal::new(String::new());
    let directory_query = RwSignal::new(String::new());
    let file_mode = RwSignal::new(false);
    let list_mode = RwSignal::new(false);
    let searching = RwSignal::new(false);
    let device_filter = RwSignal::new(DeviceFilter::All);
    let counts = Memo::new(move |_| {
        rows.with(|rows| {
            let total = rows.iter().filter(|row| row.connectable).count();
            let online = rows
                .iter()
                .filter(|row| row.connectable && row.online == Some(true))
                .count();
            (total, online)
        })
    });
    let hosts = Memo::new(move |_| {
        let query = directory_query.get().trim().to_lowercase();
        let filter = device_filter.get();
        rows.with(|rows| {
            let mut eligible = rows
                .iter()
                .filter(|row| row.connectable && row.matches_device_query(&query))
                .filter_map(|row| {
                    let preferences = activity.read(&row.id).activity;
                    filter
                        .includes(row.online, preferences)
                        .then_some((row, preferences))
                })
                .collect::<Vec<_>>();
            if filter == DeviceFilter::Recent {
                eligible.sort_by_key(|(_, preferences)| {
                    std::cmp::Reverse(preferences.last_connected_unix_ms)
                });
            } else {
                eligible.sort_by_key(|(row, preferences)| {
                    (row.online != Some(true), !preferences.pinned)
                });
            }
            eligible
                .into_iter()
                .map(|(row, _)| row.key.clone())
                .collect::<Vec<_>>()
        })
    });
    let search_target = Memo::new(move |_| {
        let value = query.get();
        let term = value.trim();
        if term.is_empty() {
            return None;
        }
        let lower = term.to_lowercase();
        let wants_files = file_mode.get();
        rows.with(|rows| {
            if let Some(code) = parse_device_code(term) {
                let mut matching = rows
                    .iter()
                    .filter(|row| row.connectable && row.connection_code == Some(code));
                if let Some(first) = matching.next() {
                    return matching.next().is_none().then(|| first.clone());
                }
            }
            let matches = |row: &&Record| {
                row.connectable
                    && (!wants_files || row.file_session)
                    && row.matches_device_query(&lower)
            };
            let mut available = rows.iter().filter(matches);
            let first = available.next()?;
            if available.next().is_none() {
                Some(first.clone())
            } else {
                rows.iter()
                    .filter(matches)
                    .find(|row| {
                        row.id.eq_ignore_ascii_case(term) || row.title.eq_ignore_ascii_case(term)
                    })
                    .cloned()
            }
        })
    });
    let external_code = Memo::new(move |_| {
        if loading.get() || search_target.with(Option::is_some) {
            return None;
        }
        let code = query.with(|term| parse_device_code(term))?;
        rows.with(|rows| rows.iter().all(|row| row.connection_code != Some(code)))
            .then_some(code)
    });
    let open_device = move |row: &Record, previous| {
        if selected.with_untracked(|chosen| chosen.as_ref() != Some(row)) {
            selected.set(Some(row.clone()));
        }
        focus_page_element(previous, "selected-device-title".into());
    };
    let device_options = move |id: &str, files_only| {
        let saved = untrack(|| activity.read(id));
        let permissions = if files_only {
            saved.files
        } else {
            saved.desktop
        };
        SessionOptions {
            path_mode: saved.activity.connection.path.as_str().into(),
            permissions: permissions
                .unwrap_or_else(|| remote_access::RequestedPermissions::for_device(id, files_only)),
            access_method: saved
                .access_method
                .unwrap_or_else(|| "local_approval".into()),
        }
    };
    let connect_device = move |row: &Record, files_only| {
        if row.online == Some(false) || files_only && !row.file_session {
            file_mode.set(files_only);
            open_device(row, None);
            return;
        }
        open_remote_target(
            remote_target,
            &row.id,
            &row.title,
            device_options(&row.id, files_only),
        );
    };
    view! {
        <div class="desktop-workspace" class:has-selection=move || selected.with(Option::is_some)>
            <div class="home-hero">
                <article class="home-identity">
                    <header>
                        <span><Glyph icon=Icon::Monitor />{move || t("当前设备", "This device")}</span>
                        <span class="identity-badge"><i class:online=move || connected.get()></i>
                            {move || if connected.get() { t("已连接", "Connected") } else { t("正在连接", "Connecting") }}
                        </span>
                    </header>
                    <h2>{move || t("此浏览器", "This browser")}</h2>
                    <div class="identity-stats">
                        <div><span>{move || t("我的设备", "My devices")}</span><strong>{move || counts.get().0}</strong></div>
                        <div><span>{move || t("在线设备", "Online devices")}</span><strong>{move || counts.get().1}</strong></div>
                    </div>
                    <footer>
                        <span>{move || t("从这里连接你的设备", "Connect to your devices here")}</span>
                        <button type="button" on:click=move |_| load.run(Section::Security.key().to_owned())>
                            {move || t("安全设置", "Security settings")}<Glyph icon=Icon::Arrow />
                        </button>
                    </footer>
                </article>
                <form class="device-open" role="search" aria-label=move || t("远程控制设备", "Control a device") on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    if let Some(host) = search_target.get_untracked() {
                        connect_device(&host, file_mode.get_untracked());
                    } else if let Some(code) = external_code.get_untracked() {
                        let files_only = file_mode.get_untracked();
                        remote_target.set(Some(RemoteTarget {
                            destination: RemoteDestination::Code(code),
                            name: format_device_code(code),
                            options: SessionOptions {
                                permissions: remote_access::RequestedPermissions {
                                    files_only, file_read: files_only, ..Default::default()
                                },
                                ..SessionOptions::default()
                            },
                        }));
                    }
                }>
                    <div class="launch-heading">
                        <h2>{move || t("远程控制设备", "Control a device")}</h2>
                        <button type="button" class="text-button" on:click=move |_| load.run(Section::Diagnostics.key().to_owned())>{move || t("连接诊断", "Diagnostics")}<Glyph icon=Icon::Arrow /></button>
                    </div>
                    <label class="device-search" for="device-search">
                        <Glyph icon=Icon::Monitor />
                        <span class="visually-hidden">{move || t("搜索设备名或识别码", "Search device name or code")}</span>
                        <input id="device-search" type="search" list="remote-device-suggestions" placeholder=move || t("输入设备识别码或名称", "Enter a device code or name")
                            autocomplete="off" prop:value=move || query.get() on:input=move |event| query.set(event_target_value(&event)) />
                    </label>
                    <datalist id="remote-device-suggestions">
                        {move || rows.with(|rows| rows.iter().filter(|row| row.connectable && (!file_mode.get() || row.file_session))
                            .map(|row| view! { <option value=row.title.clone()></option> })
                            .collect_view())}
                    </datalist>
                    <div class="home-segment" role="group" aria-label=move || t("会话类型", "Session type")>
                        <button type="button" aria-pressed=move || (!file_mode.get()).to_string() on:click=move |_| file_mode.set(false)>
                            <Glyph icon=Icon::Monitor />{move || t("远程桌面", "Remote desktop")}
                        </button>
                        <button type="button" aria-pressed=move || file_mode.get().to_string() on:click=move |_| file_mode.set(true)>
                            <Glyph icon=Icon::Folder />{move || t("文件传输", "File transfer")}
                        </button>
                    </div>
                    <button class="primary connect-submit" type="submit" disabled=move || search_target.with(Option::is_none) && external_code.with(Option::is_none)>
                        {move || t("连接", "Connect")}<Glyph icon=Icon::Arrow />
                    </button>
                    <p><Glyph icon=Icon::Shield />{move || t("可直接向同账号设备发起连接。连接其他设备需输入临时密码。",
                        "Connect to devices on this account directly. Other devices require a temporary password.")}</p>
                </form>
            </div>
            <section class="desktop-directory" id="device-directory" aria-label=move || t("可连接设备", "Remote devices")>
                <header class="directory-head">
                    <h2>{move || t("我的设备", "My devices")}</h2>
                    <span class="directory-count" aria-live="polite">{move || counts.get().0}<span class="visually-hidden">{move || t(" 台设备", " devices")}</span></span>
                    <div class="host-filters" role="group" aria-label=move || t("设备筛选", "Device filters")>
                        {[(DeviceFilter::All, "全部", "All"), (DeviceFilter::Online, "在线", "Online"),
                            (DeviceFilter::Offline, "离线", "Offline"), (DeviceFilter::Pinned, "已置顶", "Pinned"),
                            (DeviceFilter::Recent, "最近连接", "Recent")].into_iter().map(|(filter, zh, en)| view! {
                            <button type="button" aria-pressed=move || (device_filter.get() == filter).to_string()
                                on:click=move |_| device_filter.set(filter)>
                                {move || match filter {
                                    DeviceFilter::Online => localized_format!("在线 {}", "Online {}", counts.get().1),
                                    DeviceFilter::Offline => { let (total, online) = counts.get(); localized_format!("离线 {}", "Offline {}", total - online) },
                                    _ => t(zh, en).into(),
                                }}
                            </button>
                        }).collect_view()}
                    </div>
                    <div class="directory-controls">
                        <button class="reference-icon-button refresh-button" type="button" disabled=move || loading.get()
                            title=move || t("刷新设备", "Refresh devices") aria-label=move || t("刷新设备", "Refresh devices")
                            on:click=move |_| load.run(Section::Desktop.key().to_owned())>
                            <svg class="reference-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7" /></svg>
                        </button>
                        <button class="reference-icon-button" type="button" aria-controls="directory-device-search"
                            aria-expanded=move || searching.get().to_string() title=move || t("筛选设备", "Filter devices")
                            on:click=move |_| {
                                searching.update(|value| *value = !*value);
                                if searching.get_untracked() {
                                    focus_page_element(None, "directory-device-search".into());
                                } else {
                                    directory_query.set(String::new());
                                }
                            }><Glyph icon=Icon::Search /></button>
                        <div class="home-segment" role="group" aria-label=move || t("显示方式", "View layout")>
                            <button type="button" aria-pressed=move || (!list_mode.get()).to_string() aria-label=move || t("卡片", "Cards") on:click=move |_| list_mode.set(false)><Glyph icon=Icon::Grid /></button>
                            <button type="button" aria-pressed=move || list_mode.get().to_string() aria-label=move || t("列表", "List") on:click=move |_| list_mode.set(true)><Glyph icon=Icon::List /></button>
                        </div>
                    </div>
                    <input hidden=move || !searching.get() id="directory-device-search" type="search" placeholder=move || t("筛选设备名称或识别码", "Filter by device name or ID")
                        on:input=move |event| directory_query.set(event_target_value(&event)) prop:value=move || directory_query.get() />
                </header>
                <div class="host-grid" class:list-mode=move || list_mode.get() aria-busy=move || loading.get().to_string()>
                    <Show when=move || hosts.with(Vec::is_empty)>
                        <div class="empty-state"><WorkspaceIcon kind=Section::Desktop /><h3>{move || if loading.get() { t("正在读取设备", "Loading devices") } else if counts.get().0 > 0 { t("没有匹配的设备", "No matching devices") } else { t("还没有远程设备", "No remote devices yet") }}</h3>

                            <Show when=move || !loading.get() && counts.get().0 == 0>
                                <p>{move || t("在目标 Windows 电脑登录同一服务器并允许远控，或输入对方分享的识别码。", "Sign in on the Windows PC and allow control, or enter a device code shared with you.")}</p>
                                <button class="secondary" type="button" on:click=move |_| load.run(Section::Hosts.key().to_owned())>{move || t("检查主机与授权", "Check hosts and access")}</button>
                            </Show>
                        </div>
                    </Show>
                    <For each=move || hosts.get() key=String::clone children=move |key| {
                        let row_id = format!("host-row-{key}");
                        let palette = key.bytes().map(usize::from).sum::<usize>() % 4;
                        let row = Memo::new(move |_| rows.with(|rows| rows.iter().find(|row| row.key == key).cloned()));
                        let image_key = Memo::new(move |_| row.with(|row| row.as_ref().and_then(|row| {
                            Some((row.id.clone(), row.thumbnail_unix_ms?))
                        })));
                        let thumbnail = LocalResource::new(move || {
                            let image_key = image_key.get();
                            let session = session_revision.get();
                            let sdk = api.get_value();
                            async move {
                                let (id, timestamp) = image_key?;
                                let sdk = sdk?;
                                let request = sdk.lock().await.device_thumbnail_request(&id).ok()?;
                                let image = request.await.ok()??;
                                (session_revision.try_get_untracked() == Some(session)
                                    && image.captured_at_unix_ms == timestamp)
                                    .then_some((session, id, timestamp, image.jpeg_base64))
                            }
                        });
                        let details = Callback::new(move |()| {
                            if let Some(row) = row.get_untracked() {
                                file_mode.set(false);
                                open_device(&row, None);
                            }
                        });
                        let connect = Callback::new(move |files_only| {
                            if let Some(row) = row.get_untracked() {
                                connect_device(&row, files_only);
                            }
                        });
                        view! {
                            <DeviceCard row_id palette translate=t details connect
                                thumbnail=Signal::derive_local(move || thumbnail.get().flatten().and_then(|(session, id, timestamp, jpeg)| {
                                    (session == session_revision.get() && image_key.get() == Some((id, timestamp)))
                                        .then_some(jpeg)
                                }))
                                name=Signal::derive(move || row.with(|row| row.as_ref().map(|row| row.title.clone()).unwrap_or_default()))
                                status=Signal::derive(move || row.with(|row| row.as_ref().map(|row| row.status.current()).unwrap_or_default()))
                                online=Signal::derive(move || row.with(|row| row.as_ref().is_some_and(|row| row.online == Some(true))))
                                pinned=Signal::derive(move || row.with(|row| row.as_ref().is_some_and(|row| activity.read(&row.id).activity.pinned)))
                                can_transfer=Signal::derive(move || row.with(|row| row.as_ref().is_some_and(|row| row.file_session)))
                                selected=Signal::derive(move || row.with(|row| selected.with(|value| {
                                    row.as_ref().zip(value.as_ref()).is_some_and(|(row, value)| row.key == value.key)
                                }))) />
                        }
                    } />
                    <a class="add-host" href="https://github.com/ZHanry/NestLink/releases" target="_blank" rel="noopener noreferrer">
                        <span><Glyph icon=Icon::Plus /></span>
                        <strong>{move || t("添加设备", "Add device")}</strong>
                        <small>{move || t("在另一台电脑安装 NestLink 并登录", "Install NestLink and sign in on another computer")}</small>
                    </a>
                </div>
            </section>
            <section class="desktop-detail detail-pane" id="device-detail" hidden=move || selected.with(Option::is_none) aria-label=move || t("连接工作区", "Connection workspace")
                on:keydown=move |event: leptos::ev::KeyboardEvent| {
                    if event.key() == "Escape"
                        && let Some(row) = selected.get_untracked()
                    {
                        selected.set(None);
                        focus_page_element(Some("device-detail"), format!("host-row-{}", row.key));
                    }
                }>
                {move || if let Some((id, name, file_session, key, detail, device_code)) = device.get() {
                    let options = RwSignal::new(untrack(|| device_options(&id, file_session && file_mode.get_untracked())));
                    let files_only = move || options.with(|v| v.permissions.files_only);
                    let saved = RwSignal::new(false);
                    let save_failed = RwSignal::new(false);
                    let pin_id = StoredValue::new(id.clone());
                    let pinned = move || pin_id.with_value(|id| activity.read(id).activity.pinned);
                    let toggle_pin = move |_| {
                        let changed = pin_id.with_value(|id| {
                            rows.with_untracked(|rows| rows.iter().any(|row| row.connectable && &row.id == id))
                                && activity.update(id, |value| value.activity.pinned = !value.activity.pinned)
                        });
                        save_failed.set(!changed);
                    };
                    let save = move |_| {
                        let draft = options.get_untracked();
                        let path = match draft.path_mode.as_str() {
                            "direct_only" => ConnectionPath::DirectOnly,
                            "relay_only" => ConnectionPath::RelayOnly,
                            _ => ConnectionPath::DirectPreferred,
                        };
                        let stored = pin_id.with_value(|id| {
                            rows.with_untracked(|rows| rows.iter().any(|row| row.connectable && &row.id == id))
                                && activity.update(id, |value| {
                                    value.activity.connection.path = path;
                                    value.access_method = Some(draft.access_method);
                                    if draft.permissions.files_only {
                                        value.files = Some(draft.permissions);
                                    } else {
                                        value.desktop = Some(draft.permissions);
                                    }
                                })
                        });
                        saved.set(stored);
                        save_failed.set(!stored);
                    };
                    Effect::new(move |_| { options.track(); saved.set(false); });
                    let mode_device = id.clone();
                    let set_mode = move |files_only| {
                        options.update(|draft| {
                            if draft.permissions.files_only != files_only {
                                draft.permissions = device_options(&mode_device, files_only).permissions;
                            }
                        });
                    };
                    let launch_id = id.clone();
                    let launch_name = name.clone();
                    let launch = move |_| open_remote_target(remote_target, &launch_id, &launch_name, options.get_untracked());
                    let copy_code = device_code.map(format_device_code);
                    let desktop_mode = set_mode.clone();
                    let row_id = format!("host-row-{key}");
                    view! {
                        <header class="desktop-detail-head">
                            <button class="text-button back-to-devices" type="button" on:click=move |_| {
                                selected.set(None);
                                focus_page_element(Some("device-detail"), row_id.clone());
                            } title=move || t("返回设备", "Back to devices")>
                                <svg class="workspace-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m13 5-7 7 7 7M6 12h14" /></svg>
                                <span class="visually-hidden">{move || t("返回设备", "Back to devices")}</span>
                            </button>
                            <div class="device-identity"><span class="device-symbol"><WorkspaceIcon kind=Section::Desktop /></span><div>
                                <h2 id="selected-device-title" tabindex="-1" title=name.clone()>{name.clone()}</h2><p>{status}</p>
                            </div></div>
                        </header>
                        <div class="desktop-detail-body">
                            <Show when=offline><p class="connection-note">{move || t("设备似乎离线，仍要尝试连接吗？", "Device appears offline. Try connecting anyway?")}</p></Show>
                            <div class="host-preference-actions">
                                <button type="button" class="secondary" aria-pressed=move || pinned().to_string() on:click=toggle_pin>
                                    <Glyph icon=Icon::Pin />
                                    {move || if pinned() { t("取消置顶", "Unpin device") } else { t("置顶设备", "Pin device") }}
                                </button>
                            </div>
                            <div class="session-mode" role="group" aria-label=move || t("会话类型", "Session type")>
                                <button type="button" aria-pressed=move || (!files_only()).to_string() on:click=move |_| desktop_mode(false)><WorkspaceIcon kind=Section::Desktop /><span>{move || t("远程桌面", "Remote desktop")}</span></button>
                                <button type="button" disabled=!file_session aria-pressed=move || files_only().to_string() on:click=move |_| set_mode(true)><svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><path d="M3 6h7l2 2h9v11H3z" /></svg><span>{move || t("仅传文件", "Files only")}</span></button>
                            </div>
                            <Show when=move || !file_session><p class="connection-note">{move || t("此主机暂不支持仅传文件", "File-only sessions unavailable on this host")}</p></Show>
                            <AccessFields options disabled=Signal::derive(move || loading.get()) />
                            <div class="host-preference-actions">
                                <button type="button" class="secondary" disabled=move || loading.get() || !options.with(|options| options.permissions.valid()) on:click=save>
                                    {move || t("保存连接选项", "Save connection options")}
                                </button>
                                <span role="status">{move || if save_failed.get() {
                                    t("无法保存设备设置。", "Could not save device preferences.")
                                } else if saved.get() { t("已保存", "Saved") } else { "" }}</span>
                            </div>
                            <details class="connection-facts">
                                <summary>{move || t("设备信息", "Device details")}</summary>
                                <dl class="device-facts">
                                    {device_code.map(|code| view! {
                                        <dt>{move || t("设备识别码", "Device code")}</dt><dd><code>{format_device_code(code)}</code></dd>
                                    })}
                                    <dt>{move || t("说明", "Description")}</dt><dd>{move || detail.current()}</dd>
                                </dl>
                                {copy_code.map(|code| view! {
                                    <super::CopyText value=code label=Signal::derive(move || t("复制识别码", "Copy device code")) />
                                })}
                            </details>
                        </div>
                        <footer class="desktop-detail-actions"><span class="request-summary" aria-live="polite">{move || options.with(|draft| {
                            if draft.permissions.valid() {
                                format!("{}{}", t("将请求：", "Requesting: "), permission_summary(&draft.permissions.scope(), i18n::english()))
                            } else {
                                t("请选择下载或上传。", "Choose download or upload access.").into()
                            }
                        })}</span><button class="primary" type="button" disabled=move || loading.get() || !options.with(|draft| draft.permissions.valid()) on:click=launch>{move || t("请求连接", "Request connection")}</button></footer>
                    }.into_any()
                } else {
                    ().into_any()
                }}
            </section>
        </div>
    }
}
