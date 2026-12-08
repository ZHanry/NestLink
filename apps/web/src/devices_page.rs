use super::{
    AccessFields, Record, RemoteTarget, Section, SessionOptions, WorkspaceIcon, i18n,
    open_remote_target, permission_summary, remote_access, t,
};
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use nestlink_web::localized_format;
use nestlink_web_ui::DeviceCard;

// Pointer selection transfers focus if the responsive layout hides the list.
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
pub(super) fn DesktopWorkspace(
    rows: RwSignal<Vec<Record>>,
    selected: RwSignal<Option<Record>>,
    loading: RwSignal<bool>,
    remote_target: RwSignal<Option<RemoteTarget>>,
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
    let online_filter = RwSignal::new(None::<bool>);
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
        let query = query.get().trim().to_lowercase();
        let filter = online_filter.get();
        rows.with(|rows| {
            rows.iter()
                .filter(|row| {
                    row.connectable
                        && filter.is_none_or(|online| row.online == Some(online))
                        && row.matches_device_query(&query)
                })
                .map(|row| row.key.clone())
                .collect::<Vec<_>>()
        })
    });
    let search_target = Memo::new(move |_| {
        let value = query.get();
        let term = value.trim();
        if term.is_empty() {
            return None;
        }
        let matches = hosts.get();
        rows.with(|rows| match matches.as_slice() {
            [key] => rows.iter().find(|row| &row.key == key).cloned(),
            several => rows
                .iter()
                .find(|row| row.id == term && several.contains(&row.key))
                .cloned(),
        })
    });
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
                            <span class="visually-hidden">{move || t("搜索设备名或 ID", "Search device name or ID")}</span>
                            <input id="device-search" type="search" enterkeyhint="go" placeholder=move || t("输入设备 ID 或名称", "Enter a device ID or name") autocomplete="off" prop:value=move || query.get() on:input=move |event| {
                                let value = event_target_value(&event);
                                let search = value.trim().to_lowercase();
                                if selected.with_untracked(|record| record.as_ref().is_some_and(|row| !row.matches_device_query(&search))) {
                                    selected.set(None);
                                }
                                query.set(value);
                            } />
                        </label>
                        <button class="secondary" type="submit" title=move || t("打开设备", "Open device") disabled=move || search_target.with(Option::is_none)>
                            <span>{move || t("打开设备", "Open device")}</span>
                            <svg class="workspace-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 12h15m-6-6 6 6-6 6" /></svg>
                        </button>
                    </form>
                    <div class="host-filters" role="group" aria-label=move || t("设备状态", "Device status")>
                        <button type="button" aria-pressed=move || online_filter.get().is_none().to_string()
                            on:click=move |_| online_filter.set(None)>{move || t("全部", "All")}</button>
                        <button type="button" aria-pressed=move || (online_filter.get() == Some(true)).to_string()
                            on:click=move |_| online_filter.set(Some(true))>
                            {move || localized_format!("在线 {}", "Online {}", counts.get().1)}
                        </button>
                        <button type="button" aria-pressed=move || (online_filter.get() == Some(false)).to_string()
                            on:click=move |_| online_filter.set(Some(false))>
                            {move || { let (total, online) = counts.get(); localized_format!("离线 {}", "Offline {}", total - online) }}
                        </button>
                    </div>
                </header>
                <div class="host-grid" aria-busy=move || loading.get().to_string()>
                    <Show when=move || hosts.with(Vec::is_empty)>
                        <div class="empty-state"><WorkspaceIcon kind=Section::Desktop /><h3>{move || if loading.get() { t("正在读取设备", "Loading devices") } else if counts.get().0 > 0 { t("没有匹配的设备", "No matching devices") } else { t("还没有远程设备", "No remote devices yet") }}</h3>
                            <Show when=move || !loading.get() && counts.get().0 == 0>
                                <p>{move || t("在要控制的电脑上安装 NestLink 并登录。", "Install NestLink and sign in on the PC you want to control.")}</p>
                                <a href="https://github.com/ZHanry/NestLink/releases/latest" target="_blank" rel="noopener noreferrer">
                                    {move || t("下载 Windows 客户端", "Download NestLink for Windows")}
                                </a>
                            </Show>
                        </div>
                    </Show>
                    <For each=move || hosts.get() key=String::clone children=move |key| {
                        let row_id = format!("host-row-{key}");
                        let row = Memo::new(move |_| rows.with(|rows| rows.iter().find(|row| row.key == key).cloned()));
                        let details = Callback::new(move |()| {
                            if let Some(row) = row.get_untracked() {
                                open_device(&row, Some("device-directory"));
                            }
                        });
                        let connect = Callback::new(move |files_only| {
                            if let Some(row) = row.get_untracked() {
                                if row.online == Some(false) {
                                    details.run(());
                                    return;
                                }
                                let mut options = SessionOptions::for_device(&row.id);
                                if files_only && row.file_session {
                                    options.permissions = remote_access::RequestedPermissions::for_device(&row.id, true);
                                }
                                open_remote_target(remote_target, &row.id, &row.title, options);
                            }
                        });
                        view! {
                            <DeviceCard row_id translate=t details connect
                                name=Signal::derive(move || row.with(|row| row.as_ref().map(|row| row.title.clone()).unwrap_or_default()))
                                status=Signal::derive(move || row.with(|row| row.as_ref().map(|row| row.status.current()).unwrap_or_default()))
                                online=Signal::derive(move || row.with(|row| row.as_ref().is_some_and(|row| row.online == Some(true))))
                                can_transfer=Signal::derive(move || row.with(|row| row.as_ref().is_some_and(|row| row.file_session)))
                                selected=Signal::derive(move || row.with(|row| selected.with(|value| {
                                    row.as_ref().zip(value.as_ref()).is_some_and(|(row, value)| row.key == value.key)
                                }))) />
                        }
                    } />
                </div>
            </section>
            <section class="desktop-detail detail-pane" id="device-detail" hidden=move || selected.with(Option::is_none) aria-label=move || t("连接工作区", "Connection workspace")>
                {move || if let Some((id, name, file_session, key, detail)) = device.get() {
                    let options = RwSignal::new(SessionOptions::for_device(&id));
                    let files_only = move || options.with(|v| v.permissions.files_only);
                    let mode_device = id.clone();
                    let set_mode = move |files_only| {
                        options.update(|draft| {
                            if draft.permissions.files_only != files_only {
                                draft.permissions = remote_access::RequestedPermissions::for_device(&mode_device, files_only);
                            }
                        });
                    };
                    let launch_id = id.clone();
                    let launch_name = name.clone();
                    let launch = move |_| open_remote_target(remote_target, &launch_id, &launch_name, options.get_untracked());
                    let copy_id = id.clone();
                    let desktop_mode = set_mode.clone();
                    let row_id = format!("host-row-{key}");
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
                                <h2 id="selected-device-title" tabindex="-1" title=name.clone()>{name.clone()}</h2><p>{status}</p>
                            </div></div>
                        </header>
                        <div class="desktop-detail-body">
                            <Show when=offline><p class="connection-note">{move || t("设备似乎离线，仍要尝试连接吗？", "Device appears offline. Try connecting anyway?")}</p></Show>
                            <div class="session-mode" role="group" aria-label=move || t("会话类型", "Session type")>
                                <button type="button" aria-pressed=move || (!files_only()).to_string() on:click=move |_| desktop_mode(false)><WorkspaceIcon kind=Section::Desktop /><span>{move || t("远程桌面", "Remote desktop")}</span></button>
                                <button type="button" disabled=!file_session aria-pressed=move || files_only().to_string() on:click=move |_| set_mode(true)><svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><path d="M3 6h7l2 2h9v11H3z" /></svg><span>{move || t("仅传文件", "Files only")}</span></button>
                            </div>
                            <Show when=move || !file_session><p class="connection-note">{move || t("此主机暂不支持仅传文件", "File-only sessions unavailable on this host")}</p></Show>
                            <AccessFields options disabled=Signal::derive(move || loading.get()) />
                            <details class="connection-facts">
                                <summary>{move || t("设备信息", "Device details")}</summary>
                                <dl class="device-facts">
                                    <dt>{move || t("设备 ID", "Device ID")}</dt><dd><code>{id}</code></dd>
                                    <dt>{move || t("说明", "Description")}</dt><dd>{move || detail.current()}</dd>
                                </dl>
                                <super::CopyText value=copy_id label=Signal::derive(move || t("复制设备 ID", "Copy device ID")) />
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
