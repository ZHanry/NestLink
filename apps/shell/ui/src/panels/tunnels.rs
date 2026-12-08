mod private_access;
mod private_proxy;

use super::{Context, Modal, load_notice, next_attempt};
use crate::{
    message,
    native::{self, NativeBackend},
    t,
};
use leptos::{html, prelude::*, task::spawn_local};
use nestlink_ui_model::{
    Choice, DesktopAction, LoadState, PageView, TunnelDraft, TunnelPrivateTarget, TunnelProtocol,
    TunnelRecordKey, TunnelState, TunnelTarget,
};
use nestlink_web_ui::{Glyph, Icon, TunnelCard};

#[component]
pub(super) fn Tunnels(context: Context, search: RwSignal<String>) -> impl IntoView {
    let filter = RwSignal::new(0u8);
    let editor = RwSignal::new(None::<TunnelDraft>);
    let baseline = RwSignal::new(None::<TunnelDraft>);
    let revoke = RwSignal::new(None::<(String, TunnelRecordKey)>);
    let attempt = RwSignal::new(None::<u32>);
    let confirm_close = RwSignal::new(false);
    let copied = RwSignal::new(None::<bool>);
    let local_address = RwSignal::new(String::new());
    let public_access = RwSignal::new(false);
    let selected_members = RwSignal::new(false);
    let ingress_settings = NodeRef::<html::Details>::new();
    let is_new =
        move || editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.record.is_none()));
    let web_ingress = Memo::new(move |_| {
        editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.protocol.is_web()))
    });
    let new_local_tunnel = move || {
        editor.with(|draft| {
            draft.as_ref().is_some_and(|draft| {
                draft.record.is_none()
                    && context.model.with(|model| {
                        model.as_ref().is_some_and(|view| {
                            view.local_id.as_deref() == Some(draft.host_id.as_str())
                        })
                    })
            })
        })
    };
    let page = Memo::new(move |_| {
        context
            .model
            .with(|model| model.as_ref().map(|view| view.page.clone()))
    });
    let hosts = Memo::new(move |_| match page.get() {
        Some(PageView::Tunnels { hosts, .. }) => hosts,
        _ => Vec::new(),
    });
    let edges = Memo::new(move |_| match page.get() {
        Some(PageView::Tunnels { edges, .. }) => edges,
        _ => Vec::new(),
    });
    let directory = Memo::new(move |_| match page.get() {
        Some(PageView::Tunnels {
            state, rows, more, ..
        }) => Some((state, rows, more)),
        _ => None,
    });
    let counts = Memo::new(move |_| {
        directory.with(|view| {
            view.as_ref().map_or([0; 3], |(_, rows, _)| {
                [
                    rows.len(),
                    rows.iter()
                        .filter(|row| row.state == TunnelState::Running)
                        .count(),
                    rows.iter().filter(|row| needs_attention(row.state)).count(),
                ]
            })
        })
    });
    let show_editor = UnsyncCallback::new(move |draft: TunnelDraft| {
        attempt.set(None);
        confirm_close.set(false);
        local_address.set(String::new());
        public_access.set(!draft.edge_id.is_empty());
        selected_members.set(false);
        baseline.set(Some(draft.clone()));
        editor.set(Some(draft));
    });
    let close_editor = UnsyncCallback::new(move |()| {
        if !context.pending() {
            if editor.get_untracked() == baseline.get_untracked()
                && public_access.get_untracked()
                    == baseline.with_untracked(|draft| {
                        draft
                            .as_ref()
                            .is_some_and(|draft| !draft.edge_id.is_empty())
                    })
                && (!new_local_tunnel() || local_address.with_untracked(String::is_empty))
                && !selected_members.get_untracked()
            {
                editor.set(None);
            } else {
                confirm_close.set(true);
            }
        }
    });
    let close_revoke = UnsyncCallback::new(move |()| {
        if !context.pending() {
            revoke.set(None);
        }
    });
    let copy = UnsyncCallback::new(move |address| {
        spawn_local(async move {
            copied.set(Some(NativeBackend::copy(address).await.is_ok()));
        });
    });
    Effect::new(move |_| {
        if context.finished(attempt.get()) && !context.pending() {
            let record = if new_local_tunnel()
                && !local_address.with_untracked(|address| address.trim().is_empty())
            {
                let id = editor
                    .with_untracked(|draft| draft.as_ref().map(|draft| draft.create_id.clone()));
                let (record, more) = directory.with(|directory| {
                    directory.as_ref().map_or((None, false), |(_, rows, more)| {
                        (
                            rows.iter()
                                .filter_map(|row| row.draft.record.as_ref())
                                .find(|record| Some(&record.id) == id.as_ref())
                                .cloned(),
                            *more,
                        )
                    })
                });
                if record.is_none() && !more {
                    return;
                }
                record
            } else {
                None
            };
            editor.set(None);
            revoke.set(None);
            attempt.set(None);
            if let Some(record) = record {
                context.submit.run(DesktopAction::OpenTunnelSetup {
                    record,
                    address: Some(
                        local_address.with_untracked(|address| address.trim().to_owned()),
                    ),
                    selected_members: selected_members.get_untracked(),
                });
            }
        }
    });
    let save = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !context.pending()
            && !confirm_close.get_untracked()
            && let Some(draft) = editor.get_untracked()
        {
            let token = next_attempt();
            attempt.set(Some(token));
            context.submit.run(DesktopAction::SaveTunnel {
                attempt: token,
                draft,
            });
        }
    };
    view! {
        <div class="tunnel-workspace">
            <section class="tunnel-directory">
                <header class="tunnel-heading">
                    <div class="tunnel-heading-title"><h1>{t("内网穿透", "Tunnels")}</h1>
                        <p>{t("把家里或公司里的服务安全地发布出去，在任何地方访问。", "Publish services from home or work securely and access them from anywhere.")}</p></div>
                    <div class="host-filters" role="group" aria-label=t("状态筛选", "Status filter")>
                        {[(0, "全部", "All"), (1, "运行中", "Running"), (2, "需处理", "Needs attention")]
                            .into_iter().map(|(id, zh, en)| view! {
                                <button type="button" aria-pressed=move || (filter.get() == id).to_string()
                                    on:click=move |_| filter.set(id)>
                                    {move || format!("{} {}", t(zh, en), counts.get()[usize::from(id)])}
                                </button>
                            }).collect_view()}
                    </div>
                    <button class="primary" type="button" disabled=move || context.pending()
                        on:click=move |_| {
                            let choices = hosts.get_untracked();
                            show_editor.run(TunnelDraft {
                                create_id: native::make_id(),
                                host_id: choices.first().filter(|_| choices.len() == 1).map(|host| host.id.clone()).unwrap_or_default(),
                                ..Default::default()
                            });
                        }><Glyph icon=Icon::Plus />{t("新建隧道", "New tunnel")}</button>
                </header>
                <Show when=move || search.with(|query| !query.is_empty())>
                    <div class="palette-tunnel-filter">
                        <span>{move || format!("{} · {}", t("筛选隧道", "Filter tunnels"), search.get())}</span>
                        <button class="text-button" type="button" on:click=move |_| search.set(String::new())>
                            {t("清除", "Clear")}
                        </button>
                    </div>
                </Show>
                {move || copied.get().map(|copied| view! { <p class="muted" role="status">{if copied {
                    t("已复制入口地址。", "Ingress address copied.")
                } else { t("无法访问剪贴板。", "Couldn't access the clipboard.") }}</p> })}
                <div class="tunnel-records">
                    {move || if let Some((state, mut rows, more)) = directory.get() {
                        let selection = filter.get();
                        let term = search.get().to_lowercase();
                        rows.retain(|row| {
                            let status_matches = match selection {
                                1 => row.state == TunnelState::Running,
                                2 => needs_attention(row.state),
                                _ => true,
                            };
                            status_matches && (term.is_empty()
                                || row.draft.name.to_lowercase().contains(&term)
                                || row.host_name.to_lowercase().contains(&term)
                                || row.address.as_ref().is_some_and(|address| address.to_lowercase().contains(&term)))
                        });
                        view! {
                            {load_notice(state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
                            {if rows.is_empty() && state == LoadState::Ready {
                                view! { <div class="empty-state"><Glyph icon=Icon::Link />
                                    <h2>{if selection == 0 && term.is_empty() { t("尚无穿透服务", "No tunnels yet") } else { t("没有匹配的隧道", "No matching tunnels") }}</h2>
                                    {if selection != 0 { view! { <button class="secondary" type="button" on:click=move |_| filter.set(0)>{t("查看全部", "View all")}</button> }.into_any() }
                                    else { ().into_any() }}
                                </div> }.into_any()
                            } else { ().into_any() }}
                            {rows.into_iter().map(|row| {
                                let draft = row.draft.clone();
                                let name = draft.name.clone();
                                let key = draft.record.clone();
                                let manageable = row.state != TunnelState::Revoked;
                                let can_start = row.can_start;
                                let can_stop = row.can_stop;
                                let enabled = matches!(row.state, TunnelState::Running | TunnelState::Starting | TunnelState::Stopping);
                                let switch_key = key.clone();
                                let access_key = key.clone();
                                let review = key.clone().filter(|_| can_start).map(|record| UnsyncCallback::new(move |()| {
                                    context.submit.run(DesktopAction::OpenTunnelSetup { record: record.clone(), address: None, selected_members: false });
                                }));
                                let open_address = key.clone().filter(|_| row.address.is_some()).map(|record| UnsyncCallback::new(move |()| {
                                    context.submit.run(DesktopAction::OpenTunnelAddress { record: record.clone() });
                                }));
                                let menu = NodeRef::<html::Details>::new();
                                view! {
                                    <TunnelCard tunnel=row translate=t copy review=review open_address=open_address>
                                        <button class="tunnel-switch" role="switch" type="button" aria-checked=enabled.to_string()
                                            aria-label=if enabled { t("停止隧道", "Stop tunnel") } else { t("启动隧道", "Start tunnel") }
                                            disabled=move || context.pending() || (!can_start && !can_stop)
                                            on:click=move |_| {
                                                if let Some(record) = switch_key.clone() {
                                                    if can_stop {
                                                        context.submit.run(DesktopAction::StopTunnel { attempt: next_attempt(), record });
                                                    } else if let Some(review) = review {
                                                        review.run(());
                                                    }
                                                }
                                            }><span></span></button>
                                        {manageable.then(|| view! {
                                            <details class="tunnel-more" node_ref=menu>
                                                <summary class="reference-icon-button" aria-label=t("更多操作", "More actions")><Glyph icon=Icon::More /></summary>
                                                <div>
                                                    <button class="text-button" type="button" on:click=move |_| {
                                                        if let Some(menu) = menu.get_untracked() { menu.set_open(false); }
                                                        show_editor.run(draft.clone());
                                                    }>{t("编辑", "Edit")}</button>
                                                    <button class="text-button" type="button" on:click=move |_| {
                                                        if let Some(menu) = menu.get_untracked() { menu.set_open(false); }
                                                        if let Some(record) = access_key.clone() {
                                                            context.submit.run(DesktopAction::OpenTunnelAccess { record });
                                                        }
                                                    }>{t("访问授权", "Manage access")}</button>
                                                    <button class="text-button" type="button" on:click=move |_| {
                                                        if let Some(menu) = menu.get_untracked() { menu.set_open(false); }
                                                        if let Some(key) = key.clone() {
                                                            attempt.set(None);
                                                            revoke.set(Some((name.clone(), key)));
                                                        }
                                                    }>{t("撤销", "Revoke")}</button>
                                                </div>
                                            </details>
                                        })}
                                    </TunnelCard>
                                }
                            }).collect_view()}
                            {if more {
                                view! { <button class="secondary" type="button" disabled=state == LoadState::Loading
                                    on:click=move |_| context.submit.run(DesktopAction::NextTunnelPage)>{t("下一页", "Next page")}</button> }.into_any()
                            } else { ().into_any() }}
                        }.into_any()
                    } else { ().into_any() }}
                </div>
            </section>
        </div>
        <Modal open=Signal::derive(move || editor.with(Option::is_some)) label=t("隧道配置", "Tunnel configuration") close=close_editor drawer=true>
            <form class="service-editor tunnel-draft-editor" on:submit=save>
                <header class="dialog-head">
                    <Glyph icon=Icon::Link />
                    <h2>{move || if editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.record.is_some())) {
                        t("编辑隧道", "Edit tunnel")
                    } else { t("新建隧道", "New tunnel") }}</h2>
                </header>
                <div class="service-editor-body">
                    <fieldset class="service-fields" disabled=move || context.pending() || confirm_close.get()>
                            <label>{t("名称", "Name")}
                                <input id="shell-tunnel-name" required maxlength="128"
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.name.clone()).unwrap_or_default())
                                    on:input=move |event| editor.update(|draft| if let Some(draft) = draft { draft.name = event_target_value(&event); }) />
                            </label>
                            <label>{t("运行在哪台设备", "Host device")}
                                <select id="shell-tunnel-host" required
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.host_id.clone()).unwrap_or_default())
                                    on:change=move |event| editor.update(|draft| if let Some(draft) = draft { draft.host_id = event_target_value(&event); })>
                                    <option value="">{t("选择在线设备", "Choose an online device")}</option>
                                    {move || options(hosts.get(), baseline.with(|draft| draft.as_ref().map(|draft| draft.host_id.clone())), t("当前设备", "Current device"))}
                                </select>
                            </label>
                            <Show when=is_new>
                                <label>{t("内网地址", "Local address")}
                                    <input id="shell-tunnel-new-target" maxlength="64" class="tunnel-local-address"
                                        disabled=move || !new_local_tunnel()
                                        placeholder=move || if new_local_tunnel() { "127.0.0.1:3000" } else {
                                            t("在运行设备上配置", "Set on the host device")
                                        }
                                        prop:value=move || local_address.get() on:input=move |event| local_address.set(event_target_value(&event)) />
                                </label>
                            </Show>
                            <div class="tunnel-draft-choice" role="group" aria-labelledby="tunnel-draft-protocol">
                                <div id="tunnel-draft-protocol">{t("类型", "Type")}</div>
                                <div class="home-segment">
                                {[TunnelProtocol::Https, TunnelProtocol::Tcp, TunnelProtocol::Udp].into_iter().map(|protocol| view! {
                                    <button type="button" aria-pressed=move || editor.with(|draft| draft.as_ref().is_some_and(|draft|
                                        draft.protocol == protocol || (draft.protocol.is_web() && protocol.is_web()))).to_string()
                                        on:click=move |_| editor.update(|draft| if let Some(draft) = draft
                                            && !(draft.protocol.is_web() && protocol.is_web()) {
                                            if draft.protocol.is_web() != protocol.is_web() { draft.ingress.clear(); }
                                            draft.protocol = protocol;
                                        })>{if protocol.is_web() { t("网页 HTTP(S)", "Web HTTP(S)") } else { protocol.label() }}</button>
                                }).collect_view()}
                                </div>
                            </div>
                            <div class="tunnel-draft-choice" role="radiogroup" aria-labelledby="tunnel-draft-access">
                                <div id="tunnel-draft-access">{t("谁可以访问", "Who can access")}</div>
                                <label class="tunnel-access-choice">
                                    <input type="radio" name="tunnel-access" value="private" prop:checked=move || !public_access.get() && !selected_members.get()
                                        on:change=move |_| {
                                            public_access.set(false);
                                            selected_members.set(false);
                                            editor.update(|draft| if let Some(draft) = draft { draft.edge_id.clear(); });
                                        } />
                                    <span><strong>{t("仅我自己", "Only me")}</strong><small>{t("启动时授权当前账号", "Grant this account access at startup")}</small></span>
                                </label>
                                <label class="tunnel-access-choice">
                                    <input type="radio" name="tunnel-access" value="members" prop:checked=move || !public_access.get() && selected_members.get()
                                        on:change=move |_| {
                                            public_access.set(false);
                                            selected_members.set(true);
                                            editor.update(|draft| if let Some(draft) = draft { draft.edge_id.clear(); });
                                        } />
                                    <span><strong>{t("指定成员", "Selected members")}</strong><small>{t("启动后逐一授予账号或设备访问权限", "Grant individual accounts or devices access after startup")}</small></span>
                                </label>
                                <label class="tunnel-access-choice">
                                    <input type="radio" name="tunnel-access" value="public" prop:checked=move || public_access.get()
                                        on:change=move |_| public_access.set(true) />
                                    <span><strong>{t("公网访问", "Public access")}</strong><small>{t("通过公网入口访问，可限制来源", "Use a public endpoint with optional source restrictions")}</small></span>
                                </label>
                            </div>
                            <details class="tunnel-draft-advanced" node_ref=ingress_settings
                                prop:open=move || public_access.get() || web_ingress.get()>
                                <summary><Glyph icon=Icon::ChevronRight />{t("高级：入口、来源与流量上限", "Advanced: ingress, sources and traffic limits")}</summary>
                                <div class="form-section">
                                    <Show when=move || public_access.get()>
                                        <label>{t("公网入口节点", "Public edge")}
                                            <select id="shell-tunnel-edge" required
                                                prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.edge_id.clone()).unwrap_or_default())
                                                on:change=move |event| editor.update(|draft| if let Some(draft) = draft { draft.edge_id = event_target_value(&event); })>
                                                <option value="">{t("选择入口节点", "Choose an edge")}</option>
                                                {move || options(edges.get(), baseline.with(|draft| draft.as_ref().map(|draft| draft.edge_id.clone())), t("当前入口节点", "Current edge"))}
                                            </select>
                                        </label>
                                    </Show>
                                    <Show when=move || web_ingress.get()>
                                        <label>{t("入口协议", "Ingress protocol")}
                                            <select prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.protocol.label()).unwrap_or_default())
                                                on:change=move |event| editor.update(|draft| if let Some(draft) = draft {
                                                    draft.protocol = if event_target_value(&event) == "HTTP" { TunnelProtocol::Http } else { TunnelProtocol::Https };
                                                })>
                                                <option value="HTTP">"HTTP"</option>
                                                <option value="HTTPS">"HTTPS"</option>
                                            </select>
                                        </label>
                                    </Show>
                                    <label>{move || if web_ingress.get() {
                                        t("入口域名", "Ingress hostname")
                                    } else { t("固定端口", "Fixed port") }}
                                        <input id="shell-tunnel-ingress" required maxlength="253"
                                            on:invalid=move |_| {
                                                if let Some(details) = ingress_settings.get_untracked() {
                                                    details.set_open(true);
                                                }
                                            }
                                            prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.ingress.clone()).unwrap_or_default())
                                            on:input=move |event| editor.update(|draft| if let Some(draft) = draft { draft.ingress = event_target_value(&event); }) />
                                    </label>
                                </div>
                            <div class="form-section">
                            <label>{t("允许访问的网络（每行一个 CIDR）", "Allowed networks (one CIDR per line)")}
                                <textarea rows="3" maxlength="2048" placeholder="192.0.2.0/24"
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.allowed_networks.clone()).unwrap_or_default())
                                    on:input=move |event| editor.update(|draft| if let Some(draft) = draft { draft.allowed_networks = event_target_value(&event); })></textarea>
                            </label>
                            <div class="form-columns">
                                <Limit editor label=t("最大连接数", "Maximum connections") max=128.0
                                    read=|draft| f64::from(draft.limits.connections)
                                    set=|draft, value| draft.limits.connections = value as u16 />
                                <Limit editor label=t("速率上限（MiB/s）", "Rate limit (MiB/s)") max=1024.0 decimal=true
                                    read=|draft| draft.limits.bytes_per_second as f64 / 1_048_576.
                                    set=|draft, value| draft.limits.bytes_per_second = (value * 1_048_576.).round() as u64 />
                                <Limit editor label=t("累计流量上限（GiB）", "Total traffic limit (GiB)") max=1024.0 decimal=true
                                    read=|draft| draft.limits.maximum_bytes as f64 / 1_073_741_824.
                                    set=|draft, value| draft.limits.maximum_bytes = (value * 1_073_741_824.).round() as u64 />
                                <Limit editor label=t("空闲超时（秒）", "Idle timeout (seconds)") max=300.0
                                    read=|draft| f64::from(draft.limits.idle_seconds)
                                    set=|draft, value| draft.limits.idle_seconds = value as u16 />
                            </div>
                            </div>
                        </details>
                    </fieldset>
                </div>
                <footer class="dialog-actions">
                    <p class="form-error" role="status">{move || if confirm_close.get() { Some(t("放弃未保存的修改？", "Discard unsaved changes?")) }
                        else { context.problem.get().map(message) }}</p>
                    {move || if confirm_close.get() { view! {
                        <div>
                            <button class="secondary" type="button" on:click=move |_| confirm_close.set(false)>{t("继续编辑", "Keep editing")}</button>
                            <button class="danger" type="button" on:click=move |_| editor.set(None)>{t("放弃修改", "Discard changes")}</button>
                        </div>
                    }.into_any() } else { view! {
                        <div>
                            <button class="secondary" type="button" on:click=move |_| close_editor.run(())>{t("取消", "Cancel")}</button>
                            <button class="primary" type="submit" disabled=move || context.pending() || editor.get() == baseline.get()>
                                {move || if new_local_tunnel() && !local_address.with(String::is_empty) {
                                    t("创建并审阅", "Create and review")
                                } else { t("保存配置", "Save configuration") }}
                            </button>
                        </div>
                    }.into_any() }}
                </footer>
            </form>
        </Modal>
        <Modal open=Signal::derive(move || revoke.with(Option::is_some)) label=t("撤销隧道", "Revoke tunnel") close=close_revoke>
            <h2>{t("撤销此隧道？", "Revoke this tunnel?")}</h2>
            <p>{move || revoke.with(|value| value.as_ref().map(|(name, _)| name.clone()))}</p>
            <p class="form-error" role="status">{move || context.problem.get().map(message)}</p>
            <div class="confirmation-actions">
                <button class="secondary" type="button" on:click=move |_| close_revoke.run(())>{t("取消", "Cancel")}</button>
                <button class="danger" type="button" disabled=move || context.pending() on:click=move |_| {
                    if let Some((_, record)) = revoke.get_untracked() {
                        let token = next_attempt();
                        attempt.set(Some(token));
                        context.submit.run(DesktopAction::RevokeTunnel { attempt: token, record });
                    }
                }>{t("撤销隧道", "Revoke tunnel")}</button>
            </div>
        </Modal>
        <private_proxy::PrivateTunnelsPanel context />
        <TunnelSetupPanel context />
        <private_access::TunnelAccessPanel context />
    }
}

#[component]
fn TunnelSetupPanel(context: Context) -> impl IntoView {
    let setup = Memo::new(move |_| {
        context
            .model
            .with(|model| model.as_ref().and_then(|model| model.tunnel_setup.clone()))
    });
    let setup_id = Memo::new(move |_| setup.with(|setup| setup.as_ref().map(|value| value.id)));
    let protocol = RwSignal::new(TunnelProtocol::Tcp);
    let address = RwSignal::new(String::new());
    let tls_name = RwSignal::new(String::new());
    let space_id = RwSignal::new(String::new());
    let listen_ip = RwSignal::new(String::new());
    let members = RwSignal::new(false);
    Effect::new(move |_| {
        if setup_id.get().is_some() {
            protocol.set(setup.with_untracked(|setup| {
                setup
                    .as_ref()
                    .map_or(TunnelProtocol::Tcp, |view| view.ingress_protocol)
            }));
            address.set(setup.with_untracked(|setup| {
                setup
                    .as_ref()
                    .and_then(|view| view.suggested_address.clone())
                    .unwrap_or_default()
            }));
            tls_name.set(String::new());
            let private =
                setup.with_untracked(|setup| setup.as_ref().and_then(|view| view.private.clone()));
            space_id.set(
                private
                    .as_ref()
                    .and_then(|options| {
                        (options.spaces.len() == 1).then(|| options.spaces[0].id.clone())
                    })
                    .unwrap_or_default(),
            );
            listen_ip.set(
                private
                    .as_ref()
                    .and_then(|options| options.addresses.first())
                    .map(|address| address.id.clone())
                    .unwrap_or_default(),
            );
            members.set(private.is_some_and(|options| options.selected_members));
        }
    });
    let close = UnsyncCallback::new(move |()| {
        if let Some(setup) = setup.get_untracked().filter(|setup| !setup.starting) {
            context
                .submit
                .run(DesktopAction::CloseTunnelSetup { setup: setup.id });
        }
    });
    let preview = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if let Some(setup) = setup
            .get_untracked()
            .filter(|view| !view.pending && !view.save_needed && view.review.is_none())
        {
            let protocol = protocol.get_untracked();
            let target = TunnelTarget {
                protocol,
                address: address.get_untracked().trim().into(),
                tls_name: if protocol == TunnelProtocol::Https {
                    tls_name.get_untracked().trim().into()
                } else {
                    String::new()
                },
                private: setup.private.map(|_| TunnelPrivateTarget {
                    space_id: space_id.get_untracked(),
                    listen_ip: listen_ip.get_untracked(),
                    selected_members: members.get_untracked(),
                }),
            };
            context.submit.run(DesktopAction::PreviewTunnelTarget {
                setup: setup.id,
                target,
            });
        }
    };
    view! {
        <Modal open=Signal::derive(move || setup_id.get().is_some()) label=t("启动隧道", "Start tunnel") close drawer=true>
            <form class="service-editor tunnel-setup-editor" on:submit=preview>
                <header class="dialog-head">
                    <h2>{t("启动隧道", "Start tunnel")}</h2>
                    <p>{move || setup.with(|setup| setup.as_ref().map(|view| view.name.clone()))}</p>
                </header>
                <div class="service-editor-body">
                    {move || setup.get().map(|view| {
                        let setup_id = view.id;
                        let ingress = format!("{} {}", view.ingress_protocol.label(), view.ingress);
                        if let Some(review) = view.review {
                            let networks = if view.source_networks.is_empty() {
                                t("未允许任何来源", "No sources allowed").into()
                            } else { view.source_networks.join(", ") };
                            let transfer = view.limits.maximum_bytes as f64 / 1_048_576.;
                            let rate = view.limits.bytes_per_second as f64 / 1_048_576.;
                            view! {
                                <section class="form-section tunnel-target-review">
                                    <h3>{if review.private.is_some() { t("确认私有隧道", "Review private tunnel") } else { t("确认发布内容", "Review publication") }}</h3>
                                    <dl>
                                        {if let Some(private) = review.private {
                                            view! {
                                                <dt>{t("网络空间", "Network space")}</dt><dd>{private.space_name}</dd>
                                                <dt>{t("监听地址", "Listen address")}</dt><dd><code>{private.listen_ip}</code></dd>
                                                <dt>{t("谁可以访问", "Who can access")}</dt>
                                                <dd>{if private.selected_members { t("启动后逐一授权", "Grant access individually after startup") }
                                                    else { t("仅我自己", "Only me") }}</dd>
                                            }.into_any()
                                        } else {
                                            view! { <dt>{t("访问入口", "Ingress")}</dt><dd>{ingress}</dd> }.into_any()
                                        }}
                                        {view.edge_name.map(|name| view! {
                                            <dt>{t("入口节点", "Edge node")}</dt><dd>{name}</dd>
                                        })}
                                        <dt>{t("内网地址", "Local address")}</dt>
                                        <dd><code>{format!("{} {}", review.protocol.label(), review.address)}</code></dd>
                                        {review.tls_name.map(|name| view! {
                                            <dt>{t("HTTPS 服务器名称", "HTTPS server name")}</dt><dd>{name}</dd>
                                            <dt>{t("本机 CA 证书", "Local CA certificate")}</dt><dd>{view.certificate.clone()}</dd>
                                        })}
                                        {view.private.is_none().then(|| view! {
                                            <dt>{t("允许的来源", "Allowed sources")}</dt><dd>{networks}</dd>
                                        })}
                                        <dt>{t("上限", "Limits")}</dt>
                                        <dd>{format!("{} {} · {rate:.2} MiB/s · {transfer:.2} MiB · {} {}",
                                            view.limits.connections, t("个连接", "connections"), view.limits.idle_seconds, t("秒空闲超时", "s idle timeout"))}</dd>
                                    </dl>
                                </section>
                            }.into_any()
                        } else if view.save_needed {
                            view! {
                                <section class="form-section">
                                    <h3>{t("在本机重新保存", "Save from this device")}</h3>
                                    <p>{t("这个隧道由另一次登录保存。在本机重新保存会使旧批准失效，随后可审阅并批准新的内网目标。",
                                        "This tunnel was saved from another sign-in. Saving here invalidates the previous approval so you can review and approve the local target.")}</p>
                                </section>
                            }.into_any()
                        } else if view.starting {
                            view! { <p role="status">{t("正在启动隧道…", "Starting the tunnel…")}</p> }.into_any()
                        } else {
                            view! {
                                <fieldset class="service-fields" disabled=move || setup.with(|setup| setup.as_ref().is_some_and(|view| view.pending))>
                                    <section class="form-section">
                                        <h3>{t("这台设备上的服务", "Service on this device")}</h3>
                                        <label>{t("内网地址", "Local address")}
                                            <input id="shell-tunnel-target" type="text" placeholder="127.0.0.1:3000" maxlength="64" required
                                                autocomplete="off" spellcheck="false" prop:value=move || address.get()
                                                on:input=move |event| address.set(event_target_value(&event)) />
                                        </label>
                                        {view.private.map(|private| view! {
                                            <label>{t("网络空间", "Network space")}
                                                <select id="shell-tunnel-space" required prop:value=move || space_id.get()
                                                    on:change=move |event| space_id.set(event_target_value(&event))>
                                                    <option value="">{t("选择本机已加入的网络空间", "Choose a network space this device has joined")}</option>
                                                    {private.spaces.into_iter().map(|space| view! {
                                                        <option value=space.id.clone() selected=move || space_id.get() == space.id>{space.name}</option>
                                                    }).collect_view()}
                                                </select>
                                            </label>
                                            <label>{t("监听地址", "Listen address")}
                                                <select id="shell-tunnel-listen" required prop:value=move || listen_ip.get()
                                                    on:change=move |event| listen_ip.set(event_target_value(&event))>
                                                    {private.addresses.into_iter().map(|address| {
                                                        let label = if address.name.is_empty() {
                                                            format!("{} · {}", address.id, t("仅限本机", "This device only"))
                                                        } else {
                                                            format!("{} · {}", address.name, address.id)
                                                        };
                                                        view! { <option value=address.id.clone() selected=move || listen_ip.get() == address.id>{label}</option> }
                                                    }).collect_view()}
                                                </select>
                                            </label>
                                            <label>{t("谁可以访问", "Who can access")}
                                                <select id="shell-tunnel-private-audience" prop:value=move || if members.get() { "members" } else { "self" }
                                                    on:change=move |event| members.set(event_target_value(&event) == "members")>
                                                    <option value="self" selected=move || !members.get()>{t("仅我自己", "Only me")}</option>
                                                    <option value="members" selected=move || members.get()>{t("指定成员", "Selected members")}</option>
                                                </select>
                                            </label>
                                        })}
                                        {view.ingress_protocol.is_web().then(|| view! {
                                            <label>{t("本地服务协议", "Local service protocol")}
                                                <select prop:value=move || protocol.get().label() on:change=move |event| {
                                                    protocol.set(if event_target_value(&event) == "HTTPS" { TunnelProtocol::Https } else { TunnelProtocol::Http });
                                                }>
                                                    <option value="HTTP">"HTTP"</option>
                                                    <option value="HTTPS">"HTTPS"</option>
                                                </select>
                                            </label>
                                        })}
                                        <Show when=move || protocol.get() == TunnelProtocol::Https>
                                            <label>{t("HTTPS 服务器名称", "HTTPS server name")}
                                                <input id="shell-tunnel-tls-name" required maxlength="253" prop:value=move || tls_name.get()
                                                    on:input=move |event| tls_name.set(event_target_value(&event)) />
                                            </label>
                                            <button type="button" class="secondary"
                                                on:click=move |_| context.submit.run(DesktopAction::ChooseTunnelCertificate { setup: setup_id })>
                                                {t("选择本机 CA 证书…", "Choose a local CA certificate…")}
                                            </button>
                                            <p class="muted">{move || setup.with(|setup| setup.as_ref().and_then(|view| view.certificate.clone()))}</p>
                                        </Show>
                                    </section>
                                </fieldset>
                            }.into_any()
                        }
                    })}
                </div>
                <footer class="dialog-actions">
                    <p class="form-error" role="status">{move || setup.with(|setup| setup.as_ref().and_then(|view| view.problem))
                        .or_else(|| context.problem.get()).map(message)}</p>
                    {move || setup.get().map(|view| {
                        let id = view.id;
                        if let Some(review) = view.review {
                            view! { <div>
                                <button class="secondary" type="button" on:click=move |_| context.submit.run(DesktopAction::EditTunnelTarget { setup: id })>
                                    {t("返回编辑", "Back to edit")}
                                </button>
                                <button class="primary" type="button" on:click=move |_| context.submit.run(DesktopAction::StartTunnel { setup: id, review: review.id })>
                                    {t("批准并启动", "Approve and start")}
                                </button>
                            </div> }.into_any()
                        } else if view.save_needed {
                            view! { <div>
                                <button class="secondary" type="button" on:click=move |_| close.run(())>{t("取消", "Cancel")}</button>
                                <button class="primary" type="button" disabled=view.pending on:click=move |_| {
                                    context.submit.run(DesktopAction::SaveTunnelForThisDevice { setup: id });
                                }>{t("在本机重新保存", "Save from this device")}</button>
                            </div> }.into_any()
                        } else {
                            view! { <div>
                                <button class="secondary" type="button" disabled=view.starting on:click=move |_| close.run(())>{t("取消", "Cancel")}</button>
                                <button class="primary" type="submit" disabled=view.pending>
                                    {if view.pending { t("请稍候…", "Please wait…") } else { t("审阅内网目标", "Review local target") }}
                                </button>
                            </div> }.into_any()
                        }
                    })}
                </footer>
            </form>
        </Modal>
    }
}

fn needs_attention(state: TunnelState) -> bool {
    matches!(
        state,
        TunnelState::PendingApproval
            | TunnelState::ApprovalExpired
            | TunnelState::HostOffline
            | TunnelState::Failed
    )
}

fn options(
    mut choices: Vec<Choice>,
    current: Option<String>,
    fallback: &'static str,
) -> impl IntoView {
    if let Some(current) =
        current.filter(|id| !id.is_empty() && !choices.iter().any(|value| value.id == *id))
    {
        choices.push(Choice {
            id: current,
            name: fallback.into(),
        });
    }
    choices
        .into_iter()
        .map(|choice| view! { <option value=choice.id>{choice.name}</option> })
        .collect_view()
}

#[component]
fn Limit(
    editor: RwSignal<Option<TunnelDraft>>,
    label: &'static str,
    max: f64,
    #[prop(optional)] decimal: bool,
    read: fn(&TunnelDraft) -> f64,
    set: fn(&mut TunnelDraft, f64),
) -> impl IntoView {
    view! {
        <label>{label}<input type="number" required min=if decimal { "0" } else { "1" }
            max=max.to_string() step=if decimal { "any" } else { "1" }
            prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| read(draft).to_string()).unwrap_or_default())
            on:change=move |event| {
                if let Ok(value) = event_target_value(&event).parse::<f64>() {
                    editor.update(|draft| if let Some(draft) = draft { set(draft, value); });
                }
            } /></label>
    }
}
