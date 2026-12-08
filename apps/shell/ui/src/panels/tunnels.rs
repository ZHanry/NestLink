use super::{Context, Modal, load_notice, next_attempt};
use crate::{
    message,
    native::{self, NativeBackend},
    t,
};
use leptos::{html, prelude::*, task::spawn_local};
use nestlink_ui_model::{
    Choice, DesktopAction, LoadState, PageView, TunnelDraft, TunnelProtocol, TunnelRecordKey,
    TunnelState,
};
use nestlink_web_ui::{Glyph, Icon, TunnelCard};

#[component]
pub(super) fn Tunnels(context: Context) -> impl IntoView {
    let filter = RwSignal::new(0u8);
    let editor = RwSignal::new(None::<TunnelDraft>);
    let baseline = RwSignal::new(None::<TunnelDraft>);
    let revoke = RwSignal::new(None::<(String, TunnelRecordKey)>);
    let attempt = RwSignal::new(None::<u32>);
    let confirm_close = RwSignal::new(false);
    let copied = RwSignal::new(None::<bool>);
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
        baseline.set(Some(draft.clone()));
        editor.set(Some(draft));
    });
    let close_editor = UnsyncCallback::new(move |()| {
        if !context.pending() {
            if editor.get_untracked() == baseline.get_untracked() {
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
        if context.finished(attempt.get()) {
            editor.set(None);
            revoke.set(None);
            attempt.set(None);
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
                {move || copied.get().map(|copied| view! { <p class="muted" role="status">{if copied {
                    t("已复制入口地址。", "Ingress address copied.")
                } else { t("无法访问剪贴板。", "Couldn't access the clipboard.") }}</p> })}
                <div class="tunnel-records">
                    {move || if let Some((state, mut rows, more)) = directory.get() {
                        let selection = filter.get();
                        rows.retain(|row| match selection {
                            1 => row.state == TunnelState::Running,
                            2 => needs_attention(row.state),
                            _ => true,
                        });
                        view! {
                            {load_notice(state).map(|notice| view! { <p role="status" class="muted">{notice}</p> })}
                            {if rows.is_empty() && state == LoadState::Ready {
                                view! { <div class="empty-state"><Glyph icon=Icon::Link />
                                    <h2>{if selection == 0 { t("尚无穿透服务", "No tunnels yet") } else { t("没有匹配的隧道", "No matching tunnels") }}</h2>
                                    {if selection != 0 { view! { <button class="secondary" type="button" on:click=move |_| filter.set(0)>{t("查看全部", "View all")}</button> }.into_any() }
                                    else { ().into_any() }}
                                </div> }.into_any()
                            } else { ().into_any() }}
                            {rows.into_iter().map(|row| {
                                let draft = row.draft.clone();
                                let name = draft.name.clone();
                                let key = draft.record.clone();
                                let manageable = row.state != TunnelState::Revoked;
                                let menu = NodeRef::<html::Details>::new();
                                view! {
                                    <TunnelCard tunnel=row translate=t copy>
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
            <form class="service-editor" on:submit=save>
                <header class="dialog-head">
                    <h2>{move || if editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.record.is_some())) {
                        t("编辑隧道", "Edit tunnel")
                    } else { t("新建隧道", "New tunnel") }}</h2>
                    <p>{t("保存配置后，由运行设备批准本地目标。", "After saving the configuration, approve its local target on the host.")}</p>
                </header>
                <div class="service-editor-body">
                    <fieldset class="service-fields" disabled=move || context.pending() || confirm_close.get()>
                        <section class="form-section">
                            <h3>{t("服务与主机", "Service and host")}</h3>
                            <label>{t("服务名称", "Service name")}
                                <input id="shell-tunnel-name" required maxlength="128"
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.name.clone()).unwrap_or_default())
                                    on:input=move |event| editor.update(|draft| if let Some(draft) = draft { draft.name = event_target_value(&event); }) />
                            </label>
                            <label>{t("运行设备", "Device")}
                                <select id="shell-tunnel-host" required
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.host_id.clone()).unwrap_or_default())
                                    on:change=move |event| editor.update(|draft| if let Some(draft) = draft { draft.host_id = event_target_value(&event); })>
                                    <option value="">{t("选择在线设备", "Choose an online device")}</option>
                                    {move || options(hosts.get(), baseline.with(|draft| draft.as_ref().map(|draft| draft.host_id.clone())), t("当前设备", "Current device"))}
                                </select>
                            </label>
                            <label>{t("访问入口", "Access")}
                                <select id="shell-tunnel-edge"
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.edge_id.clone()).unwrap_or_default())
                                    on:change=move |event| editor.update(|draft| if let Some(draft) = draft { draft.edge_id = event_target_value(&event); })>
                                    <option value="">{t("私有", "Private")}</option>
                                    {move || options(edges.get(), baseline.with(|draft| draft.as_ref().map(|draft| draft.edge_id.clone())), t("当前入口节点", "Current edge"))}
                                </select>
                            </label>
                        </section>
                        <section class="form-section">
                            <h3>{t("入口类型", "Ingress type")}</h3>
                            <div class="home-segment" role="group" aria-label=t("协议", "Protocol")>
                                {[TunnelProtocol::Http, TunnelProtocol::Https, TunnelProtocol::Tcp, TunnelProtocol::Udp].into_iter().map(|protocol| view! {
                                    <button type="button" aria-pressed=move || editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.protocol == protocol)).to_string()
                                        on:click=move |_| editor.update(|draft| if let Some(draft) = draft {
                                            if draft.protocol.is_web() != protocol.is_web() { draft.ingress.clear(); }
                                            draft.protocol = protocol;
                                        })>{protocol.label()}</button>
                                }).collect_view()}
                            </div>
                            <label>{move || if editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.protocol.is_web())) {
                                t("入口域名", "Ingress hostname")
                            } else { t("入口端口", "Ingress port") }}
                                <input id="shell-tunnel-ingress" required maxlength="253"
                                    prop:value=move || editor.with(|draft| draft.as_ref().map(|draft| draft.ingress.clone()).unwrap_or_default())
                                    on:input=move |event| editor.update(|draft| if let Some(draft) = draft { draft.ingress = event_target_value(&event); }) />
                            </label>
                        </section>
                        <details class="form-section"><summary>{t("高级选项", "Advanced options")}</summary>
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
                            <button class="primary" type="submit" disabled=move || context.pending() || editor.get() == baseline.get()>{t("保存配置", "Save configuration")}</button>
                            <button class="secondary" type="button" on:click=move |_| close_editor.run(())>{t("关闭编辑", "Close editor")}</button>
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
    }
}

fn needs_attention(state: TunnelState) -> bool {
    matches!(
        state,
        TunnelState::PendingApproval | TunnelState::ApprovalExpired | TunnelState::HostOffline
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
