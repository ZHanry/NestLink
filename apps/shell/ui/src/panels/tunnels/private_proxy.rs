use super::super::{Context, Modal, load_notice, next_attempt};
use crate::{message, native::NativeBackend, t};
use leptos::{prelude::*, task::spawn_local};
use nestlink_ui_model::{
    DesktopAction, LoadState, PageView, PrivateTunnel, PrivateTunnelAvailability, TunnelProxyState,
    WorkspacePage,
};

#[component]
pub(super) fn PrivateTunnelsPanel(context: Context) -> impl IntoView {
    let directory = Memo::new(move |_| {
        context.model.with(|model| {
            model.as_ref().and_then(|model| match &model.page {
                PageView::Tunnels {
                    private_services, ..
                } => Some(private_services.clone()),
                _ => None,
            })
        })
    });
    let copied = RwSignal::new(None::<bool>);
    let route_tunnel = RwSignal::new(None::<PrivateTunnel>);
    let copy = UnsyncCallback::new(move |value: String| {
        spawn_local(async move {
            copied.set(Some(NativeBackend::copy(value).await.is_ok()));
        });
    });
    view! {
        <section id="shell-private-tunnels" class="shell-surface" aria-labelledby="shell-private-tunnels-title">
            <header class="shell-private-tunnels-header">
                <h2 id="shell-private-tunnels-title">{t("可访问的私有隧道", "Private tunnels you can access")}</h2>
                <Show when=move || directory.with(|directory| directory.as_ref().is_some_and(|view| view.registered))>
                    <button class="secondary" type="button" disabled=move || context.pending()
                        on:click=move |_| context.submit.run(DesktopAction::LoadPrivateTunnels { next: false })>
                        {t("刷新", "Refresh")}
                    </button>
                </Show>
            </header>
            {move || directory.get().map(|directory| {
                if !directory.registered {
                    return view! {
                        <p class="muted">{t("请先登记本机设备，以查看授权给这台设备的隧道。", "Register this device to see the tunnels it can access.")}</p>
                        <button class="secondary" type="button" on:click=move |_| {
                            context.settings_group.set(nestlink_web_ui::SettingsGroup::LocalSecurity);
                            context.go(WorkspacePage::Settings);
                        }>
                            {t("打开设备设置", "Open device settings")}
                        </button>
                    }.into_any();
                }
                let proxy_busy = directory.proxy.as_ref().is_some_and(|proxy| proxy.state != TunnelProxyState::CleanupFailed);
                let loading = directory.state == LoadState::Loading;
                let empty = directory.state == LoadState::Ready && directory.entries.is_empty();
                view! {
                    {directory.proxy.map(|proxy| {
                        let running = proxy.state == TunnelProxyState::Running;
                        view! {
                            <div id="shell-private-proxy" class="shell-private-proxy">
                                <div class="shell-private-tunnels-header">
                                    <div>
                                        <h3>{proxy.service_name}</h3>
                                        <p role="status" class="muted">{match proxy.state {
                                            TunnelProxyState::Running => t("本机 SOCKS5 代理已开启", "Local SOCKS5 proxy is ready"),
                                            TunnelProxyState::Stopping => t("正在关闭本机代理…", "Closing the local proxy…"),
                                            TunnelProxyState::CleanupFailed => t("本机代理未能确认清理完成。", "Local proxy cleanup could not be confirmed."),
                                        }}</p>
                                        {(!proxy.relay_names.is_empty()).then(|| view! {
                                            <p class="muted">{t("中继", "Relay")}" · "{proxy.relay_names.join(" → ")}</p>
                                        })}
                                    </div>
                                    {running.then(|| view! {
                                        <button class="secondary" type="button" disabled=move || context.pending()
                                            on:click=move |_| {
                                                copied.set(None);
                                                context.submit.run(DesktopAction::StopTunnelProxy {
                                                    attempt: next_attempt(), owner_id: proxy.owner_id.clone(),
                                                });
                                            }>{t("关闭代理", "Close proxy")}</button>
                                    })}
                                </div>
                                {proxy.connection.map(|connection| {
                                    let address = connection.socks_address;
                                    let credentials = connection.credentials_path;
                                    view! {
                                        <dl>
                                            <dt>{t("SOCKS5 地址", "SOCKS5 address")}</dt><dd><code>{address.clone()}</code></dd>
                                            <dt>{t("目标地址", "Destination")}</dt><dd><code>{connection.target}</code></dd>
                                        </dl>
                                        <p class="muted">{t("在客户端填写 SOCKS5 地址和连接配置中的用户名、密码，通过代理解析目标地址。", "Use the SOCKS5 address and the username and password from the connection settings. Resolve the destination through the proxy.")}</p>
                                        <div class="shell-private-proxy-actions">
                                            <button class="secondary" type="button" on:click=move |_| copy.run(address.clone())>
                                                {t("复制代理地址", "Copy proxy address")}
                                            </button>
                                            <button class="secondary" type="button" on:click=move |_| copy.run(credentials.clone())>
                                                {t("复制配置文件路径", "Copy settings file path")}
                                            </button>
                                        </div>
                                        {move || copied.get().map(|success| view! { <p role="status" class="muted">{
                                            if success { t("已复制。", "Copied.") } else { t("无法访问剪贴板。", "Couldn't access the clipboard.") }
                                        }</p> })}
                                    }
                                })}
                            </div>
                        }
                    })}
                    {load_notice(directory.state).map(|notice| view! { <p class="muted" role="status">{notice}</p> })}
                    {empty.then(|| view! {
                        <p class="muted">{t("此设备暂无可访问的私有隧道。", "This device has no private tunnels it can access.")}</p>
                    })}
                    <ul class="shell-private-tunnel-list">
                        {directory.entries.into_iter().map(|tunnel| {
                            let ready = tunnel.availability == PrivateTunnelAvailability::Ready;
                            let direct = directory.routes.as_ref().filter(|routes| routes.key == tunnel.key)
                                .is_none_or(|routes| routes.direct);
                            let direct_key = tunnel.key.clone();
                            let name = tunnel.name.clone();
                            let availability = tunnel.availability;
                            let protocol = tunnel.protocol;
                            view! {
                                <li class="shell-private-tunnel-row">
                                    <div>
                                        <strong>{name}</strong>
                                        <p class="muted">{protocol.label()}" · "{match availability {
                                            PrivateTunnelAvailability::Ready => t("可连接", "Available"),
                                            PrivateTunnelAvailability::Offline => t("主机未运行", "Host offline"),
                                            PrivateTunnelAvailability::QuotaExceeded => t("达到流量上限", "Traffic limit reached"),
                                        }}</p>
                                    </div>
                                    <div class="shell-private-proxy-actions">
                                        <button class="secondary" type="button"
                                            disabled=move || !ready || !direct || proxy_busy || loading || context.pending()
                                            on:click=move |_| {
                                                copied.set(None);
                                                context.submit.run(DesktopAction::StartTunnelProxy {
                                                    attempt: next_attempt(), key: direct_key.clone(), relay_nodes: Vec::new(),
                                                });
                                            }>{t("开启本机代理", "Start local proxy")}</button>
                                        <button class="secondary shell-choose-relay" type="button"
                                            disabled=move || !ready || proxy_busy || loading || context.pending()
                                            on:click=move |_| {
                                                copied.set(None);
                                                route_tunnel.set(Some(tunnel.clone()));
                                                context.submit.run(DesktopAction::LoadPrivateTunnelRoutes { key: tunnel.key.clone() });
                                            }>{t("选择中继", "Choose relay")}</button>
                                    </div>
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                    {(directory.more || directory.later_page).then(|| view! {
                        <div class="shell-private-proxy-actions">
                            {directory.later_page.then(|| view! {
                                <button class="secondary" type="button" disabled=move || loading || context.pending()
                                    on:click=move |_| context.submit.run(DesktopAction::LoadPrivateTunnels { next: false })>
                                    {t("返回第一页", "First page")}
                                </button>
                            })}
                            {directory.more.then(|| view! {
                                <button class="secondary" type="button" disabled=move || loading || context.pending()
                                    on:click=move |_| context.submit.run(DesktopAction::LoadPrivateTunnels { next: true })>
                                    {t("下一页", "Next page")}
                                </button>
                            })}
                        </div>
                    })}
                }.into_any()
            })}
        </section>
        <RelayDrawer context tunnel=route_tunnel />
    }
}

#[component]
fn RelayDrawer(context: Context, tunnel: RwSignal<Option<PrivateTunnel>>) -> impl IntoView {
    let first = RwSignal::new(String::new());
    let second = RwSignal::new(String::new());
    let attempt = RwSignal::new(None);
    let close = UnsyncCallback::new(move |()| {
        tunnel.set(None);
        first.set(String::new());
        second.set(String::new());
        attempt.set(None);
    });
    Effect::new(move |_| {
        if context.finished(attempt.get()) {
            close.run(());
        }
    });
    let routes = Memo::new(move |_| {
        let key = tunnel.with(|tunnel| tunnel.as_ref().map(|tunnel| tunnel.key.clone()));
        context.model.with(|model| {
            let PageView::Tunnels {
                private_services, ..
            } = &model.as_ref()?.page
            else {
                return None;
            };
            let routes = private_services
                .routes
                .as_ref()
                .filter(|routes| Some(&routes.key) == key.as_ref())
                .cloned();
            Some((private_services.route_state, routes))
        })
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if let Some(tunnel) = tunnel.get_untracked() {
            let token = next_attempt();
            attempt.set(Some(token));
            let mut relay_nodes = vec![first.get_untracked()];
            let next = second.get_untracked();
            if !next.is_empty() {
                relay_nodes.push(next);
            }
            context.submit.run(DesktopAction::StartTunnelProxy {
                attempt: token,
                key: tunnel.key,
                relay_nodes,
            });
        }
    };
    view! {
        <Modal open=Signal::derive(move || tunnel.with(Option::is_some)) label=t("选择中继", "Choose relay") close drawer=true>
            <form id="shell-relay-drawer" class="service-editor tunnel-setup-editor" on:submit=submit>
                <header class="dialog-head">
                    <h2>{t("选择中继", "Choose relay")}</h2>
                    <p>{move || tunnel.with(|tunnel| tunnel.as_ref().map(|tunnel| tunnel.name.clone()))}</p>
                </header>
                <div class="service-editor-body">
                    {move || routes.get().map(|(state, routes)| {
                        let Some(routes) = routes.filter(|routes| !routes.relays.is_empty()) else {
                            let notice = load_notice(state).unwrap_or_else(|| t("当前没有可用的中继节点。", "No relays are available."));
                            return view! { <p role="status" class="muted">{notice}</p> }.into_any();
                        };
                        let neighbors = routes.relays.clone();
                        view! {
                            <fieldset class="service-fields" disabled=move || context.pending()>
                                <section class="form-section">
                                    <label>{t("中继节点", "Relay node")}
                                        <select id="shell-relay-first" required prop:value=move || first.get()
                                            on:change=move |event| {
                                                first.set(event_target_value(&event));
                                                second.set(String::new());
                                            }>
                                            <option value="">{t("选择一个节点", "Choose a node")}</option>
                                            {routes.relays.into_iter().map(|relay| view! {
                                                <option value=relay.id.clone() selected=move || first.get() == relay.id>{relay.name}</option>
                                            }).collect_view()}
                                        </select>
                                    </label>
                                    {move || {
                                        let primary = first.get();
                                        let allowed = neighbors.iter().find(|relay| relay.id == primary)?;
                                        let options = neighbors.iter().filter(|relay| allowed.neighbors.contains(&relay.id))
                                            .cloned().collect::<Vec<_>>();
                                        (!options.is_empty()).then(|| view! {
                                            <label>{t("第二个中继节点（可选）", "Second relay node (optional)")}
                                                <select id="shell-relay-second" prop:value=move || second.get()
                                                    on:change=move |event| second.set(event_target_value(&event))>
                                                    <option value="">{t("仅使用一个节点", "Use one node")}</option>
                                                    {options.into_iter().map(|relay| view! {
                                                        <option value=relay.id.clone() selected=move || second.get() == relay.id>{relay.name}</option>
                                                    }).collect_view()}
                                                </select>
                                            </label>
                                        })
                                    }}
                                </section>
                            </fieldset>
                        }.into_any()
                    })}
                </div>
                <footer class="dialog-actions">
                    {move || context.problem.get().map(|problem| view! {
                        <p class="form-error" role="status">{message(problem)}</p>
                    })}
                    <button class="secondary" type="button" on:click=move |_| close.run(())>{t("取消", "Cancel")}</button>
                    <button class="primary" type="submit" disabled=move || context.pending() || first.with(String::is_empty)
                        || routes.with(|routes| routes.as_ref().and_then(|(_, options)| options.as_ref()).is_none())>
                        {t("开启本机代理", "Start local proxy")}
                    </button>
                </footer>
            </form>
        </Modal>
    }
}
