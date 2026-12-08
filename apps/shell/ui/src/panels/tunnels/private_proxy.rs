use super::super::{Context, load_notice, next_attempt};
use crate::{native::NativeBackend, t};
use leptos::{prelude::*, task::spawn_local};
use nestlink_ui_model::{
    DesktopAction, LoadState, PageView, PrivateTunnelAvailability, TunnelProxyState, WorkspacePage,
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
                        <button class="secondary" type="button" on:click=move |_| context.go(WorkspacePage::Settings)>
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
                            view! {
                                <li class="shell-private-tunnel-row">
                                    <div>
                                        <strong>{tunnel.name}</strong>
                                        <p class="muted">{tunnel.protocol.label()}" · "{match tunnel.availability {
                                            PrivateTunnelAvailability::Ready => t("可连接", "Available"),
                                            PrivateTunnelAvailability::Offline => t("主机未运行", "Host offline"),
                                            PrivateTunnelAvailability::QuotaExceeded => t("达到流量上限", "Traffic limit reached"),
                                        }}</p>
                                    </div>
                                    <button class="secondary" type="button"
                                        disabled=move || !ready || proxy_busy || loading || context.pending()
                                        on:click=move |_| {
                                            copied.set(None);
                                            context.submit.run(DesktopAction::StartTunnelProxy { attempt: next_attempt(), key: tunnel.key.clone() });
                                        }>{t("开启本机代理", "Start local proxy")}</button>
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
    }
}
