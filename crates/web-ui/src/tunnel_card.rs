use crate::{Glyph, Icon, Translate, TunnelTrafficView};
use leptos::prelude::*;
use nestlink_ui_model::{Tunnel, TunnelProtocol, TunnelState};

#[component]
pub fn TunnelCard(
    tunnel: Tunnel,
    translate: Translate,
    copy: UnsyncCallback<String>,
    #[prop(optional_no_strip)] open_address: Option<UnsyncCallback<()>>,
    #[prop(optional_no_strip)] review: Option<UnsyncCallback<()>>,
    children: Children,
) -> impl IntoView {
    let status = match tunnel.state {
        TunnelState::PendingApproval => translate("等待主机批准", "Awaiting host approval"),
        TunnelState::Unpublished => translate("尚未发布", "Unpublished"),
        TunnelState::Starting => translate("正在启动", "Starting"),
        TunnelState::Running => translate("运行中", "Running"),
        TunnelState::Stopping => translate("正在停止", "Stopping"),
        TunnelState::Failed => translate("发布失败", "Publication failed"),
        TunnelState::ApprovalExpired => translate("需要重新批准", "Approval required"),
        TunnelState::HostOffline => translate("设备离线", "Device offline"),
        TunnelState::Revoked => translate("已撤销", "Revoked"),
    };
    let kind = match tunnel.draft.protocol {
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
        _ => "http",
    };
    let name = tunnel.draft.name;
    let title = name.clone();
    let unpublished = tunnel.address.is_none();
    let private = tunnel.draft.edge_id.is_empty();
    let host = if tunnel.host_name.is_empty() {
        translate("设备不可用", "Device unavailable").into()
    } else {
        tunnel.host_name
    };
    let attention = matches!(
        tunnel.state,
        TunnelState::PendingApproval
            | TunnelState::ApprovalExpired
            | TunnelState::Stopping
            | TunnelState::Failed
    );
    let pending = matches!(
        tunnel.state,
        TunnelState::PendingApproval | TunnelState::ApprovalExpired
    );
    let running_port =
        (tunnel.state == TunnelState::Running && !private && !tunnel.draft.protocol.is_web())
            .then(|| format!("{} {}", tunnel.draft.protocol.label(), tunnel.draft.ingress));
    let host_title = host.clone();
    view! {
        <article class="tunnel-record">
            <span class=format!("tunnel-protocol {kind}")>{tunnel.draft.protocol.label()}</span>
            <div class="tunnel-identity"><h3 title=title>{name}</h3><p>
                <span title=host_title>{host}</span>
                {tunnel.local_address.map(|address| {
                    let target = address.clone();
                    view! { <Glyph icon=Icon::Arrow /><code title=target>{address}</code> }
                })}
            </p></div>
            <div class="tunnel-address" class:address-empty=unpublished>
                {if let Some(address) = tunnel.address {
                    let copied = address.clone();
                    let tooltip = address.clone();
                    view! {
                        <code title=tooltip>{address}</code>
                        <button type="button" class="reference-icon-button" aria-label=translate("复制地址", "Copy address")
                            title=translate("复制地址", "Copy address")
                            on:click=move |_| copy.run(copied.clone())><Glyph icon=Icon::Copy /></button>
                        {open_address.map(|open| view! { <button type="button" class="reference-icon-button"
                            aria-label=translate("在浏览器中打开", "Open in browser")
                            title=translate("在浏览器中打开", "Open in browser")
                            on:click=move |_| open.run(())><Glyph icon=Icon::External /></button> })}
                    }.into_any()
                } else if let Some(port) = running_port {
                    view! { <code>{port}</code> }.into_any()
                } else {
                    view! { <span>{if pending { translate("主机批准后可访问", "Available after host approval") }
                        else if private { translate("私有访问", "Private access") }
                        else { translate("尚未发布", "Unpublished") }}</span> }.into_any()
                }}
            </div>
            {if let Some(review) = review.filter(|_| pending) {
                view! { <button class="tunnel-pill tunnel-review attention" type="button"
                    on:click=move |_| review.run(())><i></i>{status}</button> }.into_any()
            } else {
                view! { <span class="tunnel-pill" class:running=tunnel.state == TunnelState::Running class:attention=attention>
                    <i></i>{status}
                </span> }.into_any()
            }}
            <TunnelTrafficView traffic=tunnel.traffic translate />
            {children()}
        </article>
    }
}
