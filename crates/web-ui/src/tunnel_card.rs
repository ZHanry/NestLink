use crate::{Glyph, Icon, Translate};
use leptos::prelude::*;
use nestlink_ui_model::{Tunnel, TunnelProtocol, TunnelState};

#[component]
pub fn TunnelCard(
    tunnel: Tunnel,
    translate: Translate,
    copy: UnsyncCallback<String>,
    children: Children,
) -> impl IntoView {
    let status = match tunnel.state {
        TunnelState::PendingApproval => translate("等待主机批准", "Awaiting host approval"),
        TunnelState::Unpublished => translate("尚未发布", "Unpublished"),
        TunnelState::Running => translate("运行中", "Running"),
        TunnelState::Stopping => translate("正在停止", "Stopping"),
        TunnelState::ApprovalExpired => translate("需要重新批准", "Approval required"),
        TunnelState::HostOffline => translate("设备离线", "Device offline"),
        TunnelState::Revoked => translate("已撤销", "Revoked"),
    };
    let kind = match tunnel.draft.protocol {
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
        _ => "http",
    };
    let has_web_address = tunnel.draft.protocol.is_web();
    let name = tunnel.draft.name;
    let title = name.clone();
    let unpublished = tunnel.address.is_none();
    let host = if tunnel.host_name.is_empty() {
        translate("设备不可用", "Device unavailable").into()
    } else {
        tunnel.host_name
    };
    let attention = matches!(
        tunnel.state,
        TunnelState::PendingApproval | TunnelState::ApprovalExpired | TunnelState::Stopping
    );
    view! {
        <article class="tunnel-record">
            <span class=format!("tunnel-protocol {kind}")>{tunnel.draft.protocol.label()}</span>
            <div class="tunnel-identity"><h3 title=title>{name}</h3><p><Glyph icon=Icon::Monitor />{host}</p></div>
            <div class="tunnel-address" class:address-empty=unpublished>
                {if let Some(address) = tunnel.address {
                    let copied = address.clone();
                    let tooltip = address.clone();
                    view! {
                        <code title=tooltip>{address}</code>
                        {has_web_address.then(|| view! { <button type="button" class="reference-icon-button" aria-label=translate("复制地址", "Copy address")
                            title=translate("复制地址", "Copy address")
                            on:click=move |_| copy.run(copied.clone())><Glyph icon=Icon::Copy /></button> })}
                    }.into_any()
                } else {
                    view! { <span>{translate("尚未发布", "Unpublished")}</span> }.into_any()
                }}
            </div>
            <span class="tunnel-pill" class:running=tunnel.state == TunnelState::Running class:attention=attention>
                <i></i>{status}
            </span>
            {children()}
        </article>
    }
}
