use super::{Api, SdkHandle, devices_page::focus_page_element, search_menu::TunnelSearch};
use leptos::{prelude::*, task::spawn_local};
use nestlink_protocol::api::*;
use nestlink_sdk::{Sdk, SdkError, services::ServicePageWithTraffic};
use nestlink_web::{
    i18n::{sdk_error, text as t},
    localized_format,
};
use nestlink_web_ui::{Glyph, Icon, TunnelTraffic, TunnelTrafficView};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
mod exposure;
mod private_web;

pub(super) const TUNNEL_PAGE_SIZE: u16 = 50;

const MIB: u64 = 1_048_576;
const GIB: u64 = 1_073_741_824;

fn traffic_amount(bytes: u64, unit: u64) -> String {
    (bytes as f64 / unit as f64).to_string()
}

fn traffic_bytes(input: &str, unit: u64) -> Option<u64> {
    let value = input.trim().parse::<f64>().ok()? * unit as f64;
    // The server allows up to 1 TiB. Binary units preserve byte-sized
    // increments in that range, including values entered by older clients.
    if !value.is_finite() || !(0.0..=(1024 * GIB) as f64).contains(&value) {
        return None;
    }
    Some(value.round() as u64)
}

#[cfg(test)]
mod traffic_tests {
    use super::{GIB, MIB, traffic_amount, traffic_bytes};

    #[test]
    fn existing_byte_limits_round_trip_through_the_display_units() {
        for unit in [MIB, GIB] {
            for bytes in [0, 1, 1_048_577, 1_073_741_823, 1024 * GIB] {
                assert_eq!(
                    traffic_bytes(&traffic_amount(bytes, unit), unit),
                    Some(bytes)
                );
            }
        }
    }

    #[test]
    fn fractional_amounts_respect_the_server_limit() {
        assert_eq!(traffic_bytes("512.5", MIB), Some(537_395_200));
        for input in ["-1", "NaN", "inf", "1024.1"] {
            assert_eq!(traffic_bytes(input, GIB), None);
        }
    }
}

#[derive(Clone)]
struct Editor {
    id: String,
    revision: Option<u64>,
    name: String,
    host: String,
    edge: String,
    protocol: String,
    ingress: String,
    sources: String,
    connections: String,
    rate: String,
    bytes: String,
    idle: String,
    saved: Option<ServiceDefinition>,
}
impl Editor {
    fn fingerprint(&self) -> String {
        format!(
            "{:?}",
            (
                &self.name,
                &self.host,
                &self.edge,
                &self.protocol,
                &self.ingress,
                &self.sources,
                &self.connections,
                &self.rate,
                &self.bytes,
                &self.idle
            )
        )
    }

    fn new() -> Self {
        Self {
            id: nestlink_auth::random_id(),
            revision: None,
            name: String::new(),
            host: String::new(),
            edge: String::new(),
            protocol: "tcp".into(),
            ingress: "29100".into(),
            sources: String::new(),
            connections: "8".into(),
            rate: "1".into(),
            bytes: "1".into(),
            idle: "60".into(),
            saved: None,
        }
    }
    fn from_view(view: &ServiceView) -> Self {
        let (protocol, ingress) = match &view.definition.requested_ingress {
            ServiceIngress::Http { hostname } => ("http", hostname.clone()),
            ServiceIngress::Https { hostname } => ("https", hostname.clone()),
            ServiceIngress::Tcp { port } => ("tcp", port.to_string()),
            ServiceIngress::Udp { port } => ("udp", port.to_string()),
        };
        Self {
            id: view.id.clone(),
            revision: Some(view.revision),
            name: view.definition.name.clone(),
            host: view.definition.host_device_id.clone(),
            edge: view.definition.edge_node_id.clone(),
            protocol: protocol.into(),
            ingress,
            sources: view
                .definition
                .allowed_sources
                .iter()
                .map(|v| format!("{}/{}", v.address, v.prefix))
                .collect::<Vec<_>>()
                .join("\n"),
            connections: view.definition.limits.maximum_connections.to_string(),
            rate: traffic_amount(view.definition.limits.bytes_per_second, MIB),
            bytes: traffic_amount(view.definition.limits.maximum_bytes, GIB),
            idle: view.definition.limits.idle_timeout_seconds.to_string(),
            saved: Some(view.definition.clone()),
        }
    }
    fn definition(&self) -> Result<ServiceDefinition, &'static str> {
        let invalid = t(
            "请检查设备、访问入口、允许访问的网络及配额。",
            "Check the device, ingress, allowed networks, and quotas.",
        );
        if !nestlink_protocol::valid_id(&self.host) {
            return Err(t(
                "主机设备：请选择有效设备。",
                "Host device: select a valid device.",
            ));
        }
        if !self.edge.is_empty() && !nestlink_protocol::valid_id(&self.edge) {
            return Err(t(
                "边缘节点：请选择有效节点。",
                "Edge node: select a valid node.",
            ));
        }
        let port_error = t("入口端口：请输入 1–65535。", "Ingress port: enter 1–65535.");
        let quota_error = t(
            "请检查连接数、速率、累计流量和超时。",
            "Check the connection count, rate, total traffic, and timeout.",
        );
        let cidr_error = t(
            "访问来源：每行必须是规范 CIDR 网络地址。",
            "Allowed sources: each line must be a canonical CIDR network.",
        );
        let requested_ingress = match self.protocol.as_str() {
            "http" => ServiceIngress::Http {
                hostname: self.ingress.clone(),
            },
            "https" => ServiceIngress::Https {
                hostname: self.ingress.clone(),
            },
            "tcp" => ServiceIngress::Tcp {
                port: self
                    .ingress
                    .parse::<u16>()
                    .ok()
                    .filter(|v| *v != 0)
                    .ok_or(port_error)?,
            },
            "udp" => ServiceIngress::Udp {
                port: self
                    .ingress
                    .parse::<u16>()
                    .ok()
                    .filter(|v| *v != 0)
                    .ok_or(port_error)?,
            },
            _ => return Err(invalid),
        };
        let mut allowed_sources = Vec::new();
        for line in self
            .sources
            .lines()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if allowed_sources.len() == 32 {
                return Err(invalid);
            }
            let (address, prefix) = line.split_once('/').ok_or(cidr_error)?;
            allowed_sources.push(ServiceSourceNetwork {
                address: address.into(),
                prefix: prefix.parse().map_err(|_| cidr_error)?,
            });
        }
        let definition = ServiceDefinition {
            name: self.name.clone(),
            host_device_id: self.host.clone(),
            edge_node_id: self.edge.clone(),
            requested_ingress,
            allowed_sources,
            limits: ServiceLimits {
                maximum_connections: self.connections.parse().map_err(|_| quota_error)?,
                bytes_per_second: traffic_bytes(&self.rate, MIB).ok_or(quota_error)?,
                maximum_bytes: traffic_bytes(&self.bytes, GIB).ok_or(quota_error)?,
                idle_timeout_seconds: self.idle.parse().map_err(|_| quota_error)?,
            },
        };
        definition.validate().map_err(|_| invalid)?;
        Ok(definition)
    }
    fn reconcile(&mut self, view: &ServiceView) {
        if view.id == self.id
            && view.approval != ServiceApprovalState::Revoked
            && self
                .revision
                .is_none_or(|revision| revision <= view.revision)
            && self
                .definition()
                .is_ok_and(|definition| definition == view.definition)
        {
            self.revision = Some(view.revision);
            self.saved = Some(view.definition.clone());
        }
    }
    fn unchanged(&self) -> bool {
        self.saved.is_some() && self.definition().ok().as_ref() == self.saved.as_ref()
    }
}

enum Command {
    List(Option<String>),
    Save {
        id: String,
        revision: Option<u64>,
        definition: ServiceDefinition,
    },
    Revoke {
        id: String,
        revision: u64,
    },
    StopPublication {
        id: String,
        revision: u64,
    },
}
enum Outcome {
    Page(
        ServicePageWithTraffic,
        Vec<TunnelHost>,
        Vec<(String, String)>,
    ),
    Committed {
        view: Box<ServiceView>,
        page: Result<ServicePageWithTraffic, SdkError>,
    },
    PublicationStopped {
        page: Result<ServicePageWithTraffic, SdkError>,
    },
}

#[derive(Clone)]
struct TunnelHost {
    can_create: bool,
    id: String,
    name: String,
    online: bool,
}

async fn execute(sdk: &Sdk, command: Command) -> Result<Outcome, SdkError> {
    let view = match command {
        Command::List(after) => {
            let page = sdk
                .services_with_traffic(after.as_deref(), TUNNEL_PAGE_SIZE)
                .await?;
            let hosts = sdk
                .devices()
                .await?
                .into_iter()
                .filter(|v| {
                    !v.revoked
                        && v.device
                            .capabilities
                            .iter()
                            .any(|c| c == "host" || c == "tunnel")
                })
                .map(|v| TunnelHost {
                    can_create: v.device.platform != "linux-tui",
                    id: v.device.id,
                    name: v.device.name,
                    online: v.online,
                })
                .collect();
            let nodes = sdk
                .nodes()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|v| {
                    !v.revoked
                        && v.node
                            .roles
                            .contains(&(nestlink_protocol::NodeRole::NodeEdge as i32))
                })
                .map(|v| (v.node.id, v.node.name))
                .collect();
            return Ok(Outcome::Page(page, hosts, nodes));
        }
        Command::StopPublication { id, revision } => {
            sdk.stop_service_publication(&id, revision).await?;
            return Ok(Outcome::PublicationStopped {
                page: sdk.services_with_traffic(None, TUNNEL_PAGE_SIZE).await,
            });
        }
        Command::Save {
            id,
            revision,
            definition,
        } => match revision {
            None => {
                sdk.create_service(&ServiceCreate { id, definition })
                    .await?
            }
            Some(expected_revision) => {
                sdk.update_service(
                    &id,
                    &ServiceUpdate {
                        expected_revision,
                        definition,
                    },
                )
                .await?
            }
        },
        Command::Revoke { id, revision } => sdk.revoke_service(&id, revision).await?,
    };
    Ok(Outcome::Committed {
        view: Box::new(view),
        page: sdk.services_with_traffic(None, TUNNEL_PAGE_SIZE).await,
    })
}
fn authentication_lost(error: &SdkError) -> bool {
    matches!(error, SdkError::SignIn)
        || matches!(error, SdkError::Api(status, _) if status.as_u16() == 401)
}

#[component]
pub(super) fn ServicesPanel(
    api: Api,
    session_revision: RwSignal<u64>,
    refresh: RwSignal<u64>,
    active: Signal<bool>,
    auth_failure: Callback<SdkHandle>,
    search: RwSignal<Option<TunnelSearch>>,
) -> impl IntoView {
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());
    let page = RwSignal::new(None::<ServicePage>);
    let traffic = RwSignal::new(Vec::<ServiceTraffic>::new());
    let set_page = Callback::new(move |value: ServicePageWithTraffic| {
        traffic.set(value.traffic);
        page.set(Some(value.page));
    });
    let hosts = RwSignal::new(Vec::<TunnelHost>::new());
    let filter = RwSignal::new(TunnelFilter::All);
    let tunnel_query = RwSignal::new(String::new());
    let focus_tunnel = StoredValue::new(None::<String>);
    let sharing_service = RwSignal::new(String::new());
    let sharing_open = move || active.get() && sharing_service.with(|id| !id.is_empty());
    let totals = Memo::new(move |_| {
        page.with(|page| {
            page.as_ref().map_or((0, 0, 0), |page| {
                (
                    page.services.len(),
                    page.services
                        .iter()
                        .filter(|service| {
                            hosts.with(|rows| TunnelFilter::Running.matches(service, rows))
                        })
                        .count(),
                    page.services
                        .iter()
                        .filter(|service| {
                            hosts.with(|rows| TunnelFilter::Attention.matches(service, rows))
                        })
                        .count(),
                )
            })
        })
    });
    let edges = RwSignal::new(Vec::<(String, String)>::new());
    let editor = RwSignal::new(None::<Editor>);
    let confirmation = RwSignal::new(None::<ServiceView>);
    let discard = RwSignal::new(false);
    let experimental = RwSignal::new(false);
    let guide = RwSignal::new(false);
    let baseline = RwSignal::new(String::new());
    let editor_close = Callback::new(move |()| {
        if editor.with_untracked(|v| {
            v.as_ref()
                .is_some_and(|v| !v.unchanged() && v.fingerprint() != baseline.get_untracked())
        }) {
            discard.set(true);
        } else {
            editor.set(None);
        }
    });
    let busy = RwSignal::new(false);
    let later_page = RwSignal::new(false);
    let alive = Arc::new(AtomicBool::new(true));
    let owner = alive.clone();
    on_cleanup(move || owner.store(false, Ordering::Release));
    let submit = Callback::new(move |command: Command| {
        if busy.get_untracked() {
            return;
        }
        let Some(sdk) = api.get_value() else {
            return;
        };
        let session = session_revision.get_untracked();
        let alive = alive.clone();
        let write = !matches!(&command, Command::List(_));
        let has_previous = matches!(&command, Command::List(Some(_)));
        busy.set(true);
        error.set(String::new());
        notice.set(String::new());
        spawn_local(async move {
            let result = {
                let sdk = sdk.lock().await;
                // Waiting for another SDK operation must not dispatch an old
                // page's action after navigation, logout or account replacement.
                if !alive.load(Ordering::Acquire) || session_revision.get_untracked() != session {
                    return;
                }
                execute(&sdk, command).await
            };
            if !alive.load(Ordering::Acquire) || session_revision.get_untracked() != session {
                return;
            }
            match result {
                Ok(Outcome::Page(value, host_options, edge_options)) => {
                    later_page.set(has_previous);
                    hosts.set(host_options);
                    edges.set(edge_options);
                    editor.update(|draft| {
                        if let Some(draft) = draft {
                            for view in &value.page.services {
                                draft.reconcile(view);
                            }
                        }
                    });
                    let focus = focus_tunnel
                        .get_value()
                        .filter(|id| value.page.services.iter().any(|service| &service.id == id));
                    focus_tunnel.set_value(None);
                    set_page.run(value);
                    if let Some(id) = focus {
                        focus_page_element(None, format!("tunnel-{id}"));
                    }
                }
                Ok(Outcome::Committed {
                    view,
                    page: refreshed,
                }) => {
                    editor.update(|draft| {
                        if view.approval == ServiceApprovalState::Revoked {
                            if draft.as_ref().is_some_and(|draft| draft.id == view.id) {
                                *draft = None;
                            }
                        } else if let Some(draft) = draft {
                            draft.reconcile(&view);
                        }
                    });
                    notice.set(
                        if view.approval == ServiceApprovalState::Revoked {
                            t("服务配置已撤销。", "Service configuration revoked.")
                        } else {
                            t("配置已保存，入口仍需主机批准和发布就绪。", "Configuration saved. Ingress still requires host approval and a ready publication.")
                        }
                        .into(),
                    );
                    match refreshed {
                        Ok(value) => {
                            later_page.set(false);
                            set_page.run(value);
                        }
                        Err(problem) if authentication_lost(&problem) => {
                            auth_failure.run(sdk);
                            return;
                        }
                        Err(problem) => {
                            let problem = sdk_error(&problem);
                            error.set(nestlink_web::localized_detail!("操作已提交，但目录刷新失败：{}。请刷新目录。", "The operation was submitted, but the catalog refresh failed: {}. Refresh the catalog.", problem));
                        }
                    }
                }
                Ok(Outcome::PublicationStopped { page: refreshed }) => {
                    notice.set(
                        t(
                            "停止已请求；边缘节点正在清理现有连接。",
                            "Stop requested. The edge is draining existing connections.",
                        )
                        .into(),
                    );
                    match refreshed {
                        Ok(value) => {
                            later_page.set(false);
                            set_page.run(value);
                        }
                        Err(problem) if authentication_lost(&problem) => {
                            auth_failure.run(sdk);
                            return;
                        }
                        Err(problem) => {
                            let problem = sdk_error(&problem);
                            error.set(nestlink_web::localized_detail!("停止已提交，但目录刷新失败：{}。请刷新目录。", "Stop was submitted, but the catalog refresh failed: {}. Refresh the catalog.", problem));
                        }
                    }
                }
                Err(problem) if authentication_lost(&problem) => {
                    auth_failure.run(sdk);
                    return;
                }
                Err(problem) => {
                    let known =
                        matches!(&problem, SdkError::Api(status, _) if status.is_client_error());
                    let problem = sdk_error(&problem);
                    error.set(if write && !known {
                        nestlink_web::localized_detail!("未能确认保存或撤销结果：{}。请先刷新；创建草稿保留相同 ID，核实后可重试。", "Could not confirm the save or revocation result: {}. Refresh first; new drafts retain the same ID so you can check before retrying.", problem)
                    } else { problem.to_string() });
                }
            }
            busy.set(false);
        });
    });
    let loaded_refresh = StoredValue::new(None::<u64>);
    Effect::new(move |_| {
        if !active.get() {
            sharing_service.set(String::new());
            return;
        }
        let requested = refresh.get();
        if !busy.get() && loaded_refresh.get_value() != Some(requested) {
            loaded_refresh.set_value(Some(requested));
            let target = search.get_untracked();
            if target.is_some() {
                search.set(None);
                filter.set(TunnelFilter::All);
                tunnel_query.set(String::new());
            }
            focus_tunnel.set_value(target.as_ref().map(|target| target.id.clone()));
            submit.run(Command::List(target.and_then(|target| target.after)));
        }
    });
    let save = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if let Some(value) = editor.get_untracked() {
            if value.revision.is_none()
                && !hosts.with_untracked(|hosts| {
                    hosts
                        .iter()
                        .any(|host| host.id == value.host && host.online && host.can_create)
                })
            {
                error.set(t("请选择在线设备。", "Choose an online device.").into());
                return;
            }
            match value.definition() {
                Ok(definition) => submit.run(Command::Save {
                    id: value.id,
                    revision: value.revision,
                    definition,
                }),
                Err(problem) => error.set(problem.into()),
            }
        }
    };
    view! {
        <super::Feedback error notice />
        <div class="tunnel-workspace">
            <section class="tunnel-directory" aria-label=move || t("服务目录", "Service catalog")>
                <header class="tunnel-heading">
                    <div class="tunnel-heading-title">
                        <h2>{move || t("内网穿透", "Tunnels")}</h2>
                        <p>{move || t("选择主机和入口 → 在主机确认目标 → 查看发布状态。", "Choose host and ingress → Approve the target on the host → Verify status.")}</p>
                    </div>
                    <Show when=move || active.get()>
                        <button type="button" class="secondary refresh-button" disabled=move || busy.get()
                            on:click=move |_| submit.run(Command::List(None))>
                            {move || if busy.get() { t("正在更新…", "Updating…") } else { t("刷新", "Refresh") }}
                        </button>
                    </Show>
                    <button class="primary" type="button" disabled=move || busy.get() on:click=move |_| {
                        let mut draft = Editor::new();
                        hosts.with_untracked(|rows| {
                            let mut online = rows.iter().filter(|host| host.online && host.can_create);
                            if let Some(only) = online.next() && online.next().is_none() {
                                draft.host.clone_from(&only.id);
                            }
                        });
                        baseline.set(draft.fingerprint());
                        editor.set(Some(draft));
                        confirmation.set(None);
                    }><Glyph icon=Icon::Plus />{move || t("新建隧道", "New tunnel")}</button>
                </header>
                <div class="tunnel-tools">
                    <div class="host-filters tunnel-filters" role="group" aria-label=move || t("隧道状态", "Tunnel status")>
                        <button type="button" aria-pressed=move || (filter.get() == TunnelFilter::All).to_string() on:click=move |_| filter.set(TunnelFilter::All)>{move || localized_format!("全部 {}", "All {}", totals.get().0)}</button>
                        <button type="button" aria-pressed=move || (filter.get() == TunnelFilter::Running).to_string() on:click=move |_| filter.set(TunnelFilter::Running)>{move || localized_format!("运行中 {}", "Running {}", totals.get().1)}</button>
                        <button type="button" aria-pressed=move || (filter.get() == TunnelFilter::Attention).to_string() on:click=move |_| filter.set(TunnelFilter::Attention)>{move || localized_format!("需处理 {}", "Needs attention {}", totals.get().2)}</button>
                    </div>
                    <nestlink_web_ui::TunnelSearch query=tunnel_query translate=t />
                </div>
                <div class="tunnel-records" aria-busy=move || busy.get().to_string()>
                    {move || page.get().map(|mut value| {
                        let current = filter.get();
                        let has_services = !value.services.is_empty();
                        let term = tunnel_query.get().trim().to_lowercase();
                        hosts.with(|rows| value.services.retain(|service| {
                            current.matches(service, rows) && (term.is_empty()
                                || service.definition.name.to_lowercase().contains(&term)
                                || ingress_label(&service.definition.requested_ingress).to_lowercase().contains(&term)
                                || rows.iter().any(|host| host.id == service.definition.host_device_id && host.name.to_lowercase().contains(&term)))
                        }));
                        if value.services.is_empty() && has_services {
                            view! { <div class="empty-state"><p>{move || t("本页没有匹配的服务。", "No matching services on this page.")}</p>
                                <button type="button" class="secondary" on:click=move |_| { tunnel_query.set(String::new()); filter.set(TunnelFilter::All); }>{move || t("清除筛选", "Clear filters")}</button></div> }.into_any()
                        } else if value.services.is_empty() {
                        view! { <div class="empty-state"><super::WorkspaceIcon kind=super::Section::Services /><h3>{move || t("尚无穿透服务", "No tunnels yet")}</h3><p>{move || t("仅团队使用？选择私有访问。需要公网入口？请先让管理员配置边缘节点。", "Choose private access for your team. Public access requires a configured edge node.")}</p></div> }.into_any()
                    } else {
                        value.services.into_iter().map(|service| {
                            let usage = traffic.with(|data| data.iter().find_map(|data| {
                                let series = data.series.iter().find(|series| series.service_id == service.id)?;
                                Some(TunnelTraffic {
                                    observed_at_unix_ms: data.observed_at_unix_ms,
                                    coverage_start_unix_ms: data.coverage_start_unix_ms,
                                    bucket_width_ms: data.bucket_width_ms,
                                    buckets: series.buckets.iter().map(|bucket| (bucket.starts_at_unix_ms, bucket.admitted_bytes)).collect(),
                                })
                            }));
                            let edit = service.clone();
                            let revoke = service.clone();
                            let (protocol, style) = match &service.definition.requested_ingress {
                                ServiceIngress::Http { .. } => ("HTTP", "http"),
                                ServiceIngress::Https { .. } => ("HTTPS", "http"),
                                ServiceIngress::Tcp { .. } => ("TCP", "tcp"),
                                ServiceIngress::Udp { .. } => ("UDP", "udp"),
                            };
                            let host = hosts.with(|hosts| hosts.iter().find(|host| host.id == service.definition.host_device_id).cloned());
                            let host_name = host.as_ref().map(|host| host.name.clone()).unwrap_or_else(|| t("设备不可用", "Device unavailable").into());
                            let revoked = service.approval == ServiceApprovalState::Revoked;
                            let sharing_id = service.id.clone();
                            let can_share = service.approval == ServiceApprovalState::ApprovedTarget
                                && service.target_sha256.is_some();
                            let menu = RwSignal::new(false);
                            let running = service.publication == ServicePublicationStatus::Published;
                            let stopping = service.publication == ServicePublicationStatus::Stopping;
                            let waiting = service.approval == ServiceApprovalState::Pending;
                            let terminal = host.as_ref().is_some_and(|device| !device.can_create);
                            let offline = host.is_none_or(|device| !device.online);
                            let is_web = style == "http";
                            let ingress = ingress_label(&service.definition.requested_ingress);
                            let endpoint = running.then_some(ingress);
                            let label = move || {
                                if running { t("运行中", "Running") }
                                else if stopping { t("正在停止", "Stopping") }
                                else if revoked { approval_label(service.approval) }
                                else if waiting && !offline { t("等待主机批准", "Waiting for host approval") }
                                else if offline { t("设备离线", "Device offline") }
                                else { approval_label(service.approval) }
                            };
                            let stop_publication = StoredValue::new((service.id.clone(), service.revision));
                            view! {
                                <article class="tunnel-record" id=format!("tunnel-{}", service.id) tabindex="-1">
                                    <span class=format!("tunnel-protocol {style}")>{protocol}</span>
                                    <div class="tunnel-identity">
                                        <h3 title=service.definition.name.clone()>{service.definition.name.clone()}</h3>
                                        <p><Glyph icon=Icon::Monitor />{host_name}</p>
                                    </div>
                                    <div class="tunnel-address" class:address-empty=!running>
                                        {match endpoint {
                                            Some(address) => {
                                                let copy = address.clone();
                                                let link = address.clone();
                                                view! {
                                                    <code title=address.clone()>{address.clone()}</code>
                                                    {is_web.then(|| view! {
                                                        <super::CopyText value=copy label=Signal::derive(move || t("复制地址", "Copy address")) icon=true />
                                                        <a class="reference-icon-button" href=link target="_blank" rel="noopener noreferrer"
                                                            aria-label=move || t("打开地址", "Open address") title=move || t("打开地址", "Open address")><Glyph icon=Icon::External /></a>
                                                    })}
                                                }.into_any()
                                            }
                                            None => view! { <span>{move || if revoked { t("此配置已撤销", "Configuration revoked") }
                                                else if stopping { t("请稍后刷新", "Refresh in a moment") }
                                                else if terminal { t("请在 Linux 终端新建穿透", "Create a new tunnel in the Linux terminal") }
                                                else if offline { t("请先在主机登录", "Sign in on the host first") }
                                                else if waiting || service.approval == ServiceApprovalState::Invalidated { t("请在主机确认目标并启动", "Approve and start on the host") }
                                                else { t("请在主机上启动", "Start on the host") }}</span> }.into_any(),
                                        }}
                                    </div>
                                    <span class="tunnel-pill" class:running=running class:attention=move || !revoked && !running && (waiting || stopping || offline || service.approval == ServiceApprovalState::Invalidated)><i></i>{label}</span>
                                    <TunnelTrafficView traffic=usage translate=t />
                                    <button class="tunnel-switch" hidden=!running type="button" role="switch" aria-checked=running.to_string()
                                        disabled=move || busy.get() || !running
                                        aria-label=move || t("停止发布", "Stop publication")
                                        title=move || if running { t("停止发布", "Stop publication") } else { t("请在运行设备上启动", "Start on the device") }
                                        on:click=move |_| {
                                            let (id, revision) = stop_publication.get_value();
                                            submit.run(Command::StopPublication { id, revision });
                                        }><span></span></button>
                                    <div class="tunnel-more">
                                        <button type="button" class="tunnel-manage text-button" aria-haspopup="dialog" on:click=move |_| menu.set(true)>{move || t("管理", "Manage")}</button>
                                        <super::TaskDialog open=menu.into() label=Signal::derive(move || t("管理穿透", "Manage tunnel").to_owned())
                                            on_close=Callback::new(move |_| menu.set(false))>
                                            <h2>{service.definition.name.clone()}</h2>
                                            <div class="tunnel-action-list">
                                            <button class="text-button" type="button" disabled=move || busy.get() || revoked on:click=move |_| {
                                                menu.set(false);
                                                let draft = Editor::from_view(&edit);
                                                baseline.set(draft.fingerprint());
                                                editor.set(Some(draft));
                                                confirmation.set(None);
                                            }>{move || t("编辑配置", "Edit configuration")}</button>
                                            <button class="text-button" type="button" disabled=move || busy.get() || !can_share
                                                on:click=move |_| {
                                                    sharing_service.set(sharing_id.clone());
                                                    menu.set(false);
                                                }>{move || t("访问和共享", "Access and sharing")}</button>
                                            <button class="text-button" type="button" disabled=move || busy.get() || revoked on:click=move |_| { menu.set(false); confirmation.set(Some(revoke.clone())); }>{move || t("撤销", "Revoke")}</button>
                                            </div>
                                        </super::TaskDialog>
                                    </div>
                                </article>
                            }
                        }).collect_view().into_any()
                        }
                    })}
                </div>
                <div class="audit-pagination" hidden=move || !later_page.get() && !page.with(|page| page.as_ref().is_some_and(|page| page.more || page.services.len() >= usize::from(TUNNEL_PAGE_SIZE)))>
                    <button class="secondary" type="button" disabled=move || busy.get() on:click=move |_| submit.run(Command::List(None))>{move || t("第一页", "First page")}</button>
                    <button class="secondary" type="button" disabled=move || busy.get() || !page.with(|page| page.as_ref().is_some_and(|page| page.more)) on:click=move |_| {
                        let after = page.with_untracked(|page| page.as_ref().and_then(|page| page.next_id.clone()));
                        submit.run(Command::List(after));
                    }>{move || t("下一页", "Next page")}</button>
                </div>
                <Show when=move || confirmation.with(Option::is_some)>
                    <super::TaskDialog open=Signal::derive(move || confirmation.with(Option::is_some))
                        label=Signal::derive(move || t("撤销此服务？", "Revoke this service?").to_owned())
                        on_close=Callback::new(move |()| confirmation.set(None))>
                    <div class="policy-form">
                        <h3>{move || t("撤销此服务？", "Revoke this service?")}</h3><p>{move || confirmation.with(|v| v.as_ref().map(|v| v.definition.name.clone()).unwrap_or_default())}</p>
                        <p>{move || t("目标批准将失效，恢复使用需要重新配置和批准。", "Target approval will expire. Reconfigure and approve the service before using it again.")}</p>
                        <button class="danger" type="button" disabled=move || busy.get() on:click=move |_| {
                            if let Some(view) = confirmation.get_untracked() { submit.run(Command::Revoke { id: view.id, revision: view.revision }); confirmation.set(None); }
                        }>{move || t("确认撤销", "Confirm revocation")}</button>
                        <button class="secondary" type="button" disabled=move || busy.get() on:click=move |_| confirmation.set(None)>{move || t("取消", "Cancel")}</button>
                    </div>
                    </super::TaskDialog>
                </Show>
            </section>
            <super::TaskDialog open=Signal::derive(sharing_open) drawer=true
                label=Signal::derive(move || t("访问和共享", "Access and sharing").to_owned())
                on_close=Callback::new(move |()| sharing_service.set(String::new()))>
                <Show when=sharing_open>
                    <exposure::ServiceExposurePanel api page selected=sharing_service session_revision auth_failure />
                </Show>
            </super::TaskDialog>
            <button type="button" class="text-button tunnel-experimental" aria-haspopup="dialog" on:click=move |_| experimental.set(true)>{move || t("实验功能", "Experimental features")}</button>
            <super::TaskDialog open=experimental.into() label=Signal::derive(move || t("实验功能", "Experimental features").to_owned())
                on_close=Callback::new(move |_| experimental.set(false))>
                <h2>{move || t("实验功能", "Experimental features")}</h2>
                <private_web::PrivateWebPanel api session_revision auth_failure active />
            </super::TaskDialog>
            <aside class="tunnel-guide" aria-label=move || t("发布流程", "Publishing steps")>
                <button class="text-button" type="button" aria-haspopup="dialog" on:click=move |_| guide.set(true)>{move || t("如何发布服务", "How to publish a service")}</button>
                <super::TaskDialog open=guide.into() label=Signal::derive(move || t("如何发布服务", "How to publish a service").to_owned())
                    on_close=Callback::new(move |_| guide.set(false))>
                <h2>{move || t("如何发布服务", "How to publish a service")}</h2>
                <ol><li><strong>{move || t("配置入口", "Configure ingress")}</strong><p>{move || t("选择已登记的主机、边缘节点和协议。", "Choose a registered host, edge node, and protocol.")}</p></li><li><strong>{move || t("主机确认目标", "Approve the target")}</strong><p>{move || t("在 Windows 客户端选择内网地址并批准。", "Choose and approve the internal address in the Windows client.")}</p></li><li><strong>{move || t("核对发布状态", "Check publication")}</strong><p>{move || t("以服务返回的发布状态为准；保存配置不等于已发布。", "Use the service's reported publication status. Saving a configuration does not publish it.")}</p></li></ol>
                <p class="muted">{move || t("修改配置后，原目标批准会失效。", "Changing a configuration invalidates its previous target approval.")}</p></super::TaskDialog>
                <Show when=move || editor.with(Option::is_some)>
                    <super::TaskDialog open=Signal::derive(move || editor.with(Option::is_some))
                        label=Signal::derive(move || t("入口配置", "Ingress configuration").to_owned()) on_close=editor_close drawer=true>
                    <form class="service-editor" on:submit=save>
                        <header class="dialog-head"><h2>{move || editor.with(|value| if value.as_ref().is_some_and(|value| value.revision.is_some()) { t("编辑穿透服务", "Edit tunnel") } else { t("新建穿透服务", "New tunnel") })}</h2><p>{move || t("保存后，请在主机确认内网目标。", "After saving, approve the internal target on the host.")}</p></header>
                        <div class="service-editor-body">
                        <fieldset class="service-fields" disabled=move || busy.get()>
                            <section class="form-section"><h3>{move || t("服务与主机", "Service and host")}</h3>
                            {field(editor, Field::Name, "服务名称", "Service name", 128)}
                            <label>{move || t("运行设备", "Device")}
                                <select required=true prop:value=move || editor.with(|v| v.as_ref().map(|v| v.host.clone()).unwrap_or_default())
                                    on:change=move |event| editor.update(|v| if let Some(v) = v { v.host = event_target_value(&event); })>
                                    <option value="">{move || t("选择在线设备", "Choose an online device")}</option>
                                    <For each=move || {
                                        let current = editor.with(|v| v.as_ref().map(|v| v.host.clone()));
                                        hosts.with(|hosts| hosts.iter().filter(|host| (host.online && host.can_create) || current.as_ref() == Some(&host.id)).cloned().collect::<Vec<_>>())
                                    } key=|host| host.id.clone() children=move |host| view! { <option value=host.id>{host.name}</option> } />
                                </select>
                            </label>
                            <Show when=move || editor.with(|draft| draft.as_ref().is_some_and(|draft| draft.revision.is_none())) && hosts.with(|rows| !rows.iter().any(|host| host.online && host.can_create))>
                                <p class="connection-note">{move || t("没有在线主机。请先在 Windows 电脑登录并登记，Linux 使用终端向导。", "No eligible host online. Register a Windows PC, or use the Linux terminal wizard.")}</p>
                            </Show>
                            <label>{move || t("访问方式", "Access")}
                                <select prop:value=move || editor.with(|v| v.as_ref().map(|v| v.edge.clone()).unwrap_or_default())
                                    on:change=move |event| editor.update(|v| if let Some(v) = v { v.edge = event_target_value(&event); })>
                                    <option value="">{move || t("私有", "Private")}</option>
                                    <For each=move || edges.get() key=|v| v.0.clone() children=move |(id,name)| view! { <option value=id>{name}</option> } />
                                </select>
                            </label>
                            </section>
                            <section class="form-section"><h3>{move || t("访问入口", "Ingress and access")}</h3>
                            <div class="tunnel-protocol-field">
                                <span id="tunnel-protocol-label">{move || t("类型", "Type")}</span>
                                <div class="home-segment" role="group" aria-labelledby="tunnel-protocol-label">
                                    {["http", "https", "tcp", "udp"].into_iter().map(|protocol| view! {
                                        <button type="button" aria-pressed=move || editor.with(|v| v.as_ref().is_some_and(|v| v.protocol == protocol)).to_string()
                                            on:click=move |_| editor.update(|draft| if let Some(draft) = draft {
                                                let was_web = matches!(draft.protocol.as_str(), "http" | "https");
                                                let is_web = matches!(protocol, "http" | "https");
                                                if was_web != is_web { draft.ingress.clear(); }
                                                draft.protocol = protocol.into();
                                            })>{protocol.to_uppercase()}</button>
                                    }).collect_view()}
                                </div>
                            </div>
                            {field(editor, Field::Ingress, "入口域名或端口", "Ingress domain or port", 253)}
                            <p class="muted">{move || editor.with(|v| if v.as_ref().is_some_and(|v| matches!(v.protocol.as_str(), "http" | "https")) {
                                t("输入入口域名，不要填写协议或网址路径。", "Use the ingress hostname, without a scheme or path.")
                            } else {
                                t("填写分配给入口的端口，内网目标地址稍后在主机上确认。", "Enter the assigned ingress port. Choose the internal address on the host later.")
                            })}</p>
                            </section>
                            <section class="form-section"><h3>{move || t("高级选项", "Advanced options")}</h3>
                            <label>{move || t("允许访问的网络（每行一项）", "Allowed networks (one per line)")}
                                <textarea rows="3" maxlength="2048" placeholder="192.0.2.0/24" prop:value=move || editor.with(|v| v.as_ref().map(|v| v.sources.clone()).unwrap_or_default()) on:input=move |event| editor.update(|v| if let Some(v) = v { v.sources = event_target_value(&event); })></textarea>
                            </label>
                            <div class="form-columns">
                            {field(editor, Field::Connections, "最大连接数", "Maximum connections", 3)}
                            {field(editor, Field::Rate, "速率上限（MiB/s）", "Rate limit (MiB/s)", 24)}
                            {field(editor, Field::Bytes, "累计流量上限（GiB）", "Total traffic limit (GiB)", 24)}
                            {field(editor, Field::Idle, "空闲超时（秒）", "Idle timeout (seconds)", 3)}
                            </div>
                            </section>
                        </fieldset>
                        </div>
                        <footer class="dialog-actions"><p class="form-error" aria-live="polite">{move || editor.with(|value| value.as_ref().and_then(|value| value.definition().err()).unwrap_or(""))}</p><div>
                            <button class="primary" type="submit" disabled=move || busy.get() || editor.with(|v| v.as_ref().is_none_or(Editor::unchanged))>{move || t("保存配置", "Save configuration")}</button>
                            <button class="secondary" type="button" on:click=move |_| editor_close.run(())>{move || t("关闭编辑", "Close editor")}</button>
                        </div></footer>
                    </form>
                    </super::TaskDialog>
                </Show>
            </aside>
            <super::TaskDialog open=Signal::derive(move || discard.get())
                label=Signal::derive(move || t("放弃修改？", "Discard changes?").to_owned())
                on_close=Callback::new(move |()| discard.set(false))>
                <h2>{move || t("放弃未保存的修改？", "Discard unsaved changes?")}</h2>
                <button class="secondary" type="button" on:click=move |_| discard.set(false)>{move || t("继续编辑", "Keep editing")}</button>
                <button class="danger" type="button" on:click=move |_| { editor.set(None); discard.set(false); }>{move || t("放弃修改", "Discard changes")}</button>
            </super::TaskDialog>
        </div>
    }
}

#[derive(Clone, Copy)]
enum Field {
    Name,

    Ingress,
    Connections,
    Rate,
    Bytes,
    Idle,
}
impl Field {
    fn value(self, editor: &mut Editor) -> &mut String {
        match self {
            Self::Name => &mut editor.name,

            Self::Ingress => &mut editor.ingress,
            Self::Connections => &mut editor.connections,
            Self::Rate => &mut editor.rate,
            Self::Bytes => &mut editor.bytes,
            Self::Idle => &mut editor.idle,
        }
    }
}
fn field(
    editor: RwSignal<Option<Editor>>,
    field: Field,
    label: &'static str,
    english_label: &'static str,
    maximum: u16,
) -> impl IntoView {
    let bounds = match field {
        Field::Connections => Some((1.0, 128.0)),
        Field::Rate => Some((1.0 / MIB as f64, 1024.0)),
        Field::Bytes => Some((1.0 / GIB as f64, 1024.0)),
        Field::Idle => Some((1.0, 300.0)),
        _ => None,
    };
    let decimal = matches!(field, Field::Rate | Field::Bytes);
    let invalid = move || {
        editor.with(|value| {
            value.as_ref().is_some_and(|value| {
                bounds.is_some_and(|(min, max)| {
                    field
                        .value(&mut value.clone())
                        .parse::<f64>()
                        .map_or(true, |number| {
                            !(min..=max).contains(&number) || (!decimal && number.fract() != 0.0)
                        })
                })
            })
        })
    };
    view! { <label>{move || t(label, english_label)}<input type=if bounds.is_some() { "number" } else { "text" }
    min=bounds.map(|(min, _)| min.to_string()) max=bounds.map(|(_, max)| max.to_string())
    step=if decimal { "any" } else { "1" } aria-invalid=move || invalid().to_string() maxlength=maximum autocomplete="off" required=true
    prop:value=move || editor.with(|editor| editor.as_ref().map(|value| field.value(&mut value.clone()).clone()).unwrap_or_default())
    on:input=move |event| editor.update(|editor| if let Some(editor) = editor { *field.value(editor) = event_target_value(&event); }) />
    <span class="form-error">{move || if invalid() {
        bounds.map(|(min, max)| if decimal {
            localized_format!("请输入大于 0 且不超过 {} 的数值。", "Enter an amount above 0 and at most {}.", max)
        } else {
            localized_format!("请输入 {}–{} 的整数。", "Enter an integer from {} to {}.", min, max)
        }).unwrap_or_default()
    } else { String::new() }}</span>
    </label> }
}
fn approval_label(state: ServiceApprovalState) -> &'static str {
    match state {
        ServiceApprovalState::Pending => t("等待本机目标批准", "Waiting for local target approval"),
        ServiceApprovalState::ApprovedTarget => t("目标已批准", "Target approved"),
        ServiceApprovalState::Invalidated => t("目标批准已失效", "Target approval invalidated"),
        ServiceApprovalState::Revoked => t("已撤销", "Revoked"),
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum TunnelFilter {
    All,
    Running,
    Attention,
}

impl TunnelFilter {
    fn matches(self, service: &ServiceView, hosts: &[TunnelHost]) -> bool {
        match self {
            Self::All => true,
            Self::Running => service.publication == ServicePublicationStatus::Published,
            Self::Attention => {
                matches!(
                    service.approval,
                    ServiceApprovalState::Pending | ServiceApprovalState::Invalidated
                ) || service.publication == ServicePublicationStatus::Stopping
                    || (service.approval != ServiceApprovalState::Revoked
                        && service.publication != ServicePublicationStatus::Published
                        && !hosts.iter().any(|host| {
                            host.id == service.definition.host_device_id && host.online
                        }))
            }
        }
    }
}

fn ingress_label(ingress: &ServiceIngress) -> String {
    match ingress {
        ServiceIngress::Http { hostname } => format!("http://{hostname}"),
        ServiceIngress::Https { hostname } => format!("https://{hostname}"),
        ServiceIngress::Tcp { port } => format!("TCP {port}"),
        ServiceIngress::Udp { port } => format!("UDP {port}"),
    }
}
