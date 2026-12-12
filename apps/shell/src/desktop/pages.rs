use super::publication;
use nestlink_app_core::{
    Action, LocalServiceHostStatus, NativeNetworkSettings, Page, Section, Snapshot,
};
use nestlink_protocol::{
    NodeRole,
    api::{
        AuditActor, DeviceView, RemotePasswordView, ServiceApprovalState, ServiceCreate,
        ServiceDefinition, ServiceIngress, ServiceLimits, ServicePublicationStatus,
        ServiceSourceNetwork, ServiceUpdate, ServiceView,
    },
    files::file_session_permission,
};
use nestlink_ui_model::{
    Account, AuditRecord, Choice, ConnectionRecord, DeploymentPolicy, DeploymentPolicySettings,
    LoadState, LocalNetwork, Login, PageView, Problem, Relay, Tunnel, TunnelDraft, TunnelLimits,
    TunnelProtocol, TunnelRecordKey, TunnelState, WorkspacePage,
};
use nestlink_ui_model::{LocalDevice, LocalDeviceState, LocalPassword};

pub(super) fn is_admin(snapshot: &Snapshot) -> bool {
    snapshot
        .principal
        .as_ref()
        .is_some_and(|account| account.is_admin)
}

pub(super) fn local_device(snapshot: &Snapshot) -> LocalDevice {
    if let Some(installation) = &snapshot.installation
        && let Some(devices) = &snapshot.devices.data
    {
        if let Some(device) = devices
            .iter()
            .find(|row| row.device.id == installation.device_id)
        {
            return LocalDevice {
                name: device.device.name.clone(),
                online: device.online && !device.revoked,
                connection_code: connection_code(device),
                password: (!device.revoked)
                    .then(|| password_for(snapshot, &installation.device_id))
                    .flatten()
                    .map(|settings| LocalPassword {
                        active: settings.active && settings.expires_at_unix_ms > now_ms(),
                        expires_at_unix_ms: settings.expires_at_unix_ms,
                    }),
                state: if device.revoked {
                    LocalDeviceState::Revoked
                } else {
                    LocalDeviceState::Registered
                },
            };
        }
        if snapshot.devices.loading.is_none() && snapshot.devices.error.is_none() {
            return LocalDevice {
                name: std::env::var("COMPUTERNAME").unwrap_or_default(),
                state: LocalDeviceState::Unregistered,
                ..LocalDevice::default()
            };
        }
    }
    LocalDevice::default()
}

pub(super) fn connection_code(device: &DeviceView) -> Option<u32> {
    if device.revoked {
        return None;
    }
    device
        .connection_code
        .or_else(|| nestlink_ui_model::device_code(&device.device.id))
}

pub(super) fn password_for<'a>(
    snapshot: &'a Snapshot,
    host: &str,
) -> Option<&'a RemotePasswordView> {
    snapshot
        .remote_password
        .data
        .as_deref()
        .filter(|saved| saved.host_device_id == host)
        .map(|saved| &saved.settings)
}

pub(super) fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| elapsed.as_millis().try_into().ok())
        .unwrap_or(0)
}

pub(super) fn load_local_password(snapshot: &Snapshot) -> Option<Action> {
    let installation = snapshot.installation.as_ref()?;
    let enrolled = snapshot.devices.data.as_ref()?.iter().any(|view| {
        !view.revoked
            && view.device.id == installation.device_id
            && view.device.capabilities.iter().any(|value| value == "host")
    });
    enrolled.then(|| Action::LoadRemotePassword {
        host_device_id: installation.device_id.clone(),
    })
}

pub(super) fn page_reads(snapshot: &Snapshot, page: WorkspacePage) -> Vec<Action> {
    let load = |page| Action::Load { page };
    match page {
        WorkspacePage::Devices => vec![load(Page::Devices)],
        WorkspacePage::Tunnels => [load(Page::Services), load(Page::Spaces)]
            .into_iter()
            .chain(is_admin(snapshot).then(|| load(Page::Nodes)))
            .chain(super::private_proxy::load(snapshot, false).ok())
            .collect(),
        WorkspacePage::Spaces => vec![load(Page::Spaces)],
        WorkspacePage::History => vec![load(Page::Requests)],
        WorkspacePage::Settings => std::iter::once(load(Page::AccountSecurity))
            .chain(load_local_password(snapshot))
            .chain(
                snapshot
                    .installation
                    .as_ref()
                    .map(|local| Action::LoadTrustedDevices {
                        host_device_id: local.device_id.clone(),
                    }),
            )
            .collect(),
        WorkspacePage::Administration if is_admin(snapshot) => vec![
            load(Page::Accounts),
            load(Page::Policy),
            load(Page::Nodes),
            Action::LoadRecentAudit {
                before_sequence: 0,
                limit: 50,
            },
        ],
        WorkspacePage::Administration => Vec::new(),
    }
}

pub(super) fn page_view(snapshot: &Snapshot, page: WorkspacePage) -> PageView {
    match page {
        WorkspacePage::Devices => PageView::Devices,
        WorkspacePage::Tunnels => PageView::Tunnels {
            state: load_state(&snapshot.services),
            rows: snapshot
                .services
                .data
                .iter()
                .flat_map(|page| &page.services)
                .map(|service| {
                    let latest = snapshot
                        .selected_service
                        .data
                        .as_deref()
                        .filter(|selected| {
                            selected.id == service.id && selected.revision >= service.revision
                        });
                    tunnel(snapshot, latest.unwrap_or(service))
                })
                .collect(),
            hosts: eligible_hosts(snapshot),
            edges: edges(snapshot),
            more: snapshot
                .services
                .data
                .as_ref()
                .is_some_and(|page| page.more),
            private_services: super::private_proxy::view(snapshot),
        },
        WorkspacePage::Spaces => super::spaces::page(snapshot),
        WorkspacePage::History => PageView::History {
            state: load_state(&snapshot.requests),
            sessions: Vec::new(),
            entries: snapshot
                .requests
                .data
                .iter()
                .flat_map(|records| records.iter())
                .map(|request| ConnectionRecord {
                    id: request.id.clone(),
                    controller: device_name(snapshot, &request.controller_device_id),
                    host: device_name(snapshot, &request.host_device_id),
                    files_only: file_session_permission(&request.permissions).is_some(),
                    status: request.status.clone(),
                })
                .collect(),
        },
        WorkspacePage::Settings => {
            let security = snapshot.security.data.as_deref();
            PageView::Settings {
                state: load_state(&snapshot.security),
                trusted: snapshot
                    .trusted_devices
                    .data
                    .as_ref()
                    .filter(|list| {
                        snapshot.trusted_devices.error.is_none()
                            && snapshot
                                .installation
                                .as_ref()
                                .is_some_and(|local| local.device_id == list.host_device_id)
                    })
                    .map(|list| {
                        list.devices
                            .iter()
                            .filter(|row| row.active && row.expires_at_unix_ms > now_ms())
                            .map(|row| nestlink_ui_model::TrustedController {
                                device: Choice {
                                    id: row.controller_device_id.clone(),
                                    name: device_name(snapshot, &row.controller_device_id)
                                        .unwrap_or_else(|| row.controller_device_id.clone()),
                                },
                                revision: row.revision,
                                expires_at_unix_ms: row.expires_at_unix_ms,
                            })
                            .collect()
                    }),
                sessions: security
                    .into_iter()
                    .flat_map(|state| &state.sessions)
                    .map(|session| Login {
                        id: session.session_id.clone(),
                        device_name: session.device_name.clone(),
                        client: session.client.clone(),
                        platform: session.platform.clone(),
                        last_used_unix_ms: session
                            .last_active_at
                            .or(session.created_at)
                            .map(|value| value.saturating_mul(1000)),
                        current: session.current,
                    })
                    .collect(),
                can_manage_sessions: security
                    .is_some_and(|state| state.session_management_available),
                local_network: LocalNetwork {
                    revision: snapshot.native_network_revision,
                    use_deployment_stun: snapshot.native_network.use_deployment_stun,
                    pcp_gateway: snapshot
                        .native_network
                        .pcp_gateway
                        .map(|gateway| gateway.to_string()),
                    prefixes: snapshot.native_network.private_network_prefixes.clone(),
                },
                network_saved: snapshot.native_network_durable != Some(false),
            }
        }
        WorkspacePage::Administration if is_admin(snapshot) => PageView::Administration {
            deployment_policy: Some(DeploymentPolicy {
                state: load_state(&snapshot.policy),
                settings: snapshot
                    .policy
                    .data
                    .as_ref()
                    .map(|value| DeploymentPolicySettings {
                        forwarding: value.policy.server_forwarding.clone(),
                        peer_path: value.policy.peer_path_mode.clone(),
                        public_ingress: value.policy.public_ingress.clone(),
                    }),
            }),
            accounts_state: load_state(&snapshot.accounts),
            accounts: snapshot
                .accounts
                .data
                .iter()
                .flat_map(|accounts| accounts.iter())
                .map(|account| Account {
                    name: account.name.clone(),
                    is_admin: account.is_admin,
                    disabled: account.disabled,
                })
                .collect(),
            relays_state: load_state(&snapshot.nodes),
            relays: snapshot
                .nodes
                .data
                .iter()
                .flat_map(|nodes| nodes.iter())
                .map(|node| Relay {
                    name: node.node.name.clone(),
                    revoked: node.revoked,
                })
                .collect(),
            audit_state: load_state(&snapshot.audit),
            audit: snapshot
                .audit
                .data
                .iter()
                .flat_map(|page| &page.entries)
                .map(|entry| AuditRecord {
                    event: entry.event.clone(),
                    actor: actor(snapshot, &entry.actor),
                    at_unix_ms: entry.created_at_unix_ms,
                })
                .collect(),
            more_audit: snapshot.audit.data.as_ref().is_some_and(|page| page.more),
        },
        WorkspacePage::Administration => PageView::Devices,
    }
}

pub(super) fn load_state<T>(section: &Section<T>) -> LoadState {
    if section.loading.is_some() {
        LoadState::Loading
    } else if section.error.is_some() {
        LoadState::Unavailable
    } else if section.data.is_some() {
        LoadState::Ready
    } else {
        LoadState::Loading
    }
}

fn device_name(snapshot: &Snapshot, id: &str) -> Option<String> {
    snapshot
        .devices
        .data
        .as_deref()?
        .iter()
        .find(|view| view.device.id == id)
        .map(|view| view.device.name.clone())
}

fn eligible_hosts(snapshot: &Snapshot) -> Vec<Choice> {
    snapshot
        .devices
        .data
        .iter()
        .flat_map(|devices| devices.iter())
        .filter(|view| {
            !view.revoked
                && view
                    .device
                    .capabilities
                    .iter()
                    .any(|value| value == "host" || value == "tunnel")
                && (view.online
                    || view.device.platform == "linux-tui"
                    || snapshot
                        .installation
                        .as_ref()
                        .is_some_and(|local| local.device_id == view.device.id))
        })
        .map(|view| Choice {
            id: view.device.id.clone(),
            name: view.device.name.clone(),
        })
        .collect()
}

fn edges(snapshot: &Snapshot) -> Vec<Choice> {
    snapshot
        .nodes
        .data
        .iter()
        .flat_map(|nodes| nodes.iter())
        .filter(|view| !view.revoked && view.node.roles.contains(&(NodeRole::NodeEdge as i32)))
        .map(|view| Choice {
            id: view.node.id.clone(),
            name: view.node.name.clone(),
        })
        .collect()
}

pub(super) fn edge_name(snapshot: &Snapshot, edge: &str) -> Option<String> {
    snapshot
        .nodes
        .data
        .as_deref()?
        .iter()
        .find(|node| node.node.id == edge)
        .map(|node| node.node.name.clone())
}

fn actor(snapshot: &Snapshot, actor: &AuditActor) -> Option<String> {
    let account = |id: &str| {
        snapshot
            .accounts
            .data
            .as_deref()?
            .iter()
            .find(|account| account.id == id)
            .map(|account| account.name.clone())
    };
    match actor {
        AuditActor::Management { account_id, .. } => account(account_id),
        AuditActor::Device {
            account_id,
            device_id,
            ..
        }
        | AuditActor::DeviceCredential {
            account_id,
            device_id,
        } => device_name(snapshot, device_id).or_else(|| account(account_id)),
        AuditActor::Node { node_id, .. } => snapshot
            .nodes
            .data
            .as_deref()?
            .iter()
            .find(|node| node.node.id == *node_id)
            .map(|node| node.node.name.clone()),
        _ => None,
    }
}

fn tunnel(snapshot: &Snapshot, service: &ServiceView) -> Tunnel {
    let definition = &service.definition;
    let (protocol, ingress) = publication::ingress(&definition.requested_ingress);
    let local = snapshot
        .local_service_host
        .as_ref()
        .filter(|host| host.service_id == service.id);
    let private_running = definition.edge_node_id.is_empty()
        && snapshot.private_service_directory.data.as_ref().is_some_and(|directory| {
            directory.entries.iter().any(|entry| {
                entry.service_id == service.id
                    && entry.service_revision == service.revision
                    && entry.availability != nestlink_protocol::services::private::PrivateServiceAvailability::Offline
            })
        });
    let online = snapshot.devices.data.as_deref().and_then(|devices| {
        devices
            .iter()
            .find(|item| item.device.id == definition.host_device_id)
            .map(|item| item.online)
    });
    let state = match (
        local.map(|host| host.status),
        service.publication,
        service.approval,
    ) {
        (_, _, ServiceApprovalState::Revoked) => TunnelState::Revoked,
        (Some(LocalServiceHostStatus::Starting), _, _) => TunnelState::Starting,
        (Some(LocalServiceHostStatus::Stopping), _, _) => TunnelState::Stopping,
        (Some(LocalServiceHostStatus::Stopped), ServicePublicationStatus::Published, _) => {
            TunnelState::Stopping
        }
        (Some(LocalServiceHostStatus::Failed), _, _) => TunnelState::Failed,
        (_, ServicePublicationStatus::Published, _) => TunnelState::Running,
        (_, ServicePublicationStatus::Stopping, _) => TunnelState::Stopping,
        (Some(LocalServiceHostStatus::Running), _, _) if definition.edge_node_id.is_empty() => {
            TunnelState::Running
        }
        (Some(LocalServiceHostStatus::Running), _, _) => TunnelState::Starting,
        (_, _, ServiceApprovalState::Pending) => TunnelState::PendingApproval,
        (_, _, ServiceApprovalState::Invalidated) => TunnelState::ApprovalExpired,
        (None, _, ServiceApprovalState::ApprovedTarget) if private_running => TunnelState::Running,
        _ if online == Some(false) => TunnelState::HostOffline,
        _ => TunnelState::Unpublished,
    };
    let traffic = snapshot.service_traffic.iter().find_map(|traffic| {
        let series = traffic
            .series
            .iter()
            .find(|series| series.service_id == service.id)?;
        Some(nestlink_ui_model::TunnelTraffic {
            observed_at_unix_ms: traffic.observed_at_unix_ms,
            coverage_start_unix_ms: traffic.coverage_start_unix_ms,
            bucket_width_ms: traffic.bucket_width_ms,
            buckets: series.buckets.clone(),
        })
    });
    Tunnel {
        traffic,
        draft: TunnelDraft {
            record: Some(TunnelRecordKey {
                id: service.id.clone(),
                revision: service.revision,
            }),
            create_id: String::new(),
            name: definition.name.clone(),
            host_id: definition.host_device_id.clone(),
            edge_id: definition.edge_node_id.clone(),
            protocol,
            ingress,
            allowed_networks: definition
                .allowed_sources
                .iter()
                .map(|network| format!("{}/{}", network.address, network.prefix))
                .collect::<Vec<_>>()
                .join("\n"),
            limits: tunnel_limits(definition.limits),
        },
        host_name: device_name(snapshot, &definition.host_device_id).unwrap_or_default(),
        address: (state == TunnelState::Running)
            .then(|| web_address(service))
            .flatten(),
        local_address: local.map(|host| host.address.clone()),
        can_start: publication::can_start(snapshot, service) && !publication::occupied(snapshot),
        can_stop: can_stop_tunnel(snapshot, service),
        state,
    }
}

pub(super) fn tunnel_limits(limits: ServiceLimits) -> TunnelLimits {
    TunnelLimits {
        connections: limits.maximum_connections,
        bytes_per_second: limits.bytes_per_second,
        maximum_bytes: limits.maximum_bytes,
        idle_seconds: limits.idle_timeout_seconds,
    }
}

pub(super) fn can_stop_tunnel(snapshot: &Snapshot, service: &ServiceView) -> bool {
    snapshot.local_service_host.as_ref().is_some_and(|host| {
        host.service_id == service.id
            && (matches!(
                host.status,
                LocalServiceHostStatus::Starting | LocalServiceHostStatus::Running
            ) || (host.status == LocalServiceHostStatus::Stopped
                && service.publication == ServicePublicationStatus::Published))
    })
}

pub(super) fn local_tunnel_stopped(snapshot: &Snapshot, id: &str) -> bool {
    snapshot
        .local_service_host
        .as_ref()
        .is_some_and(|host| host.service_id == id && host.status == LocalServiceHostStatus::Stopped)
}

pub(super) fn web_address(service: &ServiceView) -> Option<String> {
    let (protocol, hostname) = match &service.definition.requested_ingress {
        ServiceIngress::Http { hostname } => ("http", hostname),
        ServiceIngress::Https { hostname } => ("https", hostname),
        _ => return None,
    };
    (service.publication == ServicePublicationStatus::Published
        && nestlink_protocol::service_plane::publication::service_dns(hostname))
    .then(|| format!("{protocol}://{hostname}"))
}

pub(super) fn find_service<'a>(snapshot: &'a Snapshot, id: &str) -> Option<&'a ServiceView> {
    snapshot
        .services
        .data
        .iter()
        .flat_map(|page| &page.services)
        .chain(snapshot.selected_service.data.as_deref())
        .filter(|service| service.id == id)
        .max_by_key(|service| service.revision)
}

pub(super) fn check_tunnel<'a>(
    snapshot: &'a Snapshot,
    key: &TunnelRecordKey,
) -> Result<&'a ServiceView, Problem> {
    find_service(snapshot, &key.id)
        .filter(|service| {
            service.revision == key.revision && service.approval != ServiceApprovalState::Revoked
        })
        .ok_or(Problem::StaleView)
}

pub(super) fn save_tunnel(snapshot: &Snapshot, draft: TunnelDraft) -> Result<Action, Problem> {
    let original = draft
        .record
        .as_ref()
        .map(|key| check_tunnel(snapshot, key))
        .transpose()?;
    if original.is_none_or(|view| view.definition.host_device_id != draft.host_id)
        && !eligible_hosts(snapshot)
            .iter()
            .any(|host| host.id == draft.host_id)
    {
        return Err(Problem::InvalidTunnel);
    }
    if !draft.edge_id.is_empty()
        && original.is_none_or(|view| view.definition.edge_node_id != draft.edge_id)
        && !edges(snapshot).iter().any(|edge| edge.id == draft.edge_id)
    {
        return Err(Problem::InvalidTunnel);
    }
    if draft.allowed_networks.len() > 2048 {
        return Err(Problem::InvalidTunnel);
    }
    let ingress = draft.ingress.trim();
    let requested_ingress = match draft.protocol {
        TunnelProtocol::Http => ServiceIngress::Http {
            hostname: ingress.into(),
        },
        TunnelProtocol::Https => ServiceIngress::Https {
            hostname: ingress.into(),
        },
        TunnelProtocol::Tcp => ServiceIngress::Tcp {
            port: ingress.parse().map_err(|_| Problem::InvalidTunnel)?,
        },
        TunnelProtocol::Udp => ServiceIngress::Udp {
            port: ingress.parse().map_err(|_| Problem::InvalidTunnel)?,
        },
    };
    let allowed_sources = draft
        .allowed_networks
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (address, prefix) = line.split_once('/').ok_or(Problem::InvalidTunnel)?;
            Ok(ServiceSourceNetwork {
                address: address.into(),
                prefix: prefix.parse().map_err(|_| Problem::InvalidTunnel)?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let definition = ServiceDefinition {
        name: draft.name.trim().into(),
        host_device_id: draft.host_id,
        edge_node_id: draft.edge_id,
        requested_ingress,
        allowed_sources,
        limits: ServiceLimits {
            maximum_connections: draft.limits.connections,
            bytes_per_second: draft.limits.bytes_per_second,
            maximum_bytes: draft.limits.maximum_bytes,
            idle_timeout_seconds: draft.limits.idle_seconds,
        },
    };
    definition.validate().map_err(|_| Problem::InvalidTunnel)?;
    if let Some(record) = draft.record {
        return Ok(Action::UpdateService {
            service_id: record.id,
            update: ServiceUpdate {
                expected_revision: record.revision,
                definition,
            },
        });
    }
    if !nestlink_protocol::valid_id(&draft.create_id) {
        return Err(Problem::InvalidTunnel);
    }
    if let Some(view) = find_service(snapshot, &draft.create_id) {
        if view.definition == definition && view.approval != ServiceApprovalState::Revoked {
            return Ok(Action::InspectService {
                service_id: draft.create_id,
            });
        }
        return Err(Problem::StaleView);
    }
    Ok(Action::CreateService {
        create: ServiceCreate {
            id: draft.create_id,
            definition,
        },
    })
}

pub(super) fn check_login(snapshot: &Snapshot, id: &str) -> Result<(), Problem> {
    snapshot
        .security
        .data
        .as_ref()
        .filter(|state| state.session_management_available)
        .and_then(|state| {
            state
                .sessions
                .iter()
                .find(|session| session.session_id == id && !session.current)
        })
        .map(|_| ())
        .ok_or(Problem::StaleView)
}

pub(super) fn local_network(
    snapshot: &Snapshot,
    draft: LocalNetwork,
) -> Result<NativeNetworkSettings, Problem> {
    if draft.revision != snapshot.native_network_revision {
        return Err(Problem::StaleView);
    }
    if draft.prefixes.len() > 32
        || draft.prefixes.iter().any(|prefix| prefix.len() > 64)
        || draft
            .pcp_gateway
            .as_ref()
            .is_some_and(|gateway| gateway.len() > 15)
    {
        return Err(Problem::InvalidNetwork);
    }
    let mut settings = snapshot.native_network.clone();
    settings.use_deployment_stun = draft.use_deployment_stun;
    settings.private_network_prefixes = draft.prefixes;
    settings.pcp_gateway = draft
        .pcp_gateway
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|_| Problem::InvalidNetwork)?;
    settings.validate().map_err(|_| Problem::InvalidNetwork)?;
    Ok(settings)
}
