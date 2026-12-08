use super::{pages, publication};
use nestlink_app_core::{Action, PrivateServiceProxySelection, PrivateServiceProxyState, Snapshot};
use nestlink_protocol::services::private::{
    PrivateServiceAvailability, PrivateServiceRouteOptions,
};
use nestlink_ui_model::{
    LocalDeviceState, PrivateTunnel, PrivateTunnelAvailability, PrivateTunnelKey,
    PrivateTunnelRoutes, PrivateTunnels, Problem, TunnelProxy, TunnelProxyConnection,
    TunnelProxyState, TunnelRelay,
};

fn registered(snapshot: &Snapshot) -> bool {
    pages::local_device(snapshot).state == LocalDeviceState::Registered
}

pub(super) fn load(snapshot: &Snapshot, next: bool) -> Result<Action, Problem> {
    if !registered(snapshot) {
        return Err(Problem::StaleView);
    }
    let after_id = if next {
        Some(
            snapshot
                .private_service_directory
                .data
                .as_ref()
                .and_then(|directory| directory.next_id.clone())
                .ok_or(Problem::StaleView)?,
        )
    } else {
        None
    };
    Ok(Action::LoadPrivateServices { after_id })
}

fn selection(
    snapshot: &Snapshot,
    key: PrivateTunnelKey,
    relay_nodes: Vec<String>,
) -> Result<PrivateServiceProxySelection, Problem> {
    if snapshot.private_service_directory.loading.is_some()
        || snapshot
            .private_service_proxy
            .as_ref()
            .is_some_and(|proxy| proxy.state != PrivateServiceProxyState::CleanupFailed)
    {
        return Err(Problem::Busy);
    }
    let directory = snapshot
        .private_service_directory
        .data
        .as_ref()
        .ok_or(Problem::StaleView)?;
    if !directory.entries.iter().any(|entry| {
        entry.service_id == key.service_id
            && entry.service_revision == key.service_revision
            && entry.exposure_revision == key.exposure_revision
            && entry.availability == PrivateServiceAvailability::Ready
    }) {
        return Err(Problem::StaleView);
    }
    Ok(PrivateServiceProxySelection {
        service_id: key.service_id,
        service_revision: key.service_revision,
        exposure_revision: key.exposure_revision,
        after_id: directory.after_id.clone(),
        relay_nodes,
    })
}

pub(super) fn load_routes(snapshot: &Snapshot, key: PrivateTunnelKey) -> Result<Action, Problem> {
    Ok(Action::LoadPrivateServiceRoutes {
        selection: selection(snapshot, key, Vec::new())?,
    })
}

pub(super) fn start(
    snapshot: &Snapshot,
    key: PrivateTunnelKey,
    relay_nodes: Vec<String>,
) -> Result<Action, Problem> {
    let routes = ready_routes(snapshot).filter(|routes| {
        key.service_id == routes.service_id
            && key.service_revision == routes.service_revision
            && key.exposure_revision == routes.exposure_revision
    });
    let valid = match (relay_nodes.as_slice(), routes) {
        ([], routes) => routes.is_none_or(|routes| routes.direct),
        ([first], Some(routes)) => routes.relays.iter().any(|relay| &relay.node_id == first),
        ([first, second], Some(routes)) => routes
            .relays
            .iter()
            .any(|relay| &relay.node_id == first && relay.neighbors.contains(second)),
        _ => false,
    };
    if !valid {
        return Err(Problem::StaleView);
    }
    Ok(Action::StartPrivateServiceProxy {
        selection: selection(snapshot, key, relay_nodes)?,
    })
}

fn ready_routes(snapshot: &Snapshot) -> Option<&PrivateServiceRouteOptions> {
    let section = &snapshot.private_service_routes;
    section.data.as_deref().filter(|routes| {
        section.error.is_none() && section.loading.is_none() && routes.selected.is_none()
    })
}

pub(super) fn view(snapshot: &Snapshot) -> PrivateTunnels {
    let directory = snapshot.private_service_directory.data.as_ref();
    PrivateTunnels {
        registered: registered(snapshot),
        state: pages::load_state(&snapshot.private_service_directory),
        entries: directory
            .into_iter()
            .flat_map(|directory| &directory.entries)
            .map(|entry| PrivateTunnel {
                key: PrivateTunnelKey {
                    service_id: entry.service_id.clone(),
                    service_revision: entry.service_revision,
                    exposure_revision: entry.exposure_revision,
                },
                name: entry.name.clone(),
                protocol: publication::ingress(&entry.ingress).0,
                availability: match entry.availability {
                    PrivateServiceAvailability::Ready => PrivateTunnelAvailability::Ready,
                    PrivateServiceAvailability::Offline => PrivateTunnelAvailability::Offline,
                    PrivateServiceAvailability::QuotaExceeded => {
                        PrivateTunnelAvailability::QuotaExceeded
                    }
                },
            })
            .collect(),
        more: directory.is_some_and(|directory| directory.next_id.is_some()),
        later_page: directory.is_some_and(|directory| directory.after_id.is_some()),
        route_state: pages::load_state(&snapshot.private_service_routes),
        routes: ready_routes(snapshot).map(|routes| PrivateTunnelRoutes {
            key: PrivateTunnelKey {
                service_id: routes.service_id.clone(),
                service_revision: routes.service_revision,
                exposure_revision: routes.exposure_revision,
            },
            direct: routes.direct,
            relays: routes
                .relays
                .iter()
                .map(|relay| TunnelRelay {
                    id: relay.node_id.clone(),
                    name: relay.name.clone(),
                    neighbors: relay.neighbors.clone(),
                })
                .collect(),
        }),
        proxy: snapshot
            .private_service_proxy
            .as_ref()
            .map(|proxy| TunnelProxy {
                owner_id: proxy.owner_id.clone(),
                service_name: proxy.service_name.clone(),
                relay_names: proxy.relay_names.clone(),
                state: match proxy.state {
                    PrivateServiceProxyState::Running => TunnelProxyState::Running,
                    PrivateServiceProxyState::Stopping => TunnelProxyState::Stopping,
                    PrivateServiceProxyState::CleanupFailed => TunnelProxyState::CleanupFailed,
                },
                connection: proxy
                    .connection
                    .as_ref()
                    .map(|connection| TunnelProxyConnection {
                        socks_address: connection.socks_address.to_string(),
                        target: format!("{}:{}", connection.target_host, connection.target_port),
                        credentials_path: display_path(&connection.credentials_path),
                    }),
            }),
    }
}

fn display_path(path: &std::path::Path) -> String {
    let path = path.to_string_lossy();
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned()
    }
}
