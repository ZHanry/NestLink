use super::{pages, publication};
use nestlink_app_core::{Action, PrivateServiceProxySelection, PrivateServiceProxyState, Snapshot};
use nestlink_protocol::services::private::PrivateServiceAvailability;
use nestlink_ui_model::{
    LocalDeviceState, PrivateTunnel, PrivateTunnelAvailability, PrivateTunnelKey, PrivateTunnels,
    Problem, TunnelProxy, TunnelProxyConnection, TunnelProxyState,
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

pub(super) fn start(snapshot: &Snapshot, key: PrivateTunnelKey) -> Result<Action, Problem> {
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
    Ok(Action::StartPrivateServiceProxy {
        selection: PrivateServiceProxySelection {
            service_id: key.service_id,
            service_revision: key.service_revision,
            exposure_revision: key.exposure_revision,
            after_id: directory.after_id.clone(),
        },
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
        proxy: snapshot
            .private_service_proxy
            .as_ref()
            .map(|proxy| TunnelProxy {
                owner_id: proxy.owner_id.clone(),
                service_name: proxy.service_name.clone(),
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
