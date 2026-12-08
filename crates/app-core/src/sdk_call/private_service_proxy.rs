use super::{DispatchFence, Failure, FailureKind, read, spaces::bounded};
use crate::{
    NativeSessionConfig, PrivateServiceDirectory, PrivateServiceDirectoryEntry,
    PrivateServiceProxyConnection, PrivateServiceProxySelection, PrivateServiceProxyState,
    PrivateServiceProxyView,
};
use nestlink_protocol::{
    api::{Principal, ServiceIngress},
    services::private::{
        PrivateServiceAvailability, PrivateServiceRouteOptions, PrivateServiceRouteQuery,
    },
};
use nestlink_sdk::{
    DeviceIdentity, Sdk,
    services::{
        LocalProxyError, LocalProxyServiceChoice, LocalServiceProxy, PrivateServiceRelayPolicy,
    },
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PAGE_SIZE: u16 = 32;
const TARGET_HOST: &str = "tunnel.nestlink.internal";

pub(crate) struct PrivateServiceProxyOwner {
    pub(crate) runtime: LocalServiceProxy,
    pub(crate) view: PrivateServiceProxyView,
    pub(crate) principal: Principal,
    pub(crate) generation: u64,
}

pub(super) async fn directory(
    sdk: &Sdk,
    identity: &DeviceIdentity,
    after_id: Option<String>,
    fence: &DispatchFence,
) -> Result<PrivateServiceDirectory, Failure> {
    let page = read(
        sdk.private_services(&identity.device_id, after_id.as_deref(), PAGE_SIZE),
        fence,
    )
    .await?;
    bounded(PrivateServiceDirectory {
        after_id,
        next_id: page.next_id,
        entries: page
            .entries
            .into_iter()
            .map(|entry| PrivateServiceDirectoryEntry {
                service_id: entry.service.id,
                name: entry.service.definition.name,
                service_revision: entry.service.revision,
                exposure_revision: entry.exposure.revision,
                ingress: entry.service.definition.requested_ingress,
                availability: entry.availability,
            })
            .collect(),
    })
}

pub(super) async fn start(
    sdk: &Sdk,
    identity: Option<Arc<DeviceIdentity>>,
    settings: Option<&NativeSessionConfig>,
    selection: PrivateServiceProxySelection,
    fence: &DispatchFence,
) -> Result<PrivateServiceProxyOwner, Failure> {
    let identity = identity.ok_or_else(|| Failure::local(FailureKind::LocalIdentityRequired))?;
    let directory_path = settings
        .and_then(|config| config.private_service_proxy_directory.as_deref())
        .ok_or_else(|| Failure::local(FailureKind::Invalid))?;
    let principal = sdk
        .principal()
        .ok_or_else(|| Failure::local(FailureKind::SignInRequired))?;
    let page = read(
        sdk.private_services(
            &identity.device_id,
            selection.after_id.as_deref(),
            PAGE_SIZE,
        ),
        fence,
    )
    .await?;
    let entry = page
        .entries
        .iter()
        .find(|entry| {
            entry.service.id == selection.service_id
                && entry.service.revision == selection.service_revision
                && entry.exposure.revision == selection.exposure_revision
                && entry.availability == PrivateServiceAvailability::Ready
        })
        .ok_or_else(|| Failure::local(FailureKind::Rejected))?;
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_millis().try_into().ok())
        .ok_or_else(|| Failure::local(FailureKind::Trust))?;
    let lifetime_ms = entry
        .service
        .approval_expires_at_unix_ms
        .unwrap_or_default()
        .min(principal.access_expires.saturating_mul(1000))
        .saturating_sub(now)
        .min(3_600_000);
    let target_port = match entry.service.definition.requested_ingress {
        ServiceIngress::Tcp { port } | ServiceIngress::Udp { port } => port,
        // HTTPS uses HTTP application bytes locally. The host handles TLS
        // independently against the reviewed backend.
        ServiceIngress::Http { .. } | ServiceIngress::Https { .. } => 80,
    };
    let mut choice = LocalProxyServiceChoice::from_local_choice(
        entry,
        TARGET_HOST,
        target_port,
        entry.exposure.private_maximum_bytes,
        Duration::from_millis(lifetime_ms),
    )
    .map_err(proxy_failure)?;
    let relay_names = if selection.relay_nodes.is_empty() {
        Vec::new()
    } else {
        let selected = routes(sdk, &identity, &selection, fence)
            .await?
            .selected
            .ok_or_else(|| Failure::local(FailureKind::Trust))?;
        let prefixes =
            settings.map_or(&[][..], |config| config.private_network_prefixes.as_slice());
        let policy = PrivateServiceRelayPolicy::from_local_choice(prefixes, false)?;
        choice = choice
            .with_current_relay_route(selected.node_ids, policy)
            .map_err(proxy_failure)?;
        selected.node_names
    };
    fence.check()?;
    let runtime = sdk
        .start_private_service_socks_for_current_login(
            identity,
            choice,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            directory_path,
        )
        .await
        .map_err(proxy_failure)?;
    Ok(PrivateServiceProxyOwner {
        view: PrivateServiceProxyView {
            owner_id: nestlink_auth::random_id(),
            service_id: entry.service.id.clone(),
            service_name: entry.service.definition.name.clone(),
            relay_names,
            state: PrivateServiceProxyState::Running,
            connection: Some(PrivateServiceProxyConnection {
                socks_address: runtime.address(),
                target_host: TARGET_HOST.into(),
                target_port,
                credentials_path: runtime.credentials_path().to_path_buf(),
            }),
        },
        principal: principal.clone(),
        generation: fence.expected,
        runtime,
    })
}

pub(super) async fn routes(
    sdk: &Sdk,
    identity: &DeviceIdentity,
    selection: &PrivateServiceProxySelection,
    fence: &DispatchFence,
) -> Result<PrivateServiceRouteOptions, Failure> {
    let result = read(
        sdk.private_service_routes(
            &selection.service_id,
            &PrivateServiceRouteQuery {
                consumer_device_id: identity.device_id.clone(),
                expected_service_revision: selection.service_revision,
                expected_exposure_revision: selection.exposure_revision,
                relay_nodes: selection.relay_nodes.clone(),
            },
        ),
        fence,
    )
    .await?;
    bounded(result)
}

fn proxy_failure(error: LocalProxyError) -> Failure {
    match error {
        LocalProxyError::Invalid => Failure::local(FailureKind::Invalid),
        LocalProxyError::Busy => Failure::local(FailureKind::Capacity),
        LocalProxyError::Admission(error) => Failure::from(error),
        _ => Failure::local(FailureKind::Transport),
    }
}
