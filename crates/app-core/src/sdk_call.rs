use crate::{
    Action, Failure, FailureKind, HostRemotePassword, Page, PublicOutput, RemoteAccess,
    RemoteEffect, RemotePasswordOffer, Snapshot, TrustedDevices,
};
use nestlink_auth::random_id;
use nestlink_protocol::api::*;
use nestlink_protocol::service_plane::publication::ServiceEdgeNamespaceView;
use nestlink_sdk::{DeviceIdentity, Sdk, SdkError, services::ServicePageWithTraffic};
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
mod native_space;
mod private_service_access;
mod private_service_proxy;
pub(crate) use private_service_proxy::PrivateServiceProxyOwner;
mod spaces;
pub(crate) use native_space::{ApprovedNativeSpace, PendingNativeSpace};

#[derive(Clone)]
pub(crate) struct DispatchFence {
    pub generation: Arc<AtomicU64>,
    pub expected: u64,
    pub closing: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
}
impl DispatchFence {
    pub(crate) fn check(&self) -> Result<(), Failure> {
        if self.generation.load(Ordering::Acquire) != self.expected
            || self.closing.load(Ordering::Acquire)
            || self.cancelled.load(Ordering::Acquire)
        {
            Err(Failure::local(FailureKind::Superseded))
        } else {
            Ok(())
        }
    }
}
async fn read<T>(
    future: impl Future<Output = Result<T, SdkError>>,
    fence: &DispatchFence,
) -> Result<T, Failure> {
    fence.check()?;
    future.await.map_err(Failure::from)
}

pub(crate) enum Patch {
    Security(MeResponse),
    Devices(Vec<DeviceView>),
    Services(ServicePageWithTraffic),
    Spaces(Vec<nestlink_protocol::spaces::SpaceView>),
    SpaceDetails {
        context: String,
        value: crate::SpaceDetailsPage,
    },
    SpaceAudit {
        context: String,
        value: Vec<nestlink_protocol::spaces::SpaceAuditEntry>,
    },
    SpaceServices {
        context: String,
        value: crate::SpaceServicePage,
    },
    SelectedService(ServiceView),
    PrivateServiceAccess(crate::PrivateServiceAccessView),
    PrivateServiceDirectory(crate::PrivateServiceDirectory),
    PrivateServiceRoutes(nestlink_protocol::services::private::PrivateServiceRouteOptions),
    ServiceEdgeNamespace(ServiceEdgeNamespaceView),
    Requests(Vec<RemoteView>),
    SelectedRequest(RemoteView),
    SelectedMediaScope(Option<nestlink_protocol::media_authority::FrozenMediaScope>),
    Accounts(Vec<AccountView>),
    Policy(PolicyResponse),
    PathLimits(Vec<PathLimit>),
    RelayQuota(RelayQuota),
    RelayUsage(RelayUsage),
    Nodes(Vec<NodeView>),
    NativeDiscovery(NativeDiscoveryConfig),
    TurnEndpoints(TurnEndpointsView),
    NodeUsage(NodeUsagePage),
    Audit(AuditPage),
    AuditRetention(AuditRetention),
    TrustedDevices(TrustedDevices),
    RemotePassword(HostRemotePassword),
    RemotePasswordOffer(RemotePasswordOffer),
}
impl Patch {
    pub(crate) fn apply(self, view: &mut Snapshot) {
        match self {
            Self::Security(value) => {
                view.principal = Some(value.principal.clone());
                view.security.replace(value);
            }
            Self::Devices(value) => view.devices.replace(value),
            Self::Services(value) => {
                view.services.replace(value.page);
                view.service_traffic = value
                    .traffic
                    .into_iter()
                    .map(|traffic| Arc::new(traffic.into()))
                    .collect();
            }
            Self::Spaces(value) => view.spaces.replace(value),
            Self::SpaceDetails { context, value } if view.space_context == context => {
                view.selected_space.replace(value);
                view.space_audit = crate::Section::default();
                view.space_services = crate::Section::default();
            }
            Self::SpaceAudit { context, value } if view.space_context == context => {
                view.space_audit.replace(value)
            }
            Self::SpaceServices { context, value } if view.space_context == context => {
                view.space_services.replace(value)
            }
            Self::SpaceDetails { .. } | Self::SpaceAudit { .. } | Self::SpaceServices { .. } => {}
            Self::SelectedService(value) => view.selected_service.replace(value),
            Self::PrivateServiceAccess(value) => view.private_service_access.replace(value),
            Self::PrivateServiceDirectory(value) => view.private_service_directory.replace(value),
            Self::PrivateServiceRoutes(value) => view.private_service_routes.replace(value),
            Self::ServiceEdgeNamespace(value) => view.service_edge_namespace.replace(value),
            Self::Requests(value) => view.requests.replace(value),
            Self::SelectedRequest(value) => {
                view.selected_request.replace(value);
                view.selected_media_scope = crate::Section::default();
            }
            Self::SelectedMediaScope(value) => view.selected_media_scope.replace(value),
            Self::Accounts(value) => view.accounts.replace(value),
            Self::Policy(value) => view.policy.replace(value),
            Self::PathLimits(value) => view.path_limits.replace(value),
            Self::RelayQuota(value) => view.relay_quota.replace(value),
            Self::RelayUsage(value) => view.relay_usage.replace(value),
            Self::Nodes(value) => view.nodes.replace(value),
            Self::NativeDiscovery(value) => view.native_discovery.replace(value),
            Self::TurnEndpoints(value) => view.turn_endpoints.replace(value),
            Self::NodeUsage(value) => view.node_usage.replace(value),
            Self::Audit(value) => view.audit.replace(value),
            Self::AuditRetention(value) => view.audit_retention.replace(value),
            Self::TrustedDevices(value) => view.trusted_devices.replace(value),
            Self::RemotePassword(value) => view.remote_password.replace(value),
            Self::RemotePasswordOffer(value) => view.remote_password_offer.replace(value),
        }
    }
}

pub(crate) struct Response {
    pub private_service_proxy: Option<PrivateServiceProxyOwner>,
    pub native_space_preview: Option<PendingNativeSpace>,
    pub approved_native_space: Option<ApprovedNativeSpace>,
    pub sdk: Sdk,
    pub space_context: Option<String>,
    pub failure: Option<Failure>,
    pub effect: RemoteEffect,
    pub output: PublicOutput,
    pub sensitive: Option<crate::SensitiveMaterial>,
    pub patches: Vec<Patch>,
    pub session_lost: bool,
}

impl From<SdkError> for Failure {
    fn from(error: SdkError) -> Self {
        match error {
            SdkError::Api(status, code) => Self {
                kind: FailureKind::Rejected,
                status: Some(status.as_u16()),
                code: Some(code),
            },
            SdkError::SignIn => Self::local(FailureKind::SignInRequired),
            SdkError::Trust | SdkError::Proof(_) => Self::local(FailureKind::Trust),
            SdkError::Invalid | SdkError::Json(_) => Self::local(FailureKind::Invalid),
            SdkError::Timeout => Self::local(FailureKind::Timeout),
            SdkError::Transport(error) if error.is_timeout() => Self::local(FailureKind::Timeout),
            _ => Self::local(FailureKind::Transport),
        }
    }
}
impl From<crate::NativeNetworkError> for Failure {
    fn from(error: crate::NativeNetworkError) -> Self {
        use crate::NativeNetworkError;
        Self::local(match error {
            NativeNetworkError::Invalid => FailureKind::Invalid,
            NativeNetworkError::Busy => FailureKind::Capacity,
            NativeNetworkError::StaleGeneration => FailureKind::StaleGeneration,
            NativeNetworkError::Stopped => FailureKind::CoreStopped,
            NativeNetworkError::Unavailable | NativeNetworkError::Persistence => {
                FailureKind::NativeSessionUnavailable
            }
        })
    }
}

async fn write<T>(
    future: impl Future<Output = Result<T, SdkError>>,
    effect: &mut RemoteEffect,
    fence: &DispatchFence,
) -> Result<T, Failure> {
    fence.check()?;
    *effect = RemoteEffect::Unknown;
    match future.await {
        Ok(value) => {
            *effect = RemoteEffect::Committed;
            Ok(value)
        }
        Err(error) => {
            let failure = Failure::from(error);
            // An explicit client rejection is known. A lost response or a 5xx
            // cannot establish whether a transaction committed.
            if failure
                .status
                .is_some_and(|status| (400..500).contains(&status))
            {
                *effect = RemoteEffect::None;
            }
            Err(failure)
        }
    }
}

async fn security(sdk: &Sdk, fence: &DispatchFence) -> Result<MeResponse, Failure> {
    let me = read(sdk.me(), fence).await?;
    let principal = sdk
        .principal()
        .ok_or_else(|| Failure::local(FailureKind::SignInRequired))?;
    if me.principal.account_id != principal.account_id
        || me.principal.session_id != principal.session_id
        || me.principal.access_expires == 0
        || me.principal.access_expires > i64::MAX as u64
    {
        return Err(Failure::local(FailureKind::Trust));
    }
    Ok(me)
}

pub(crate) async fn run_with_native_config(
    sdk: Sdk,
    identity: Option<Arc<DeviceIdentity>>,
    action: Action,
    fence: DispatchFence,
    native: Option<crate::NativeSessionConfig>,
    pending_space: Option<PendingNativeSpace>,
) -> Response {
    let reauthentication = action.reauthentication();
    let sign_in = matches!(action, Action::SignIn { .. });
    let mut response = Response {
        private_service_proxy: None,
        native_space_preview: None,
        approved_native_space: None,
        sdk,
        space_context: match &action {
            Action::Space { context, .. } => Some(context.clone()),
            Action::PreviewNativeSpace { request } => Some(request.context.clone()),
            Action::ConfirmNativeSpace { confirmation } => Some(confirmation.context.clone()),
            _ => None,
        },
        failure: None,
        effect: RemoteEffect::None,
        output: PublicOutput::None,
        sensitive: None,
        patches: Vec::new(),
        session_lost: false,
    };
    let result = match action {
        Action::StartPrivateServiceProxy { selection } => private_service_proxy::start(
            &response.sdk,
            identity,
            native.as_ref(),
            selection,
            &fence,
        )
        .await
        .map(|proxy| response.private_service_proxy = Some(proxy)),
        action => {
            execute(
                &mut response,
                identity.as_deref(),
                action,
                &fence,
                native.as_ref(),
                pending_space,
            )
            .await
        }
    };
    if let Err(failure) = result {
        if !sign_in && failure.authentication_rejected() {
            // A bad reauthentication factor is not evidence that a management
            // session expired. Confirm the actual session using its access token.
            response.session_lost = if reauthentication && response.sdk.principal().is_some() {
                match security(&response.sdk, &fence).await {
                    Ok(me) => {
                        response.patches.push(Patch::Security(me));
                        false
                    }
                    Err(_) => true,
                }
            } else {
                true
            };
        }
        response.failure = Some(failure);
    }
    if !sign_in && response.sdk.principal().is_none() {
        response.session_lost = true;
    }
    // Keep ownership explicit in the return value, including failed requests.
    response
}

async fn execute(
    response: &mut Response,
    identity: Option<&DeviceIdentity>,
    action: Action,
    fence: &DispatchFence,
    native: Option<&crate::NativeSessionConfig>,
    pending_space: Option<PendingNativeSpace>,
) -> Result<(), Failure> {
    fence.check()?;
    let sdk = &mut response.sdk;
    let effect = &mut response.effect;
    let patches = &mut response.patches;
    let local = || identity.ok_or_else(|| Failure::local(FailureKind::LocalIdentityRequired));
    let supports_native_quality = || {
        cfg!(windows)
            && native.is_some_and(|config| {
                config
                    .supported_capabilities
                    .iter()
                    .any(|value| value == nestlink_protocol::native_quality::CAPABILITY)
            })
    };
    match action {
        Action::LoadPrivateServices { after_id } => patches.push(Patch::PrivateServiceDirectory(
            private_service_proxy::directory(sdk, local()?, after_id, fence).await?,
        )),
        Action::LoadPrivateServiceRoutes { selection } => {
            patches.push(Patch::PrivateServiceRoutes(
                private_service_proxy::routes(sdk, local()?, &selection, fence).await?,
            ))
        }
        Action::StartPrivateServiceProxy { .. } | Action::StopPrivateServiceProxy { .. } => {
            return Err(Failure::local(FailureKind::Invalid));
        }
        Action::PreviewNativeSpace { request } => {
            return native_space::preview(
                response,
                local()?,
                request,
                native.ok_or_else(|| Failure::local(FailureKind::NativeSessionUnavailable))?,
                fence,
            )
            .await;
        }
        Action::ConfirmNativeSpace { confirmation } => {
            return native_space::confirm(
                response,
                local()?,
                confirmation,
                pending_space.ok_or_else(|| Failure::local(FailureKind::Superseded))?,
                fence,
            )
            .await;
        }
        Action::Space { context, action } => {
            return spaces::execute(response, context, action, fence).await;
        }
        Action::SignIn {
            username,
            password,
            factor,
        } => {
            write(sdk.login(username, password, factor), effect, fence).await?;
            patches.push(Patch::Security(security(sdk, fence).await?));
        }
        Action::RevokeLoginSession { session_id } => {
            write(sdk.revoke_login_session(&session_id), effect, fence).await?;
            patches.push(Patch::Security(security(sdk, fence).await?));
        }
        Action::RefreshSession => {
            write(sdk.refresh(), effect, fence).await?;
            patches.push(Patch::Security(security(sdk, fence).await?));
        }
        Action::Load { page } => patches.push(match page {
            Page::AccountSecurity => Patch::Security(security(sdk, fence).await?),
            Page::Devices => {
                let mut entries = read(sdk.devices(), fence).await?;
                if let Some(identity) = identity
                    && let Some(entry) = entries
                        .iter()
                        .find(|entry| entry.device.id == identity.device_id && !entry.revoked)
                    && write(
                        sdk.refresh_native_media_features_with_quality(
                            identity,
                            entry.device.clone(),
                            supports_native_quality(),
                        ),
                        effect,
                        fence,
                    )
                    .await?
                {
                    entries = read(sdk.devices(), fence).await?;
                }
                Patch::Devices(entries)
            }
            Page::Services => {
                Patch::Services(read(sdk.services_with_traffic(None, 50), fence).await?)
            }
            Page::Spaces => Patch::Spaces(spaces::bounded(read(sdk.spaces(), fence).await?)?),
            Page::Requests => Patch::Requests(read(sdk.pending_remote(), fence).await?),
            Page::Accounts => Patch::Accounts(read(sdk.accounts(), fence).await?),
            Page::Policy => Patch::Policy(read(sdk.policy(), fence).await?),
            Page::PathLimits => Patch::PathLimits(read(sdk.path_limits(), fence).await?),
            Page::RelayQuota => Patch::RelayQuota(read(sdk.relay_quota(), fence).await?),
            Page::RelayUsage => Patch::RelayUsage(read(sdk.relay_usage(), fence).await?),
            Page::NativeDiscovery => {
                Patch::NativeDiscovery(read(sdk.native_discovery_config(), fence).await?)
            }
            Page::Nodes => Patch::Nodes(read(sdk.nodes(), fence).await?),
            Page::AuditRetention => {
                Patch::AuditRetention(read(sdk.audit_retention(), fence).await?)
            }
        }),
        Action::LoadServicesPage { after_id, limit } => {
            patches.push(Patch::Services(
                read(sdk.services_with_traffic(after_id.as_deref(), limit), fence).await?,
            ));
        }
        Action::LoadServiceEdgeNamespace { node_id } => {
            patches.push(Patch::ServiceEdgeNamespace(
                read(sdk.service_edge_namespace(&node_id), fence).await?,
            ));
        }
        Action::SetServiceEdgeNamespace { node_id, update } => {
            let value = write(
                sdk.set_service_edge_namespace(&node_id, &update),
                effect,
                fence,
            )
            .await?;
            response.output = PublicOutput::Revision {
                revision: value.revision,
            };
            patches.push(Patch::ServiceEdgeNamespace(value));
        }
        Action::InspectService { service_id } => {
            patches.push(Patch::SelectedService(
                read(sdk.service(&service_id), fence).await?,
            ));
        }
        Action::PrivateServiceAccess {
            service_id,
            after,
            access,
        } => {
            let view =
                private_service_access::execute(sdk, service_id, after, access, effect, fence)
                    .await?;
            patches.push(Patch::PrivateServiceAccess(view));
        }
        Action::CreateService { create } => {
            let value = write(sdk.create_service(&create), effect, fence).await?;
            response.output = PublicOutput::Created {
                id: value.id.clone(),
            };
            patches.push(Patch::SelectedService(value));
            patches.push(Patch::Services(
                read(sdk.services_with_traffic(None, 50), fence).await?,
            ));
        }
        Action::UpdateService { service_id, update } => {
            let value = write(sdk.update_service(&service_id, &update), effect, fence).await?;
            response.output = PublicOutput::Revision {
                revision: value.revision,
            };
            patches.push(Patch::SelectedService(value));
            patches.push(Patch::Services(
                read(sdk.services_with_traffic(None, 50), fence).await?,
            ));
        }
        Action::RevokeService {
            service_id,
            expected_revision,
        } => {
            let value = write(
                sdk.revoke_service(&service_id, expected_revision),
                effect,
                fence,
            )
            .await?;
            response.output = PublicOutput::Revision {
                revision: value.revision,
            };
            patches.push(Patch::SelectedService(value));
            patches.push(Patch::Services(
                read(sdk.services_with_traffic(None, 50), fence).await?,
            ));
        }
        Action::StopServicePublication {
            service_id,
            expected_revision,
        } => {
            write(
                sdk.stop_service_publication(&service_id, expected_revision),
                effect,
                fence,
            )
            .await?;
            patches.push(Patch::SelectedService(
                read(sdk.service(&service_id), fence).await?,
            ));
        }
        Action::LoadAudit {
            after_sequence,
            limit,
        } => patches.push(Patch::Audit(
            read(sdk.audit_page(after_sequence, limit), fence).await?,
        )),
        Action::LoadRecentAudit {
            before_sequence,
            limit,
        } => patches.push(Patch::Audit(
            read(sdk.recent_audit_page(before_sequence, limit), fence).await?,
        )),
        Action::LoadTurnEndpoints { node_id } => patches.push(Patch::TurnEndpoints(
            read(sdk.turn_endpoints(&node_id), fence).await?,
        )),
        Action::LoadNodeUsage {
            node_id,
            after_generation,
            limit,
        } => patches.push(Patch::NodeUsage(
            read(sdk.node_usage(&node_id, after_generation, limit), fence).await?,
        )),
        Action::InspectRemote { request_id } => {
            patches.push(Patch::SelectedRequest(
                read(sdk.remote(&request_id), fence).await?,
            ));
            patches.push(Patch::SelectedMediaScope(
                read(sdk.remote_media_scope(&request_id), fence).await?,
            ));
        }
        Action::IssueRemotePermit { request_id } => {
            let permit = write(sdk.permit(&request_id), effect, fence).await?;
            response.output = PublicOutput::Revision {
                revision: permit.claims().lease_sequence,
            };
            patches.push(Patch::SelectedRequest(
                read(sdk.remote(&request_id), fence).await?,
            ));
        }
        Action::EnrollLocalDevice {
            name,
            platform,
            mut capabilities,
            path_mode,
        } => {
            let viewport = nestlink_protocol::resolution::CAPABILITY;
            capabilities.retain(|value| value != viewport);
            let quality = nestlink_protocol::native_quality::CAPABILITY;
            if platform == "windows"
                && supports_native_quality()
                && sdk
                    .health()
                    .version
                    .split('.')
                    .next()
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_some_and(|major| major >= 1)
            {
                if nestlink_protocol::resolution::server_supports(&sdk.health().version) {
                    capabilities.push(viewport.into());
                }
                if !capabilities.iter().any(|value| value == quality) {
                    capabilities.push(quality.into());
                }
            } else {
                capabilities.retain(|value| value != quality);
            }
            write(
                sdk.enroll(local()?, name, platform, capabilities, path_mode),
                effect,
                fence,
            )
            .await?;
            patches.push(Patch::Devices(read(sdk.devices(), fence).await?));
        }
        Action::RevokeDevice { device_id } => {
            write(sdk.revoke_device(&device_id), effect, fence).await?;
            patches.push(Patch::Devices(read(sdk.devices(), fence).await?));
        }
        Action::RequestRemote {
            host_device_id,
            permissions,
            path_mode,
            access,
        } => {
            if native.is_some_and(crate::NativeSessionConfig::requires_local_media_approval)
                && access != RemoteAccess::LocalApproval
            {
                return Err(Failure::local(FailureKind::NativeSessionUnavailable));
            }
            let request = RemoteRequest {
                id: random_id(),
                controller_device_id: local()?.device_id.clone(),
                host_device_id,
                permissions,
                path_mode,
            };
            let value = match access {
                RemoteAccess::LocalApproval => {
                    let account = &sdk
                        .principal()
                        .ok_or_else(|| Failure::local(FailureKind::SignInRequired))?
                        .account_id;
                    let media = match native {
                        Some(config) => config
                            .media_provider_for_request(
                                &sdk.health().deployment_id,
                                account,
                                &request.controller_device_id,
                                &request.host_device_id,
                            )
                            .map_err(|_| Failure::local(FailureKind::NativeSessionUnavailable))?,
                        None => None,
                    };
                    if let Some((provider, version)) = media {
                        if !valid_media_permissions(&request.permissions) {
                            return Err(Failure::local(FailureKind::Trust));
                        }
                        let announcement = provider
                            .publish(
                                sdk,
                                local()?,
                                nestlink_protocol::media_authority::MediaDirection::Decode,
                                fence,
                            )
                            .await
                            .map_err(|_| Failure::local(FailureKind::NativeSessionUnavailable))?;
                        native
                            .ok_or_else(|| Failure::local(FailureKind::NativeSessionUnavailable))?
                            .validate_media_publication(
                                &announcement,
                                &local()?.device_id,
                                nestlink_protocol::media_authority::MediaDirection::Decode,
                                unix_ms()?,
                            )
                            .map_err(|_| Failure::local(FailureKind::Trust))?;
                        fence.check()?;
                        write(
                            sdk.request_media_remote_versioned(request, version),
                            effect,
                            fence,
                        )
                        .await?
                    } else {
                        write(sdk.create_remote(request), effect, fence).await?
                    }
                }
                RemoteAccess::TrustedDevice => {
                    write(sdk.create_trusted_remote(request), effect, fence).await?
                }
            };
            response.output = PublicOutput::Created {
                id: value.id.clone(),
            };
            patches.push(Patch::SelectedRequest(value));
        }
        Action::RequestCodeAccess {
            code,
            permissions,
            path_mode,
            kind,
        } => {
            if native.is_some_and(crate::NativeSessionConfig::requires_local_media_approval) {
                return Err(Failure::local(FailureKind::NativeSessionUnavailable));
            }
            let value = write(
                sdk.request_code_access(local()?, random_id(), code, permissions, path_mode, kind),
                effect,
                fence,
            )
            .await?;
            response.output = PublicOutput::Created {
                id: value.id.clone(),
            };
            patches.push(Patch::SelectedRequest(value));
        }
        Action::RequestRemoteByCode {
            code,
            permissions,
            path_mode,
            password,
        } => {
            if native.is_some_and(crate::NativeSessionConfig::requires_local_media_approval) {
                return Err(Failure::local(FailureKind::NativeSessionUnavailable));
            }
            let value = write(
                sdk.request_remote_device_code(local()?, code, permissions, path_mode, password),
                effect,
                fence,
            )
            .await?;
            response.output = PublicOutput::Created {
                id: value.id.clone(),
            };
            patches.push(Patch::SelectedRequest(value));
        }
        Action::ApproveRemote {
            request_id,
            expected_nonce,
            expected_policy_revision,
            choice,
        } => {
            let view = read(sdk.remote(&request_id), fence).await?;
            if view.nonce != expected_nonce
                || view.policy_revision != expected_policy_revision
                || view.status != "pending"
            {
                return Err(Failure::local(FailureKind::Trust));
            }
            if read(sdk.remote_media_scope(&request_id), fence)
                .await?
                .is_some()
            {
                return Err(Failure::local(FailureKind::Trust));
            }
            write(sdk.approve(local()?, &view, choice), effect, fence).await?;
            patches.push(Patch::Requests(read(sdk.pending_remote(), fence).await?));
            patches.push(Patch::SelectedRequest(
                read(sdk.remote(&request_id), fence).await?,
            ));
        }
        Action::ApproveMediaRemote {
            request_id,
            expected_nonce,
            expected_policy_revision,
            choice,
            reviewed_scope,
        } => {
            let mut view = read(sdk.remote(&request_id), fence).await?;
            let current_scope = read(sdk.remote_media_scope(&request_id), fence).await?;
            validate_media_review(
                &view,
                &local()?.device_id,
                (&expected_nonce, expected_policy_revision),
                &choice,
                &reviewed_scope,
                current_scope.as_ref(),
                unix_ms()?,
            )?;
            if choice.approved {
                let config =
                    native.ok_or_else(|| Failure::local(FailureKind::NativeSessionUnavailable))?;
                let account = &sdk
                    .principal()
                    .ok_or_else(|| Failure::local(FailureKind::SignInRequired))?
                    .account_id;
                // Check the real local key, configured mode and reviewed exact
                // scope before any Encode publication or approval signature.
                let provider = config
                    .media_provider_for_approval(
                        &sdk.health().deployment_id,
                        account,
                        &local()?.device_id,
                        &view.controller_device_id,
                        &view.host_device_id,
                        &reviewed_scope,
                    )
                    .map_err(|_| Failure::local(FailureKind::Trust))?;
                let announcement = provider
                    .publish(
                        sdk,
                        local()?,
                        nestlink_protocol::media_authority::MediaDirection::Encode,
                        fence,
                    )
                    .await
                    .map_err(|_| Failure::local(FailureKind::NativeSessionUnavailable))?;
                config
                    .validate_media_publication(
                        &announcement,
                        &local()?.device_id,
                        nestlink_protocol::media_authority::MediaDirection::Encode,
                        unix_ms()?,
                    )
                    .map_err(|_| Failure::local(FailureKind::Trust))?;
                let available = announcement
                    .validate(unix_ms()?)
                    .map_err(|_| Failure::local(FailureKind::Trust))?;
                let scope = reviewed_scope
                    .validate()
                    .map_err(|_| Failure::local(FailureKind::Trust))?;
                if scope
                    .formats()
                    .iter()
                    .any(|format| !available.formats().contains(format))
                {
                    return Err(Failure::local(FailureKind::Trust));
                }
                fence.check()?;
                // A bounded hardware probe can outlive the pending review.
                // Re-read its identity, deadline and scope before signing.
                view = read(sdk.remote(&request_id), fence).await?;
                let current_scope = read(sdk.remote_media_scope(&request_id), fence).await?;
                validate_media_review(
                    &view,
                    &local()?.device_id,
                    (&expected_nonce, expected_policy_revision),
                    &choice,
                    &reviewed_scope,
                    current_scope.as_ref(),
                    unix_ms()?,
                )?;
            }
            write(
                sdk.approve_media_remote(local()?, &view, choice, &reviewed_scope),
                effect,
                fence,
            )
            .await?;
            patches.push(Patch::Requests(read(sdk.pending_remote(), fence).await?));
            patches.push(Patch::SelectedRequest(
                read(sdk.remote(&request_id), fence).await?,
            ));
            patches.push(Patch::SelectedMediaScope(Some(reviewed_scope)));
        }
        Action::RevokeRemote { request_id } => {
            write(sdk.revoke_remote(&request_id), effect, fence).await?;
            patches.push(Patch::Requests(read(sdk.pending_remote(), fence).await?));
            patches.push(Patch::SelectedRequest(
                read(sdk.remote(&request_id), fence).await?,
            ));
        }
        Action::ChangePassword {
            current_password,
            new_password,
            factor,
        } => {
            write(
                sdk.change_password(current_password, new_password, factor),
                effect,
                fence,
            )
            .await?;
        }
        Action::CreateAccount { username, password } => {
            response.output = PublicOutput::Created {
                id: write(sdk.create_account(username, password), effect, fence).await?,
            };
            patches.push(Patch::Accounts(read(sdk.accounts(), fence).await?));
        }
        Action::DisableAccount { account_id } => {
            write(sdk.disable_account(&account_id), effect, fence).await?;
            patches.push(Patch::Accounts(read(sdk.accounts(), fence).await?));
        }
        Action::SetPolicy { update } => {
            response.output = PublicOutput::Revision {
                revision: write(sdk.set_policy(update), effect, fence).await?,
            };
            patches.push(Patch::Policy(read(sdk.policy(), fence).await?));
        }
        Action::SetPathLimit {
            scope,
            resource_id,
            update,
        } => {
            response.output = PublicOutput::Revision {
                revision: write(
                    sdk.set_path_limit(&scope, &resource_id, update),
                    effect,
                    fence,
                )
                .await?,
            };
            patches.push(Patch::PathLimits(read(sdk.path_limits(), fence).await?));
        }
        Action::SetRelayQuota { update } => patches.push(Patch::RelayQuota(
            write(sdk.set_relay_quota(update), effect, fence).await?,
        )),
        Action::RegisterNode { node } => {
            write(sdk.register_node(node), effect, fence).await?;
            patches.push(Patch::Nodes(read(sdk.nodes(), fence).await?));
        }
        Action::RevokeNode { node_id } => {
            write(sdk.revoke_node(&node_id), effect, fence).await?;
            patches.push(Patch::Nodes(read(sdk.nodes(), fence).await?));
        }
        Action::SetAuditRetention { update } => patches.push(Patch::AuditRetention(
            write(sdk.set_audit_retention(update), effect, fence).await?,
        )),
        Action::LoadTrustedDevices { host_device_id } => {
            let devices = read(sdk.trusted_devices(&host_device_id), fence).await?;
            patches.push(Patch::TrustedDevices(TrustedDevices {
                host_device_id,
                devices,
            }));
        }
        Action::TrustRemote { request_id, choice } => {
            let host = local()?;
            let permit = read(sdk.host_permit(host, &request_id), fence).await?;
            response.output = PublicOutput::Revision {
                revision: write(sdk.trust_remote(host, &permit, choice), effect, fence).await?,
            };
            patches.push(Patch::TrustedDevices(TrustedDevices {
                host_device_id: host.device_id.clone(),
                devices: read(sdk.trusted_devices(&host.device_id), fence).await?,
            }));
        }
        Action::RevokeDeviceTrust {
            host_device_id,
            controller_device_id,
            expected_revision,
        } => {
            write(
                sdk.revoke_device_trust(&host_device_id, &controller_device_id, expected_revision),
                effect,
                fence,
            )
            .await?;
            patches.push(Patch::TrustedDevices(TrustedDevices {
                devices: read(sdk.trusted_devices(&host_device_id), fence).await?,
                host_device_id,
            }));
        }
        Action::LoadRemotePassword { host_device_id } => {
            patches.push(Patch::RemotePassword(HostRemotePassword {
                settings: read(sdk.remote_password(&host_device_id), fence).await?,
                host_device_id,
            }))
        }
        Action::LoadRemotePasswordOffer { request_id } => {
            patches.push(Patch::RemotePasswordOffer(RemotePasswordOffer {
                settings: read(sdk.remote_password_offer(&request_id), fence).await?,
                request_id,
            }))
        }
        Action::ConfigureRemotePassword { settings, password } => {
            let host = local()?;
            response.output = PublicOutput::Revision {
                revision: write(
                    sdk.configure_remote_password(host, settings, password),
                    effect,
                    fence,
                )
                .await?,
            };
            patches.push(Patch::RemotePassword(HostRemotePassword {
                host_device_id: host.device_id.clone(),
                settings: read(sdk.remote_password(&host.device_id), fence).await?,
            }));
        }
        Action::RevokeRemotePassword { expected_revision } => {
            let host = local()?;
            write(
                sdk.revoke_remote_password(&host.device_id, expected_revision),
                effect,
                fence,
            )
            .await?;
            patches.push(Patch::RemotePassword(HostRemotePassword {
                host_device_id: host.device_id.clone(),
                settings: read(sdk.remote_password(&host.device_id), fence).await?,
            }));
        }
        Action::AuthorizeRemotePassword {
            request_id,
            expected_revision,
            password,
        } => {
            let view = read(sdk.remote(&request_id), fence).await?;
            patches.push(Patch::SelectedRequest(
                write(
                    sdk.authorize_remote_password(local()?, &view, expected_revision, password),
                    effect,
                    fence,
                )
                .await?,
            ));
        }
        // Native sessions are owned by the app-core actor and never dispatched
        // through the ordinary management-operation executor.
        Action::StartNativeSession { .. }
        | Action::StopNativeSession { .. }
        | Action::RevokeHostPermission { .. }
        | Action::StartBrowserHost { .. }
        | Action::StopBrowserHost { .. } => {
            return Err(Failure::local(FailureKind::Invalid));
        }
    }
    Ok(())
}

fn unix_ms() -> Result<u64, Failure> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Failure::local(FailureKind::Trust))?
        .as_millis()
        .try_into()
        .map_err(|_| Failure::local(FailureKind::Trust))
}

fn valid_media_permissions(permissions: &[i32]) -> bool {
    permissions.contains(&(nestlink_protocol::Permission::View as i32))
        && permissions.len() <= 7
        && permissions.iter().enumerate().all(|(index, permission)| {
            matches!(nestlink_protocol::Permission::try_from(*permission),
                Ok(value) if value != nestlink_protocol::Permission::Unspecified)
                && !permissions[..index].contains(permission)
        })
}
fn validate_media_review(
    view: &RemoteView,
    local_host: &str,
    expected: (&str, u64),
    choice: &ApprovalChoice,
    reviewed: &nestlink_protocol::media_authority::FrozenMediaScope,
    current: Option<&nestlink_protocol::media_authority::FrozenMediaScope>,
    now: u64,
) -> Result<(), Failure> {
    if view.host_device_id != local_host
        || view.nonce != expected.0
        || view.policy_revision != expected.1
        || view.status != "pending"
        || view.expires_at_unix_ms <= now
        || reviewed.validate().is_err()
        || current != Some(reviewed)
        || (choice.approved
            && (!valid_media_permissions(&choice.permissions)
                || nestlink_policy::PathSet::from_wire(&choice.paths).is_err()
                || choice
                    .permissions
                    .iter()
                    .any(|permission| !view.permissions.contains(permission))
                || choice.paths.iter().any(|path| !view.paths.contains(path))))
    {
        return Err(Failure::local(FailureKind::Trust));
    }
    Ok(())
}

#[cfg(test)]
#[path = "sdk_call/media_approval_tests.rs"]
mod media_approval_tests;
