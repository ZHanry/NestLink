use crate::OperationKind;
#[cfg(not(target_arch = "wasm32"))]
use crate::Snapshot;
use nestlink_auth::Secret;
use nestlink_protocol::api::*;
use nestlink_protocol::permissions::HostPermissionGroup;
use nestlink_protocol::service_plane::publication::ServiceEdgeNamespaceUpdate;
use serde::{Deserialize, Serialize};

/// A selected server origin. Empty legacy trust fields select HTTPS discovery;
/// populated fields retain compatibility with explicitly pinned integrations.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedServer {
    pub origin: String,
    #[serde(default)]
    pub deployment_id: String,
    #[serde(default)]
    pub permit_issuer: [u8; 32],
    pub allow_loopback_http: bool,
}

impl ApprovedServer {
    pub fn from_origin(origin: String, allow_loopback_http: bool) -> Self {
        Self {
            origin,
            deployment_id: String::new(),
            permit_issuer: [0; 32],
            allow_loopback_http,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    AccountSecurity,
    Devices,
    Services,
    Spaces,
    Requests,
    Accounts,
    Policy,
    PathLimits,
    RelayQuota,
    RelayUsage,
    Nodes,
    NativeDiscovery,
    AuditRetention,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAccess {
    LocalApproval,
    TrustedDevice,
}

/// No `Debug` or `Clone`: secret-bearing inputs are moved into the owner.
/// Serialization is exclusively for authenticated, bounded local IPC. Bindings
/// must not log, persist, or include these inputs in an operation history.
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    SignIn {
        username: String,
        #[serde(with = "secret")]
        password: Secret,
        #[serde(default, with = "optional_secret")]
        factor: Option<Secret>,
    },
    #[serde(deserialize_with = "empty_action")]
    RefreshSession,
    RevokeLoginSession {
        session_id: String,
    },
    Load {
        page: Page,
    },
    Space {
        /// A fresh local selection token. It fences same-login space changes.
        context: String,
        #[serde(rename = "space_action")]
        action: crate::SpaceAction,
    },
    PreviewNativeSpace {
        request: crate::NativeSpacePreviewRequest,
    },
    ConfirmNativeSpace {
        confirmation: crate::NativeSpaceConfirmation,
    },
    LoadServicesPage {
        after_id: Option<String>,
        limit: u16,
    },
    InspectService {
        service_id: String,
    },
    PrivateServiceAccess {
        service_id: String,
        #[serde(default)]
        after: Option<nestlink_protocol::services::private::PrivateServiceSubject>,
        access: crate::PrivateServiceAccessAction,
    },
    LoadPrivateServices {
        after_id: Option<String>,
    },
    LoadPrivateServiceRoutes {
        selection: crate::PrivateServiceProxySelection,
    },
    StartPrivateServiceProxy {
        selection: crate::PrivateServiceProxySelection,
    },
    StopPrivateServiceProxy {
        owner_id: String,
    },
    LoadServiceEdgeNamespace {
        node_id: String,
    },
    SetServiceEdgeNamespace {
        node_id: String,
        update: ServiceEdgeNamespaceUpdate,
    },
    CreateService {
        create: ServiceCreate,
    },
    UpdateService {
        service_id: String,
        update: ServiceUpdate,
    },
    RevokeService {
        service_id: String,
        expected_revision: u64,
    },
    StopServicePublication {
        service_id: String,
        expected_revision: u64,
    },
    LoadAudit {
        after_sequence: u64,
        limit: u16,
    },
    LoadRecentAudit {
        before_sequence: u64,
        limit: u16,
    },
    LoadTurnEndpoints {
        node_id: String,
    },
    LoadNodeUsage {
        node_id: String,
        after_generation: u64,
        limit: u16,
    },
    InspectRemote {
        request_id: String,
    },
    IssueRemotePermit {
        request_id: String,
    },
    /// Start the app-core-owned native session after fresh permit validation
    /// and mutual endpoint proof. This is not satisfied by approval alone.
    StartNativeSession {
        request_id: String,
        /// Local intent only. The SDK must rediscover and authorize this UUID.
        #[serde(default)]
        relay_node_id: Option<String>,
    },
    /// Stop only the currently displayed request/generation pair.
    StopNativeSession {
        request_id: String,
        connection_generation: u64,
    },
    RevokeHostPermission {
        request_id: String,
        connection_generation: u64,
        browser: bool,
        group: HostPermissionGroup,
    },
    /// Start a host-side browser session for the currently approved request.
    /// Browser capture is opened only after the signed mutual endpoint proof.
    StartBrowserHost {
        request_id: String,
    },
    /// Stop the matching app-core-owned browser host session.
    StopBrowserHost {
        request_id: String,
        connection_generation: u64,
    },
    EnrollLocalDevice {
        name: String,
        platform: String,
        capabilities: Vec<String>,
        path_mode: String,
    },
    RevokeDevice {
        device_id: String,
    },
    RequestRemote {
        host_device_id: String,
        permissions: Vec<i32>,
        path_mode: String,
        access: RemoteAccess,
    },
    RequestCodeAccess {
        code: u32,
        permissions: Vec<i32>,
        path_mode: String,
        kind: CodeAccessKind,
    },
    RequestRemoteByCode {
        code: u32,
        permissions: Vec<i32>,
        path_mode: String,
        #[serde(with = "secret")]
        password: Secret,
    },
    ApproveRemote {
        request_id: String,
        expected_nonce: String,
        expected_policy_revision: u64,
        choice: ApprovalChoice,
    },
    ApproveMediaRemote {
        request_id: String,
        expected_nonce: String,
        expected_policy_revision: u64,
        choice: ApprovalChoice,
        reviewed_scope: nestlink_protocol::media_authority::FrozenMediaScope,
    },
    RevokeRemote {
        request_id: String,
    },
    ChangePassword {
        #[serde(with = "secret")]
        current_password: Secret,
        #[serde(with = "secret")]
        new_password: Secret,
        #[serde(default, with = "optional_secret")]
        factor: Option<Secret>,
    },
    CreateAccount {
        username: String,
        #[serde(with = "secret")]
        password: Secret,
    },
    DisableAccount {
        account_id: String,
    },
    SetPolicy {
        update: PolicyUpdate,
    },
    SetPathLimit {
        scope: String,
        resource_id: String,
        update: PathLimitUpdate,
    },
    SetRelayQuota {
        update: RelayQuotaUpdate,
    },
    RegisterNode {
        node: NodeRegistration,
    },
    RevokeNode {
        node_id: String,
    },
    SetAuditRetention {
        update: AuditRetentionUpdate,
    },
    LoadTrustedDevices {
        host_device_id: String,
    },
    TrustRemote {
        request_id: String,
        choice: TrustChoice,
    },
    RevokeDeviceTrust {
        host_device_id: String,
        controller_device_id: String,
        expected_revision: u64,
    },
    LoadRemotePassword {
        host_device_id: String,
    },
    LoadRemotePasswordOffer {
        request_id: String,
    },
    ConfigureRemotePassword {
        settings: RemotePasswordSettings,
        #[serde(with = "secret")]
        password: Secret,
    },
    RevokeRemotePassword {
        expected_revision: u64,
    },
    AuthorizeRemotePassword {
        request_id: String,
        expected_revision: u64,
        #[serde(with = "secret")]
        password: Secret,
    },
}
impl Action {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::SignIn { .. } => OperationKind::SignIn,
            Self::RefreshSession | Self::RevokeLoginSession { .. } => OperationKind::Refresh,
            Self::PreviewNativeSpace { .. } | Self::ConfirmNativeSpace { .. } => {
                OperationKind::ManageSpace
            }
            Self::Space { action, .. } => {
                if action.reads() {
                    OperationKind::Load
                } else {
                    OperationKind::ManageSpace
                }
            }
            Self::Load { .. }
            | Self::LoadServicesPage { .. }
            | Self::LoadPrivateServices { .. }
            | Self::LoadPrivateServiceRoutes { .. }
            | Self::InspectService { .. }
            | Self::PrivateServiceAccess {
                access: crate::PrivateServiceAccessAction::Read,
                ..
            }
            | Self::LoadAudit { .. }
            | Self::LoadRecentAudit { .. }
            | Self::LoadTurnEndpoints { .. }
            | Self::LoadNodeUsage { .. }
            | Self::InspectRemote { .. }
            | Self::LoadTrustedDevices { .. }
            | Self::LoadRemotePassword { .. }
            | Self::LoadRemotePasswordOffer { .. } => OperationKind::Load,
            Self::LoadServiceEdgeNamespace { .. } => OperationKind::LoadServiceEdgeNamespace,
            Self::SetServiceEdgeNamespace { .. } => OperationKind::SetServiceEdgeNamespace,
            Self::CreateService { .. } => OperationKind::CreateService,
            Self::UpdateService { .. }
            | Self::StopServicePublication { .. }
            | Self::PrivateServiceAccess { .. } => OperationKind::UpdateService,
            Self::RevokeService { .. } => OperationKind::RevokeService,
            Self::StartPrivateServiceProxy { .. } => OperationKind::StartPrivateServiceProxy,
            Self::StopPrivateServiceProxy { .. } => OperationKind::StopPrivateServiceProxy,
            Self::EnrollLocalDevice { .. } => OperationKind::EnrollDevice,
            Self::RevokeDevice { .. } => OperationKind::RevokeDevice,
            Self::RequestRemote { .. }
            | Self::RequestCodeAccess { .. }
            | Self::RequestRemoteByCode { .. } => OperationKind::RequestRemote,
            Self::ApproveRemote { .. } | Self::ApproveMediaRemote { .. } => {
                OperationKind::ApproveRemote
            }
            Self::RevokeRemote { .. } => OperationKind::RevokeRemote,
            Self::IssueRemotePermit { .. } => OperationKind::IssueRemotePermit,
            Self::StartNativeSession { .. } => OperationKind::StartNativeSession,
            Self::StopNativeSession { .. } => OperationKind::StopNativeSession,
            Self::RevokeHostPermission { .. } => OperationKind::RevokeHostPermission,
            Self::StartBrowserHost { .. } => OperationKind::StartBrowserHost,
            Self::StopBrowserHost { .. } => OperationKind::StopBrowserHost,
            Self::ChangePassword { .. } => OperationKind::ChangePassword,
            Self::CreateAccount { .. } => OperationKind::CreateAccount,
            Self::DisableAccount { .. } => OperationKind::DisableAccount,
            Self::SetPolicy { .. } => OperationKind::SetPolicy,
            Self::SetPathLimit { .. } => OperationKind::SetPathLimit,
            Self::SetRelayQuota { .. } => OperationKind::SetRelayQuota,
            Self::RegisterNode { .. } => OperationKind::RegisterNode,
            Self::RevokeNode { .. } => OperationKind::RevokeNode,
            Self::SetAuditRetention { .. } => OperationKind::SetAuditRetention,
            Self::TrustRemote { .. } => OperationKind::TrustRemote,
            Self::RevokeDeviceTrust { .. } => OperationKind::RevokeDeviceTrust,
            Self::ConfigureRemotePassword { .. } => OperationKind::ConfigureRemotePassword,
            Self::RevokeRemotePassword { .. } => OperationKind::RevokeRemotePassword,
            Self::AuthorizeRemotePassword { .. } => OperationKind::AuthorizeRemotePassword,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn sensitive(&self) -> bool {
        matches!(
            self,
            Self::Space {
                action: crate::SpaceAction::Invite { .. },
                ..
            }
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn reauthentication(&self) -> bool {
        matches!(self, Self::ChangePassword { .. })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn local_identity(&self) -> bool {
        matches!(
            self,
            Self::EnrollLocalDevice { .. }
                | Self::LoadPrivateServices { .. }
                | Self::LoadPrivateServiceRoutes { .. }
                | Self::StartPrivateServiceProxy { .. }
                | Self::PreviewNativeSpace { .. }
                | Self::ConfirmNativeSpace { .. }
                | Self::RequestRemote { .. }
                | Self::RequestCodeAccess { .. }
                | Self::RequestRemoteByCode { .. }
                | Self::ApproveRemote { .. }
                | Self::ApproveMediaRemote { .. }
                | Self::StartNativeSession { .. }
                | Self::StopNativeSession { .. }
                | Self::RevokeHostPermission { .. }
                | Self::StartBrowserHost { .. }
                | Self::StopBrowserHost { .. }
                | Self::TrustRemote { .. }
                | Self::ConfigureRemotePassword { .. }
                | Self::RevokeRemotePassword { .. }
                | Self::AuthorizeRemotePassword { .. }
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn valid_input(&self) -> bool {
        use nestlink_protocol::valid_id;
        let short = |s: &str| s.len() <= 128;
        let password = |s: &Secret| s.expose().len() <= 1024;
        let factor = |s: &Option<Secret>| s.as_ref().is_none_or(|s| s.expose().len() <= 128);
        match self {
            Self::PreviewNativeSpace { request } => {
                valid_id(&request.runtime_id)
                    && valid_id(&request.context)
                    && valid_id(&request.space_id)
                    && valid_id(&request.request_id)
                    && request.expected_connection_generation > 0
                    && request.expected_space_revision > 0
                    && request.expected_policy_epoch > 0
                    && request.trusted_authority_key != [0; 32]
            }
            Self::ConfirmNativeSpace { confirmation } => {
                valid_id(&confirmation.runtime_id)
                    && valid_id(&confirmation.context)
                    && valid_id(&confirmation.nonce)
                    && confirmation
                        .node_ids
                        .as_ref()
                        .is_none_or(|ids| ids[0] != ids[1] && ids.iter().all(|id| valid_id(id)))
            }
            Self::Space { context, action } => valid_id(context) && action.valid_input(),
            Self::SignIn {
                username,
                password: value,
                factor: value_factor,
            } => short(username) && password(value) && factor(value_factor),
            Self::ChangePassword {
                current_password,
                new_password,
                factor: value_factor,
            } => password(current_password) && password(new_password) && factor(value_factor),
            Self::CreateAccount {
                username,
                password: value,
            } => short(username) && password(value),
            Self::LoadServicesPage { after_id, limit } => {
                (1..=100).contains(limit) && after_id.as_ref().is_none_or(|id| valid_id(id))
            }
            Self::LoadServiceEdgeNamespace { node_id } | Self::LoadTurnEndpoints { node_id } => {
                valid_id(node_id)
            }
            Self::SetServiceEdgeNamespace { node_id, update } => {
                valid_id(node_id)
                    && update.expected_revision < i64::MAX as u64
                    && update.config.validate().is_ok()
            }
            Self::InspectService { service_id } => valid_id(service_id),
            Self::LoadPrivateServices { after_id } => {
                after_id.as_ref().is_none_or(|id| valid_id(id))
            }
            Self::StartPrivateServiceProxy { selection } => selection.valid(),
            Self::LoadPrivateServiceRoutes { selection } => {
                selection.relay_nodes.is_empty() && selection.valid()
            }
            Self::StopPrivateServiceProxy { owner_id } => valid_id(owner_id),
            Self::PrivateServiceAccess {
                service_id,
                after,
                access,
            } => {
                valid_id(service_id)
                    && after.as_ref().is_none_or(crate::valid_private_subject)
                    && access.valid()
            }
            Self::CreateService { create } => {
                valid_id(&create.id) && create.definition.validate().is_ok()
            }
            Self::UpdateService { service_id, update } => {
                valid_id(service_id)
                    && nestlink_protocol::services::revision_valid(update.expected_revision)
                    && update.definition.validate().is_ok()
            }
            Self::RevokeService {
                service_id,
                expected_revision,
            }
            | Self::StopServicePublication {
                service_id,
                expected_revision,
            } => {
                valid_id(service_id)
                    && nestlink_protocol::services::revision_valid(*expected_revision)
            }
            Self::LoadAudit {
                after_sequence,
                limit,
            } => *after_sequence <= i64::MAX as u64 && (1..=100).contains(limit),
            Self::LoadRecentAudit {
                before_sequence,
                limit,
            } => *before_sequence <= i64::MAX as u64 && (1..=100).contains(limit),
            Self::LoadNodeUsage {
                node_id,
                after_generation,
                limit,
            } => {
                valid_id(node_id)
                    && *after_generation <= i64::MAX as u64
                    && (1..=100).contains(limit)
            }
            Self::EnrollLocalDevice {
                name,
                platform,
                capabilities,
                path_mode,
            } => {
                short(name)
                    && short(platform)
                    && short(path_mode)
                    && capabilities.len() <= 32
                    && capabilities.iter().all(|s| short(s))
            }
            Self::RequestRemote {
                host_device_id,
                permissions,
                path_mode,
                ..
            } => valid_id(host_device_id) && permissions.len() <= 7 && short(path_mode),
            Self::RequestCodeAccess {
                code,
                permissions,
                path_mode,
                ..
            } => {
                (100_000_000..=999_999_999).contains(code)
                    && permissions.len() <= 7
                    && short(path_mode)
            }
            Self::RequestRemoteByCode {
                code,
                permissions,
                path_mode,
                password,
            } => {
                (100_000_000..=999_999_999).contains(code)
                    && permissions.len() <= 7
                    && short(path_mode)
                    && (12..=1024).contains(&password.expose().len())
            }
            Self::ApproveMediaRemote {
                request_id,
                expected_nonce,
                choice,
                reviewed_scope,
                ..
            } => {
                valid_id(request_id)
                    && short(expected_nonce)
                    && choice.permissions.len() <= 7
                    && choice.paths.len() <= 2
                    && reviewed_scope.validate().is_ok()
            }
            Self::ApproveRemote {
                request_id,
                expected_nonce,
                choice,
                ..
            } => {
                valid_id(request_id)
                    && short(expected_nonce)
                    && choice.permissions.len() <= 7
                    && choice.paths.len() <= 2
            }
            Self::RevokeDevice { device_id } => valid_id(device_id),
            Self::RevokeLoginSession { session_id } => valid_id(session_id),
            Self::DisableAccount { account_id } => valid_id(account_id),
            Self::RevokeNode { node_id } => valid_id(node_id),
            Self::StartNativeSession {
                request_id,
                relay_node_id,
            } => valid_id(request_id) && relay_node_id.as_ref().is_none_or(|id| valid_id(id)),
            Self::InspectRemote { request_id }
            | Self::IssueRemotePermit { request_id }
            | Self::StartBrowserHost { request_id }
            | Self::RevokeRemote { request_id }
            | Self::TrustRemote { request_id, .. } => valid_id(request_id),
            Self::StopNativeSession {
                request_id,
                connection_generation,
            }
            | Self::StopBrowserHost {
                request_id,
                connection_generation,
            }
            | Self::RevokeHostPermission {
                request_id,
                connection_generation,
                ..
            } => valid_id(request_id) && *connection_generation <= i64::MAX as u64,
            Self::SetPolicy { update } => {
                short(&update.policy.server_forwarding)
                    && short(&update.policy.peer_path_mode)
                    && short(&update.policy.public_ingress)
            }
            Self::SetPathLimit {
                scope,
                resource_id,
                update,
            } => {
                valid_id(resource_id)
                    && ["account", "device", "resource", "login_session"].contains(&scope.as_str())
                    && short(&update.path_mode)
            }
            Self::SetRelayQuota { update } => update.limits.valid(),
            Self::RegisterNode { node } => {
                valid_id(&node.id)
                    && short(&node.name)
                    && short(&node.public_key)
                    && node.roles.len() <= 8
            }
            Self::LoadTrustedDevices { host_device_id }
            | Self::LoadRemotePassword { host_device_id } => valid_id(host_device_id),
            Self::LoadRemotePasswordOffer { request_id } => valid_id(request_id),
            Self::RevokeDeviceTrust {
                host_device_id,
                controller_device_id,
                ..
            } => valid_id(host_device_id) && valid_id(controller_device_id),
            Self::ConfigureRemotePassword {
                settings,
                password: value,
            } => settings.permissions.len() <= 7 && settings.paths.len() <= 2 && password(value),
            Self::AuthorizeRemotePassword {
                request_id,
                password: value,
                ..
            } => valid_id(request_id) && password(value),
            _ => true,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn section(&self) -> SectionKey {
        match self {
            Self::PreviewNativeSpace { .. } | Self::ConfirmNativeSpace { .. } => {
                SectionKey::NativeSpacePreview
            }
            Self::Load { page } => (*page).into(),
            Self::Space { action, .. } => match action {
                crate::SpaceAction::List => SectionKey::Spaces,
                crate::SpaceAction::Audit { .. } => SectionKey::SpaceAudit,
                crate::SpaceAction::Services { .. }
                | crate::SpaceAction::BindService { .. }
                | crate::SpaceAction::RevokeService { .. }
                | crate::SpaceAction::GrantServiceRule { .. }
                | crate::SpaceAction::RevokeServiceRule { .. } => SectionKey::SpaceServices,
                _ => SectionKey::SelectedSpace,
            },
            Self::SignIn { .. }
            | Self::RefreshSession
            | Self::ChangePassword { .. }
            | Self::RevokeLoginSession { .. } => SectionKey::Security,
            Self::LoadServiceEdgeNamespace { .. } | Self::SetServiceEdgeNamespace { .. } => {
                SectionKey::ServiceEdgeNamespace
            }
            Self::LoadServicesPage { .. } => SectionKey::Services,
            Self::PrivateServiceAccess { .. } => SectionKey::PrivateServiceAccess,
            Self::LoadPrivateServices { .. } => SectionKey::PrivateServiceDirectory,
            Self::LoadPrivateServiceRoutes { .. } => SectionKey::PrivateServiceRoutes,
            Self::StartPrivateServiceProxy { .. } | Self::StopPrivateServiceProxy { .. } => {
                SectionKey::PrivateServiceProxy
            }
            Self::InspectService { .. }
            | Self::CreateService { .. }
            | Self::UpdateService { .. }
            | Self::RevokeService { .. }
            | Self::StopServicePublication { .. } => SectionKey::SelectedService,
            Self::LoadAudit { .. } | Self::LoadRecentAudit { .. } => SectionKey::Audit,
            Self::LoadTurnEndpoints { .. } => SectionKey::TurnEndpoints,
            Self::LoadNodeUsage { .. } => SectionKey::NodeUsage,
            Self::EnrollLocalDevice { .. } | Self::RevokeDevice { .. } => SectionKey::Devices,
            Self::ApproveRemote { .. }
            | Self::ApproveMediaRemote { .. }
            | Self::RevokeRemote { .. } => SectionKey::Requests,
            Self::StartNativeSession { .. } | Self::StopNativeSession { .. } => {
                SectionKey::NativeSession
            }
            Self::StartBrowserHost { .. } | Self::StopBrowserHost { .. } => SectionKey::BrowserHost,
            Self::RevokeHostPermission { browser, .. } => {
                if *browser {
                    SectionKey::BrowserHost
                } else {
                    SectionKey::NativeSession
                }
            }
            Self::InspectRemote { .. }
            | Self::IssueRemotePermit { .. }
            | Self::RequestRemote { .. }
            | Self::RequestCodeAccess { .. }
            | Self::RequestRemoteByCode { .. }
            | Self::AuthorizeRemotePassword { .. } => SectionKey::SelectedRequest,
            Self::CreateAccount { .. } | Self::DisableAccount { .. } => SectionKey::Accounts,
            Self::SetPolicy { .. } => SectionKey::Policy,
            Self::SetPathLimit { .. } => SectionKey::PathLimits,
            Self::SetRelayQuota { .. } => SectionKey::RelayQuota,
            Self::RegisterNode { .. } | Self::RevokeNode { .. } => SectionKey::Nodes,
            Self::SetAuditRetention { .. } => SectionKey::AuditRetention,
            Self::LoadTrustedDevices { .. }
            | Self::TrustRemote { .. }
            | Self::RevokeDeviceTrust { .. } => SectionKey::TrustedDevices,
            Self::LoadRemotePassword { .. }
            | Self::ConfigureRemotePassword { .. }
            | Self::RevokeRemotePassword { .. } => SectionKey::RemotePassword,
            Self::LoadRemotePasswordOffer { .. } => SectionKey::RemotePasswordOffer,
        }
    }
}

#[derive(Clone, Copy)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum SectionKey {
    Security,
    Devices,
    Services,
    Spaces,
    SelectedSpace,
    SpaceAudit,
    SpaceServices,
    NativeSpacePreview,
    SelectedService,
    PrivateServiceAccess,
    PrivateServiceDirectory,
    PrivateServiceRoutes,
    PrivateServiceProxy,
    ServiceEdgeNamespace,
    Requests,
    SelectedRequest,
    Accounts,
    Policy,
    PathLimits,
    RelayQuota,
    RelayUsage,
    Nodes,
    TurnEndpoints,
    NativeDiscovery,
    NodeUsage,
    Audit,
    AuditRetention,
    TrustedDevices,
    RemotePassword,
    RemotePasswordOffer,
    NativeSession,
    BrowserHost,
}
#[cfg(not(target_arch = "wasm32"))]
impl From<Page> for SectionKey {
    fn from(page: Page) -> Self {
        match page {
            Page::AccountSecurity => Self::Security,
            Page::Devices => Self::Devices,
            Page::Services => Self::Services,
            Page::Spaces => Self::Spaces,
            Page::Requests => Self::Requests,
            Page::Accounts => Self::Accounts,
            Page::Policy => Self::Policy,
            Page::PathLimits => Self::PathLimits,
            Page::RelayQuota => Self::RelayQuota,
            Page::RelayUsage => Self::RelayUsage,
            Page::NativeDiscovery => Self::NativeDiscovery,
            Page::Nodes => Self::Nodes,
            Page::AuditRetention => Self::AuditRetention,
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl SectionKey {
    pub(crate) fn status(
        self,
        view: &mut Snapshot,
        loading: Option<crate::OperationId>,
        error: Option<crate::Failure>,
    ) {
        macro_rules! set {
            ($field:ident) => {{
                view.$field.loading = loading;
                view.$field.error = error;
            }};
        }
        match self {
            Self::Security => set!(security),
            Self::Devices => set!(devices),
            Self::Services => set!(services),
            Self::Spaces => set!(spaces),
            Self::NativeSpacePreview => {
                if error.is_some() {
                    view.native_space_preview.data = None;
                }
                set!(native_space_preview);
            }
            Self::SelectedSpace => {
                if error.is_some() {
                    view.selected_space.data = None;
                    view.space_audit = crate::Section::default();
                    view.space_services = crate::Section::default();
                }
                set!(selected_space);
            }
            Self::SpaceAudit => set!(space_audit),
            Self::SpaceServices => {
                if error.is_some() {
                    view.space_services.data = None;
                }
                set!(space_services);
            }
            Self::SelectedService => set!(selected_service),
            Self::PrivateServiceAccess => {
                if loading.is_some() || error.is_some() {
                    view.private_service_access.data = None;
                }
                set!(private_service_access);
            }
            Self::PrivateServiceDirectory => {
                if error.is_some() {
                    view.private_service_directory.data = None;
                }
                set!(private_service_directory);
            }
            Self::PrivateServiceRoutes => {
                if loading.is_some() || error.is_some() {
                    view.private_service_routes.data = None;
                }
                set!(private_service_routes);
            }
            Self::PrivateServiceProxy => {}
            Self::ServiceEdgeNamespace => {
                // A namespace section is scoped to its node. Never retain a previous
                // node's configuration while a new selection is loading or rejected.
                if loading.is_some() {
                    view.service_edge_namespace.data = None;
                }
                set!(service_edge_namespace);
            }
            Self::Requests => set!(requests),
            Self::SelectedRequest => set!(selected_request),
            Self::Accounts => set!(accounts),
            Self::Policy => set!(policy),
            Self::PathLimits => set!(path_limits),
            Self::RelayQuota => set!(relay_quota),
            Self::RelayUsage => set!(relay_usage),
            Self::NativeDiscovery => {
                if loading.is_some() || error.is_some() {
                    view.native_discovery.data = None;
                }
                set!(native_discovery);
            }
            Self::TurnEndpoints => {
                if loading.is_some() || error.is_some() {
                    view.turn_endpoints.data = None;
                }
                set!(turn_endpoints);
            }
            Self::Nodes => set!(nodes),
            Self::NodeUsage => set!(node_usage),
            Self::Audit => set!(audit),
            Self::AuditRetention => set!(audit_retention),
            Self::TrustedDevices => set!(trusted_devices),
            Self::RemotePassword => set!(remote_password),
            Self::RemotePasswordOffer => set!(remote_password_offer),
            Self::NativeSession => set!(native_session),
            Self::BrowserHost => set!(browser_host),
        }
    }
}

pub(crate) mod secret {
    use nestlink_auth::Secret;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &Secret, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.expose())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Secret, D::Error> {
        String::deserialize(deserializer).map(Secret::from_text)
    }
}

fn empty_action<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    Empty::deserialize(deserializer).map(|_| ())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn scoped_space_wire_keeps_outer_action_separate_from_nested_operation()
    -> Result<(), Box<dyn std::error::Error>> {
        let context = nestlink_auth::random_id();
        let space_id = nestlink_auth::random_id();
        let wire = serde_json::json!({
            "action": "space", "context": context,
            "space_action": {"operation": "read", "space_id": space_id,
                "cursor": {"after_member": null, "after_device": null, "after_invitation": null}}
        });
        let decoded: Action = serde_json::from_value(wire.clone())?;
        assert!(decoded.valid_input());
        assert_eq!(serde_json::to_value(&decoded)?, wire);
        let mut unknown = wire.clone();
        unknown["space_action"]["unexpected_authority"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Action>(unknown).is_err());
        let mut missing = wire;
        missing
            .as_object_mut()
            .ok_or("expected action object")?
            .remove("space_action");
        assert!(serde_json::from_value::<Action>(missing).is_err());
        Ok(())
    }

    #[test]
    fn native_relay_selection_keeps_legacy_json_default_and_rejects_invalid_local_ids()
    -> Result<(), Box<dyn std::error::Error>> {
        let request_id = nestlink_auth::random_id();
        let legacy: Action = serde_json::from_value(
            serde_json::json!({"action":"start_native_session","request_id":request_id}),
        )?;
        assert!(legacy.valid_input());
        assert!(matches!(
            legacy,
            Action::StartNativeSession {
                relay_node_id: None,
                ..
            }
        ));
        let node_id = nestlink_auth::random_id();
        let selected: Action = serde_json::from_value(
            serde_json::json!({"action":"start_native_session","request_id":request_id,"relay_node_id":node_id}),
        )?;
        assert!(selected.valid_input());
        assert_eq!(serde_json::to_value(&selected)?["relay_node_id"], node_id);
        for invalid in ["", "https://relay.example", "../node", "not-a-node"] {
            let action = Action::StartNativeSession {
                request_id: request_id.clone(),
                relay_node_id: Some(invalid.into()),
            };
            assert!(!action.valid_input());
        }
        Ok(())
    }
}
mod optional_secret {
    use nestlink_auth::Secret;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        value: &Option<Secret>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => serializer.serialize_some(value.expose()),
            None => serializer.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Secret>, D::Error> {
        Option::<String>::deserialize(deserializer).map(|value| value.map(Secret::from_text))
    }
}
