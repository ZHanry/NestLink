use nestlink_protocol::service_plane::publication::ServiceEdgeNamespaceView;
use nestlink_protocol::{
    ErrorCode,
    api::*,
    native_displays::{DisplayCatalogKey, DisplayDescriptor},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(pub(crate) u64);
impl OperationId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Running,
    Stopping,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    Disconnected,
    VerifyingServer,
    SignedOut,
    SigningIn,
    SignedIn,
    Expired,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerView {
    pub origin: String,
    pub deployment_id: String,
    pub approved_issuer: [u8; 32],
    pub verified_health: Option<HealthResponse>,
    pub error: Option<Failure>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationView {
    pub device_id: String,
    pub public_key_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Transport,
    IceConnection,
    Timeout,
    Rejected,
    SignInRequired,
    Trust,
    Invalid,
    Capacity,
    NativeSessionUnavailable,
    NativeSessionCancelled,
    NetworkChanged,
    PermitExpired,
    LocalIdentityRequired,
    CoreStopped,
    StaleGeneration,
    Superseded,
}

/// A stable, non-sensitive error. HTTP URLs, bodies and credential values are omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub kind: FailureKind,
    pub status: Option<u16>,
    pub code: Option<ErrorCode>,
}
impl Failure {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn local(kind: FailureKind) -> Self {
        Self {
            kind,
            status: None,
            code: None,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn authentication_rejected(&self) -> bool {
        self.kind == FailureKind::SignInRequired
            || self.status == Some(401)
            || self.code == Some(ErrorCode::AuthRequired)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Section<T> {
    pub data: Option<Arc<T>>,
    pub loading: Option<OperationId>,
    pub error: Option<Failure>,
}
impl<T> Default for Section<T> {
    fn default() -> Self {
        Self {
            data: None,
            loading: None,
            error: None,
        }
    }
}
impl<T> Clone for Section<T> {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            loading: self.loading,
            error: self.error.clone(),
        }
    }
}
impl<T> Section<T> {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn replace(&mut self, data: T) {
        self.data = Some(Arc::new(data));
        self.error = None;
    }
}

#[derive(Serialize, Deserialize)]
pub struct TrustedDevices {
    pub host_device_id: String,
    pub devices: Vec<TrustedDeviceView>,
}
#[derive(Serialize, Deserialize)]
pub struct HostRemotePassword {
    pub host_device_id: String,
    pub settings: RemotePasswordView,
}
#[derive(Serialize, Deserialize)]
pub struct RemotePasswordOffer {
    pub request_id: String,
    pub settings: RemotePasswordView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeSessionStatus {
    Establishing,
    Connected,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserHostStatus {
    Establishing,
    Connected,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeSessionStopReason {
    Revoked,
    Expired,
    TransportLost,
    ProtocolViolation,
    NetworkChanged,
    PlatformChanged,
    Suspended,
    ClockInvalid,
    UserCancelled,
    ExplicitExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeSessionCleanup {
    NotAttached,
    Succeeded,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOfflineTransport {
    Quic,
    Tls,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeOfflineBudget {
    pub remaining_bytes: u64,
    pub remaining_file_write_bytes: u64,
    pub connection_attempts: u32,
    pub remaining_lifetime_ms: u64,
    pub stopped: bool,
}

/// Sanitized facts of one independent offline authority. This does not carry
/// its signature, process key, original online permit or transferable admission.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeOfflineView {
    pub space_id: String,
    pub bundle_id: String,
    pub request_id: String,
    pub connection_generation: u64,
    pub is_host: bool,
    pub operations: Vec<nestlink_protocol::offline::OfflineRemoteOperation>,
    pub transport: NativeOfflineTransport,
    pub status: NativeSessionStatus,
    pub budget: NativeOfflineBudget,
    pub stop_reason: Option<NativeSessionStopReason>,
    pub cleanup: Option<NativeSessionCleanup>,
    pub failure: Option<Failure>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeOfflineStop {
    pub reason: NativeSessionStopReason,
    pub cleanup: NativeSessionCleanup,
    pub failure: Option<Failure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSessionEffects {
    pub cancel_channels: bool,
    pub release_inputs: bool,
    pub discard_queues: bool,
    pub close_allocations: bool,
}

/// Sanitized lifecycle facts from the one session owned by the app core.
/// Peer addresses and permit material are deliberately omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSessionView {
    pub request_id: String,
    pub connection_generation: u64,
    pub lease_sequence: u64,
    /// First generation of this uninterrupted, internally proved recovery
    /// lineage. Every successor is authenticated as exactly previous + 1;
    /// explicit starts clear the receipt. Retained through cleanup so a UI
    /// that missed intermediate snapshots can close its own successor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_chain_origin_generation: Option<u64>,
    pub status: NativeSessionStatus,
    /// True only for a connected, locally hosted session whose validated
    /// permit grants View. UI capture sources use this as their authorization gate.
    pub host_view_authorized: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_permissions: Vec<i32>,
    pub path: Option<i32>,
    /// Local observations of this exact proved session. Old IPC snapshots may
    /// omit this field; unknown/expired measurements remain `None`.
    #[serde(default)]
    pub quality: Option<NativePathQualityView>,
    pub stop_reason: Option<NativeSessionStopReason>,
    pub stop_effects: Option<NativeSessionEffects>,
    pub cleanup: Option<NativeSessionCleanup>,
    pub failure: Option<Failure>,
}

impl NativeSessionView {
    /// The original business owner has completed cleanup and the core retains
    /// its bounded recovery source. This state grants no screen or input I/O.
    pub fn is_recovering(&self) -> bool {
        self.status == NativeSessionStatus::Establishing
            && matches!(
                self.stop_reason,
                Some(
                    NativeSessionStopReason::TransportLost
                        | NativeSessionStopReason::NetworkChanged
                )
            )
            && matches!(
                self.cleanup,
                Some(NativeSessionCleanup::Succeeded | NativeSessionCleanup::NotAttached)
            )
            && self.failure.is_none()
    }
}

/// Sanitized selected-carrier facts and local measurements. No peer address,
/// signature, permit bytes or transferable authorization enters the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePathQualityView {
    pub transport: Transport,
    pub candidate_kind: CandidateKind,
    pub network_generation: u64,
    pub bilateral_ice: bool,
    pub original_binding: Option<NativePathObservationBindingView>,
    pub rtt_us: Option<u64>,
    /// Change between locally observed smoothed RTTs, not one-way jitter.
    pub smoothed_rtt_change_us: Option<u64>,
    pub packet_window: Option<NativePacketObservationWindow>,
    pub business_tx: Option<NativeBusinessTxWindow>,
    pub available_bytes_per_second: Option<u64>,
    pub cost: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePathObservationBindingView {
    pub business_grant_sha256: [u8; 32],
    pub business_generation: u64,
    pub path_grant_id: Option<String>,
    pub transport_group: Option<[u8; 32]>,
    pub route_binding: Option<[u8; 32]>,
}

/// Consecutive local Quinn counter deltas; deferred losses can refer to older
/// packets, so these counters do not define a loss probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePacketObservationWindow {
    pub duration_ms: u64,
    pub sent_packets: u64,
    pub newly_declared_lost_packets: u64,
}

/// Complete payload bytes accepted by the local transport, not delivery or
/// available capacity. Proof, renewal, framing and retransmission are excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBusinessTxWindow {
    pub duration_ms: u64,
    pub payload_bytes: u64,
    pub bytes_per_second: Option<u64>,
}

/// Sanitized state for the independently owned browser-facing host endpoint.
/// Connected is published only after the WebRTC mutual proof and capture attach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHostView {
    pub request_id: String,
    pub connection_generation: u64,
    pub lease_sequence: u64,
    pub status: BrowserHostStatus,
    pub host_view_authorized: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_permissions: Vec<i32>,
    /// Exact permit/proof identity for this browser endpoint. The Core
    /// generation used by IPC is deliberately separate from this stable
    /// session binding, so ordinary UI actions do not invalidate it.
    pub binding: Option<BrowserHostBinding>,
    /// Candidate screens are exposed only to the local desktop UI. They do
    /// not become capture authority until the exact catalog is approved.
    pub displays: BrowserHostDisplayView,
    pub data: BrowserHostDataView,
    pub path: Option<i32>,
    pub stop_reason: Option<NativeSessionStopReason>,
    pub stop_effects: Option<NativeSessionEffects>,
    pub cleanup: Option<NativeSessionCleanup>,
    pub failure: Option<Failure>,
}

/// Sanitized local display offer for a browser-host session. The catalog key
/// binds consent to one request and proved connection generation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHostDisplayView {
    pub catalog: Option<DisplayCatalogKey>,
    pub displays: Vec<DisplayDescriptor>,
    pub approval_required: bool,
    pub approved_sources: Vec<u32>,
    pub initial_source: Option<u32>,
}

/// Status of the locally approved TCP/UDP/HTTP/HTTPS target host. This never grants a
/// remote peer permission by itself; it reports the daemon-owned runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalServiceHostStatus {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalServiceHostView {
    pub service_id: String,
    pub service_name: String,
    /// The exact revision shown to the local user before approval.
    pub approved_from_revision: u64,
    /// The server's revision returned by target approval, normally N + 1.
    pub approved_revision: Option<u64>,
    pub protocol: String,
    /// Canonical numeric SocketAddr chosen on this device.
    pub address: String,
    pub status: LocalServiceHostStatus,
    /// True means cleanup failed or could not be certified; it is never
    /// represented as Stopped until the runtime reports physical completion.
    pub cleanup_failed: bool,
    pub failure: Option<Failure>,
}

/// Short-lived, one-use preview sent only over mutually authenticated local
/// IPC. The UI must show `service`, `protocol`, and `address`, plus the local
/// TLS identity when HTTPS is selected, before sending the nonce to start.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalServiceHostPreview {
    pub nonce: String,
    pub service: ServiceView,
    pub protocol: String,
    pub address: String,
    /// Local HTTPS backend trust is never sent to the management server. Only
    /// its server name and trust-binding digest are echoed for review.
    pub backend_tls_server_name: Option<String>,
    pub backend_tls_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private: Option<LocalPrivateServiceHostChoice>,
    pub lifetime_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPrivateServiceHostChoice {
    pub space_id: String,
    pub listen_ip: std::net::IpAddr,
    pub grant_own_account: bool,
}

/// User-selected trust for an HTTPS backend. These DER roots only travel over
/// authenticated desktop-to-daemon IPC and are retained by the local owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalHttpsBackendConfig {
    pub server_name: String,
    pub ca_certificates_der: Vec<Vec<u8>>,
}

/// Exact local selection and the snapshot that the user reviewed. This is an
/// application request, not a transferable service authorization.
pub struct LocalServiceHostRequest {
    pub runtime_id: String,
    pub expected_generation: u64,
    pub expected_snapshot_revision: u64,
    pub service_id: String,
    pub service_revision: u64,
    pub definition_sha256: String,
    pub protocol: String,
    pub address: String,
    pub backend_tls: Option<LocalHttpsBackendConfig>,
    pub private: Option<LocalPrivateServiceHostChoice>,
}

/// Identifies one browser-host proof session independently of UI/action
/// generations and lease renewals. It is never interchangeable with a native
/// session binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserHostBinding {
    pub request_id: String,
    pub session_id: String,
    pub controller_device_id: String,
    pub host_device_id: String,
    pub controller_key_sha256: [u8; 32],
    pub host_key_sha256: [u8; 32],
    pub permit_sha256: [u8; 32],
    pub connection_generation: u64,
}

/// Sanitized browser data consent and selected roots. OS paths and clipboard
/// contents are never part of a Core snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHostDataView {
    pub files_available: bool,
    pub clipboard_available: bool,
    pub permitted_file_read: bool,
    pub permitted_file_write: bool,
    pub permitted_clipboard_read: bool,
    pub permitted_clipboard_write: bool,
    pub local_file_read: bool,
    pub local_file_write: bool,
    pub local_clipboard_read: bool,
    pub local_clipboard_write: bool,
    /// Once clipboard directions are removed they cannot be re-enabled on the
    /// same proof session; a new browser session is required.
    pub clipboard_restart_required: bool,
    pub read_roots: Vec<BrowserHostFileRootView>,
    pub write_roots: Vec<BrowserHostFileRootView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserHostFileRootView {
    pub root_id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Connect,
    SignIn,
    Refresh,
    Logout,
    Load,
    LoadServiceEdgeNamespace,
    SetServiceEdgeNamespace,
    CreateService,
    UpdateService,
    RevokeService,
    ManageSpace,
    EnrollDevice,
    RevokeDevice,
    RequestRemote,
    ApproveRemote,
    RevokeRemote,
    IssueRemotePermit,
    StartNativeSession,
    StopNativeSession,
    RevokeHostPermission,
    StartBrowserHost,
    StopBrowserHost,
    StartLocalServiceHost,
    StartPrivateServiceProxy,
    StopPrivateServiceProxy,
    ChangePassword,
    CreateAccount,
    DisableAccount,
    SetPolicy,
    SetPathLimit,
    SetRelayQuota,
    RegisterNode,
    RevokeNode,
    SetAuditRetention,
    TrustRemote,
    RevokeDeviceTrust,
    ConfigureRemotePassword,
    RevokeRemotePassword,
    AuthorizeRemotePassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Queued,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
    Superseded,
}
impl OperationStatus {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn terminal(self) -> bool {
        !matches!(self, Self::Queued | Self::Running | Self::Cancelling)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteEffect {
    None,
    Committed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PublicOutput {
    None,
    Created { id: String },
    Revision { revision: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationResult {
    pub id: OperationId,
    pub generation: u64,
    pub kind: OperationKind,
    pub status: OperationStatus,
    pub remote_effect: RemoteEffect,
    pub failure: Option<Failure>,
    pub output: PublicOutput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub sequence: u64,
    pub result: OperationResult,
}

/// Live notifications tell consumers when to refresh their usual authorized reads.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementUpdates {
    pub connected: bool,
    pub devices_changed: u64,
    pub requests_changed: u64,
}

/// The local UI needs the same timestamps and counts as the SDK. Serialize the
/// repeated bucket values as pairs to keep them compact on the daemon connection.
#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceTrafficWindow {
    pub observed_at_unix_ms: u64,
    pub coverage_start_unix_ms: u64,
    pub bucket_width_ms: u64,
    pub series: Vec<ServiceTrafficWindowSeries>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceTrafficWindowSeries {
    pub service_id: String,
    /// Interval start in Unix milliseconds and confirmed bytes.
    pub buckets: Vec<(u64, u64)>,
}

impl From<ServiceTraffic> for ServiceTrafficWindow {
    fn from(traffic: ServiceTraffic) -> Self {
        Self {
            observed_at_unix_ms: traffic.observed_at_unix_ms,
            coverage_start_unix_ms: traffic.coverage_start_unix_ms,
            bucket_width_ms: traffic.bucket_width_ms,
            series: traffic
                .series
                .into_iter()
                .map(|series| ServiceTrafficWindowSeries {
                    service_id: series.service_id,
                    buckets: series
                        .buckets
                        .into_iter()
                        .map(|bucket| (bucket.starts_at_unix_ms, bucket.admitted_bytes))
                        .collect(),
                })
                .collect(),
        }
    }
}

/// Each update is a new immutable snapshot. All lists are actual SDK responses;
/// `None` means not loaded, while an empty loaded list means the server returned none.
#[derive(Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub revision: u64,
    pub generation: u64,
    pub lifecycle: Lifecycle,
    pub authentication: Authentication,
    pub server: Option<ServerView>,
    /// An installation fact, not evidence of account ownership or registration.
    pub installation: Option<InstallationView>,
    pub principal: Option<Principal>,
    pub authentication_error: Option<Failure>,
    pub security: Section<MeResponse>,
    pub devices: Section<Vec<DeviceView>>,
    #[serde(default)]
    pub share_device_thumbnail: bool,
    #[serde(default)]
    pub remote_control_paused: bool,
    pub services: Section<ServicePage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_traffic: Vec<Arc<ServiceTrafficWindow>>,
    #[serde(default)]
    pub spaces: Section<Vec<nestlink_protocol::spaces::SpaceView>>,
    #[serde(default)]
    pub space_context: String,
    #[serde(default)]
    pub selected_space: Section<crate::SpaceDetailsPage>,
    #[serde(default)]
    pub space_audit: Section<Vec<nestlink_protocol::spaces::SpaceAuditEntry>>,
    #[serde(default)]
    pub space_services: Section<crate::SpaceServicePage>,
    #[serde(default)]
    pub native_space_preview: Section<crate::NativeSpacePreview>,
    pub selected_service: Section<ServiceView>,
    #[serde(default)]
    pub private_service_access: Section<crate::PrivateServiceAccessView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_service_proxy: Option<crate::PrivateServiceProxyView>,
    #[serde(default)]
    pub private_service_directory: Section<crate::PrivateServiceDirectory>,
    #[serde(default)]
    pub private_service_routes:
        Section<nestlink_protocol::services::private::PrivateServiceRouteOptions>,
    #[serde(default)]
    pub service_edge_namespace: Section<ServiceEdgeNamespaceView>,
    pub requests: Section<Vec<RemoteView>>,
    #[serde(default)]
    pub management_updates: ManagementUpdates,
    pub selected_request: Section<RemoteView>,
    #[serde(default, with = "selected_media_scope_wire")]
    pub selected_media_scope: Section<Option<nestlink_protocol::media_authority::FrozenMediaScope>>,
    pub native_session: Section<NativeSessionView>,
    #[serde(default)]
    pub native_offline: Option<NativeOfflineView>,
    /// This installation's explicit local dialing consent; never server data.
    pub native_network: crate::NativeNetworkSettings,
    /// Independent CAS fence for this installation's local network approval.
    pub native_network_revision: u64,
    /// Last save in this runtime; false means committed with uncertain durability.
    pub native_network_durable: Option<bool>,
    pub browser_host: Section<BrowserHostView>,
    /// Native desktop only. Android and web never create a local target host.
    pub local_service_host: Option<LocalServiceHostView>,
    pub accounts: Section<Vec<AccountView>>,
    pub policy: Section<PolicyResponse>,
    pub path_limits: Section<Vec<PathLimit>>,
    pub relay_quota: Section<RelayQuota>,
    pub relay_usage: Section<RelayUsage>,
    #[serde(default)]
    pub native_discovery: Section<NativeDiscoveryConfig>,
    #[serde(default)]
    pub turn_endpoints: Section<TurnEndpointsView>,
    pub nodes: Section<Vec<NodeView>>,
    pub node_usage: Section<NodeUsagePage>,
    pub audit: Section<AuditPage>,
    pub audit_retention: Section<AuditRetention>,
    pub trusted_devices: Section<TrustedDevices>,
    pub remote_password: Section<HostRemotePassword>,
    pub remote_password_offer: Section<RemotePasswordOffer>,
    pub operations: Vec<OperationResult>,
    pub events: Vec<Event>,
    pub event_sequence: u64,
    /// True only after the SDK's actual logout response confirmed revocation.
    pub logout_confirmed: Option<bool>,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            revision: 0,
            generation: 1,
            lifecycle: Lifecycle::Running,
            authentication: Authentication::Disconnected,
            server: None,
            installation: None,
            principal: None,
            authentication_error: None,
            security: Section::default(),
            devices: Section::default(),
            share_device_thumbnail: false,
            remote_control_paused: false,
            services: Section::default(),
            service_traffic: Vec::new(),
            spaces: Section::default(),
            space_context: String::new(),
            selected_space: Section::default(),
            space_audit: Section::default(),
            space_services: Section::default(),
            native_space_preview: Section::default(),
            selected_service: Section::default(),
            private_service_access: Section::default(),
            private_service_proxy: None,
            private_service_directory: Section::default(),
            private_service_routes: Section::default(),
            service_edge_namespace: Section::default(),
            requests: Section::default(),
            management_updates: ManagementUpdates::default(),
            selected_request: Section::default(),
            selected_media_scope: Section::default(),
            native_session: Section::default(),
            native_offline: None,
            native_network: crate::NativeNetworkSettings::default(),
            native_network_revision: 0,
            native_network_durable: None,
            browser_host: Section::default(),
            local_service_host: None,
            accounts: Section::default(),
            policy: Section::default(),
            path_limits: Section::default(),
            relay_quota: Section::default(),
            relay_usage: Section::default(),
            native_discovery: Section::default(),
            turn_endpoints: Section::default(),
            nodes: Section::default(),
            node_usage: Section::default(),
            audit: Section::default(),
            audit_retention: Section::default(),
            trusted_devices: Section::default(),
            remote_password: Section::default(),
            remote_password_offer: Section::default(),
            operations: Vec::new(),
            events: Vec::new(),
            event_sequence: 0,
            logout_confirmed: None,
        }
    }
}
impl Snapshot {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn clear_account(&mut self) {
        self.principal = None;
        self.security = Section::default();
        self.devices = Section::default();
        self.services = Section::default();
        self.service_traffic.clear();
        self.spaces = Section::default();
        self.space_context.clear();
        self.selected_space = Section::default();
        self.space_audit = Section::default();
        self.space_services = Section::default();
        self.native_space_preview = Section::default();
        self.selected_service = Section::default();
        self.private_service_access = Section::default();
        self.private_service_proxy = None;
        self.private_service_directory = Section::default();
        self.private_service_routes = Section::default();
        self.service_edge_namespace = Section::default();
        self.requests = Section::default();
        self.selected_request = Section::default();
        self.selected_media_scope = Section::default();
        self.accounts = Section::default();
        self.policy = Section::default();
        self.path_limits = Section::default();
        self.relay_quota = Section::default();
        self.relay_usage = Section::default();
        self.nodes = Section::default();
        self.node_usage = Section::default();
        self.audit = Section::default();
        self.audit_retention = Section::default();
        self.trusted_devices = Section::default();
        self.remote_password = Section::default();
        self.remote_password_offer = Section::default();
        self.authentication_error = None;
        self.logout_confirmed = None;
    }
}

mod selected_media_scope_wire {
    use super::{Failure, OperationId, Section};
    use nestlink_protocol::media_authority::FrozenMediaScope;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    #[derive(Serialize, Deserialize)]
    struct WireSection<T> {
        data: Option<T>,
        loading: Option<OperationId>,
        error: Option<Failure>,
        // Both an unloaded section and a completed review without a media scope
        // serialize their data as null. Carry the latter fact separately on IPC.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reviewed_without_scope: bool,
    }

    pub(super) fn serialize<S: Serializer>(
        section: &Section<Option<FrozenMediaScope>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let scope = section.data.as_deref();
        WireSection {
            data: scope.and_then(Option::as_ref),
            loading: section.loading,
            error: section.error.clone(),
            reviewed_without_scope: scope.is_some_and(Option::is_none),
        }
        .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Section<Option<FrozenMediaScope>>, D::Error> {
        let wire = WireSection::<FrozenMediaScope>::deserialize(deserializer)?;
        Ok(Section {
            data: wire
                .data
                .map(|scope| Arc::new(Some(scope)))
                .or_else(|| wire.reviewed_without_scope.then(|| Arc::new(None))),
            loading: wire.loading,
            error: wire.error,
        })
    }
}

#[cfg(test)]
mod selected_media_scope_tests {
    use super::Snapshot;
    use std::sync::Arc;

    #[test]
    fn snapshot_json_distinguishes_unloaded_and_reviewed_without_media() -> serde_json::Result<()> {
        for inspected in [false, true] {
            let mut snapshot = Snapshot::default();
            snapshot.selected_media_scope.data = inspected.then(|| Arc::new(None));
            let encoded = serde_json::to_vec(&snapshot)?;
            let decoded: Snapshot = serde_json::from_slice(&encoded)?;
            assert_eq!(
                decoded.selected_media_scope.data,
                snapshot.selected_media_scope.data
            );
        }
        Ok(())
    }
}
