pub use crate::network_access::{NetworkAccessRequest, NetworkAccessStart, NetworkAccessView};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Deployment-administrator controls. These never grant business or IP access.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkAuthorityRequest {
    pub expected_revision: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkMemberRequest {
    pub expected_policy_revision: u64,
    pub expected_membership_epoch: u64,
    pub role: crate::network::SpaceRole,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRevokeMemberRequest {
    pub expected_policy_revision: u64,
    pub expected_membership_epoch: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkIssueRequest {
    pub grant_id: String,
    pub expected_policy_epoch: u64,
    pub expected_membership_epoch: u64,
    pub expires_at_unix_ms: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRevokeGrantRequest {
    pub expected_revision: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyView {
    pub schema_version: u32,
    pub deployment_id: String,
    pub space_id: String,
    pub authority_public_key: String,
    pub revision: u64,
    pub policy_epoch: u64,
    pub observed_at_unix_ms: u64,
}
/// A fixed approved business pair. The caller cannot select peers, keys,
/// roles, grant IDs or a replacement lifetime.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemotePreparationRequest {
    pub expected_space_revision: u64,
    pub expected_policy_epoch: u64,
    pub connection_generation: u64,
    pub permit_sha256: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemotePreparationView {
    pub request_id: String,
    pub connection_generation: u64,
    pub permit_sha256: String,
    pub policy: NetworkPolicyView,
    pub controller_membership: NetworkGrantView,
    pub host_membership: NetworkGrantView,
}
/// Deployment-admin compare-and-swap. Keys are derived on the server; a remote
/// response never authorizes changing an operator's locally pinned key.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkAuthorityChangeRequest {
    pub expected_revision: u64,
    pub expected_policy_epoch: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkAuthorityView {
    pub policy: NetworkPolicyView,
    pub signing_generation: u64,
    pub revoked: bool,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkMemberView {
    pub installation_id: String,
    pub public_key: String,
    pub membership_epoch: u64,
    pub role: crate::network::SpaceRole,
    pub active: bool,
    pub policy: NetworkPolicyView,
}
/// Exact canonical claims and signature, base64url without padding. Keep these
/// credentials out of logs, telemetry, events and diagnostic views.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkGrantView {
    pub schema_version: u32,
    pub grant_id: String,
    pub claims: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemotePathRequest {
    pub connectivity_grant_id: String,
    pub path_grant_id: String,
    pub controller_membership_grant_id: String,
    pub host_membership_grant_id: String,
    pub expected_policy_epoch: u64,
    pub expires_at_unix_ms: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemotePathView {
    pub request_id: String,
    pub controller_membership: NetworkGrantView,
    pub host_membership: NetworkGrantView,
    pub connectivity: NetworkGrantView,
    pub path: NetworkGrantView,
}

/// A separate one-hop network reservation. The signed device allocation
/// request proves participation in the already approved business session;
/// current policy and registered node facts determine the relay and limits.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRelayRequest {
    pub path: NetworkRemotePathRequest,
    pub transit_grant_id: String,
    pub allocation: RelayAllocationRequest,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRelayView {
    pub path: NetworkRemotePathView,
    pub transit: NetworkGrantView,
    pub allocation_id: String,
    pub node: NodeEndpointsView,
}

/// Two independently reserved one-hop routes under one original PathGrant.
/// Members are ordered by allocation ID; this order does not select a primary.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRouteSetMemberRequest {
    pub allocation_id: String,
    pub transit_grant_id: String,
    pub node_id: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRouteSetRequest {
    pub set_id: String,
    pub path: NetworkRemotePathRequest,
    pub members: [NetworkRemoteRouteSetMemberRequest; 2],
    pub device_id: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRouteSetMemberView {
    pub allocation_id: String,
    pub transit: NetworkGrantView,
    pub node: NodeEndpointsView,
    /// Current authorization of the original node identity and relay role.
    /// Unlike availability, explicit withdrawal must stop a retained path.
    pub authorized: bool,
    /// Current management observation of this original node binding. An
    /// unavailable member does not revoke another member's original authority.
    pub available: bool,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRouteSetView {
    pub set_id: String,
    pub path: NetworkRemotePathView,
    pub members: [NetworkRemoteRouteSetMemberView; 2],
}

/// Ordered from the canonical first business peer. A single device signature
/// binds the entire requested chain, including the exact current topology.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRelayChainRequest {
    pub route_id: String,
    pub path: NetworkRemotePathRequest,
    pub node_ids: [String; 2],
    pub transit_grant_ids: [String; 2],
    pub topology_digests: [[u8; 32]; 2],
    pub device_id: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoteRelayChainView {
    pub route_id: String,
    pub path: NetworkRemotePathView,
    pub transits: [NetworkGrantView; 2],
    pub nodes: [NodeEndpointsView; 2],
    pub topology_digests: [[u8; 32]; 2],
}

/// Discovery inputs supplied by the authenticated, pinned deployment. Local
/// private-network consent is deliberately absent from this response.
/// PCP policy has its own additive endpoint to preserve this strict JSON shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeDiscoveryConfig {
    pub deployment_id: String,
    pub stun_servers: Vec<std::net::SocketAddr>,
}
/// Deployment consent alone cannot authorize or select a local PCP gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativePcpPolicy {
    pub deployment_id: String,
    pub allowed: bool,
}
impl NativePcpPolicy {
    pub fn validate(&self) -> Result<(), crate::ContractError> {
        if !crate::valid_id(&self.deployment_id) {
            return Err(crate::ContractError::new(
                crate::ErrorCode::InvalidMessage,
                "invalid native PCP policy",
            ));
        }
        Ok(())
    }
}
impl NativeDiscoveryConfig {
    /// WebRTC uses the same pinned deployment STUN endpoints as native QUIC.
    /// Formatting SocketAddr preserves brackets around IPv6 literals.
    pub fn webrtc_stun_urls(&self) -> Result<Vec<String>, crate::ContractError> {
        self.validate()?;
        Ok(self
            .stun_servers
            .iter()
            .map(|address| format!("stun:{address}"))
            .collect())
    }

    pub fn validate(&self) -> Result<(), crate::ContractError> {
        let invalid = || {
            crate::ContractError::new(
                crate::ErrorCode::InvalidMessage,
                "invalid deployment discovery configuration",
            )
        };
        if !crate::valid_id(&self.deployment_id) || self.stun_servers.len() > 4 {
            return Err(invalid());
        }
        let mut seen = std::collections::HashSet::new();
        for address in &self.stun_servers {
            if address.port() == 0
                || !crate::turn::safe_turn_peer_address(address.ip())
                || matches!(address, std::net::SocketAddr::V6(v6)
                    if v6.scope_id() != 0 || v6.flowinfo() != 0)
                || !seen.insert(*address)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceDescriptor {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub public_key: String,
    pub capabilities: Vec<String>,
    pub path_mode: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRegistration {
    pub challenge_id: String,
    pub device: DeviceDescriptor,
    pub signature: String,
}
/// A browser endpoint identity is tied to a management-authenticated registration
/// challenge and receives a fixed, server-enforced ten-minute lifetime.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserEndpointRegistration {
    pub challenge_id: String,
    pub device: DeviceDescriptor,
    pub signature: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserEndpointLease {
    pub device_id: String,
    pub expires_at_unix_ms: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteRequest {
    pub id: String,
    pub controller_device_id: String,
    pub host_device_id: String,
    pub permissions: Vec<i32>,
    pub path_mode: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalChoice {
    pub approved: bool,
    pub permissions: Vec<i32>,
    pub paths: Vec<i32>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSubmission {
    pub choice: ApprovalChoice,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustChoice {
    pub expected_revision: u64,
    pub expires_at_unix_ms: u64,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustSubmission {
    pub choice: TrustChoice,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRevocation {
    pub expected_revision: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct TrustedDeviceView {
    pub host_device_id: String,
    pub controller_device_id: String,
    pub host_key_sha256: String,
    pub controller_key_sha256: String,
    pub permissions: Vec<i32>,
    pub paths: Vec<i32>,
    pub revision: u64,
    pub expires_at_unix_ms: u64,
    pub active: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct TrustedDevicesResponse {
    pub devices: Vec<TrustedDeviceView>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordSettings {
    pub expected_revision: u64,
    pub permissions: Vec<i32>,
    pub paths: Vec<i32>,
    pub expires_at_unix_ms: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordChoice {
    pub settings: RemotePasswordSettings,
    pub password: String,
}
impl Drop for RemotePasswordChoice {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordSetup {
    pub challenge_id: String,
    pub choice: RemotePasswordChoice,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordAttempt {
    pub expected_revision: u64,
    pub password: String,
}
impl Drop for RemotePasswordAttempt {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordSubmission {
    pub attempt: RemotePasswordAttempt,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteCodeAccessChoice {
    pub id: String,
    pub controller_device_id: String,
    pub code: u32,
    pub permissions: Vec<i32>,
    pub path_mode: String,
    pub kind: CodeAccessKind,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeAccessKind {
    Trusted,
    Confirm,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteCodeAccessSubmission {
    pub challenge_id: String,
    pub choice: RemoteCodeAccessChoice,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteDeviceCodeChoice {
    pub id: String,
    pub controller_device_id: String,
    pub code: u32,
    pub permissions: Vec<i32>,
    pub path_mode: String,
    pub password: String,
}
impl Drop for RemoteDeviceCodeChoice {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteDeviceCodeSubmission {
    pub challenge_id: String,
    pub choice: RemoteDeviceCodeChoice,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePasswordRevocation {
    pub expected_revision: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RemotePasswordView {
    pub revision: u64,
    pub permissions: Vec<i32>,
    pub paths: Vec<i32>,
    pub expires_at_unix_ms: u64,
    pub active: bool,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenewalSubmission {
    pub lease_sequence: u64,
    pub controller_signature: String,
    pub host_signature: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionChoice {
    pub previous_permit_sha256: String,
    pub connection_generation: u64,
    pub lease_sequence: u64,
    pub nonce: String,
    /// Absent on v15 exchanges: omission preserves their exact signed bytes.
    /// New callers explicitly opt into this contract; legacy coordinators must
    /// reject it instead of approving an unrecognised target selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_recovery: Option<NetworkRouteRecoveryChoice>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRouteRecoveryChoice {
    pub version: u32,
    pub capability: String,
    pub space_id: String,
    pub route_set_id: String,
    pub path_grant_id: String,
    pub original_fingerprint: String,
    pub transport_group: String,
    pub previous_path_epoch: u64,
    pub target_node_id: String,
    pub target_route_binding: String,
    pub expires_at_unix_ms: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionSubmission {
    pub choice: ReconnectionChoice,
    pub controller_signature: String,
    pub host_signature: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionOffer {
    pub choice: ReconnectionChoice,
    pub controller_signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionApproval {
    pub choice: ReconnectionChoice,
    pub host_signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionResponse {
    pub grant: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconnectionState {
    pub offer: Option<ReconnectionOffer>,
    pub host_signature: Option<String>,
    pub grant: Option<String>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub username: String,
    pub password: String,
    pub factor: Option<String>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreLogin {
    pub session_id: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Refresh {
    pub refresh_token: Option<String>,
    pub generation: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
    pub factor: Option<String>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAccount {
    pub username: String,
    pub password: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    pub server_forwarding: String,
    pub peer_path_mode: String,
    pub public_ingress: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub expected_revision: u64,
    pub policy: NetworkPolicy,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathLimitUpdate {
    pub expected_revision: u64,
    pub path_mode: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeDevice {
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Principal {
    pub account_id: String,
    pub session_id: String,
    pub name: String,
    pub is_admin: bool,
    pub access_expires: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct LoginResponse {
    pub principal: Principal,
    pub access_token: String,
    pub refresh_token: String,
    pub generation: u64,
    pub refresh_expires: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct MeResponse {
    pub principal: Principal,
    #[serde(default)]
    pub sessions: Vec<LoginSessionView>,
    #[serde(default)]
    pub session_management_available: bool,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct LoginSessionView {
    pub session_id: String,
    pub device_name: Option<String>,
    pub client: Option<String>,
    pub platform: Option<String>,
    pub created_at: Option<u64>,
    pub last_active_at: Option<u64>,
    pub expires_at: u64,
    pub current: bool,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AccountView {
    pub id: String,
    pub name: String,
    pub is_admin: bool,
    pub disabled: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct AccountsResponse {
    pub accounts: Vec<AccountView>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct EnrollmentChallenge {
    pub id: String,
    pub nonce: String,
    pub deployment_id: String,
    pub security_epoch: u64,
    pub expires_at_unix_ms: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct DeviceView {
    pub device: DeviceDescriptor,
    pub revoked: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub last_seen_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_unix_ms: Option<u64>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicePresenceReport {
    pub expires_at_unix_ms: u64,
    pub signature: String,
}

pub const DEVICE_THUMBNAIL_WIDTH: u32 = 320;
pub const DEVICE_THUMBNAIL_HEIGHT: u32 = 180;
pub const DEVICE_THUMBNAIL_MAX_BYTES: usize = 24 * 1024;

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceThumbnail {
    pub captured_at_unix_ms: u64,
    pub jpeg_base64: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceThumbnailResponse {
    pub thumbnail: Option<DeviceThumbnail>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceThumbnailUpdate {
    pub observed_at_unix_ms: u64,
    /// Null clears the previously published thumbnail.
    pub jpeg_base64: Option<String>,
    pub expires_at_unix_ms: u64,
    pub signature: String,
}

pub const MANAGEMENT_EVENTS_PROTOCOL: &str = "nestlink.events.v1";

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagementEvent {
    pub kind: String,
    pub resource_id: Option<String>,
    pub payload: serde_json::Value,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceView>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemoteView {
    pub id: String,
    pub controller_device_id: String,
    pub host_device_id: String,
    pub permissions: Vec<i32>,
    pub paths: Vec<i32>,
    pub nonce: String,
    pub policy_revision: u64,
    pub expires_at_unix_ms: u64,
    pub status: String,
    pub lease_sequence: u64,
    pub connection_generation: u64,
    pub trust_revision: Option<u64>,
    pub password_revision: Option<u64>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RemoteRequestsResponse {
    pub requests: Vec<RemoteView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
/// A host-signed preparation hint. This grants no capture or session authority.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserHostReadiness {
    pub ready: bool,
    pub connection_generation: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserHostReadinessSubmission {
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_features: Vec<String>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePeerKeys {
    pub session_id: String,
    pub connection_generation: u64,
    pub lease_sequence: u64,
    pub controller_public_key: String,
    pub host_public_key: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct PermitResponse {
    pub permit: String,
    pub claims: crate::PermitClaims,
    #[serde(default)]
    pub budget: Option<crate::remote_budget::SignedRemoteUsageBudget>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct PolicyResponse {
    pub revision: u64,
    pub policy: NetworkPolicy,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RevisionResponse {
    pub revision: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    #[schemars(range(min = 1, max = 9223372036854775807u64))]
    pub security_epoch: u64,
    #[serde(default)]
    /// Sequence of the last record on the previous page, or zero for the first page.
    #[schemars(range(max = 9223372036854775807u64))]
    pub after_sequence: u64,
    #[serde(default = "audit_page_size")]
    #[schemars(range(min = 1, max = 100))]
    pub limit: u16,
    /// Return the latest records first and continue toward older records.
    #[serde(default)]
    pub newest_first: bool,
}
fn audit_page_size() -> u16 {
    100
}
#[derive(Serialize, Deserialize, JsonSchema, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditActor {
    Legacy,
    LocalOperator,
    Unauthenticated,
    Management {
        account_id: String,
        session_id: String,
    },
    Device {
        account_id: String,
        session_id: String,
        device_id: String,
    },
    DeviceCredential {
        account_id: String,
        device_id: String,
    },
    Node {
        node_id: String,
        runtime_id: String,
        runtime_generation: u64,
    },
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    pub sequence: u64,
    pub event: String,
    pub resource_id: String,
    pub security_epoch: u64,
    pub created_at_unix_ms: u64,
    pub actor: AuditActor,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    pub security_epoch: u64,
    pub next_sequence: u64,
    pub high_watermark: u64,
    pub pruned_through: u64,
    pub history_pruned: bool,
    pub more: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditRetentionUpdate {
    pub expected_revision: u64,
    #[schemars(range(min = 3600, max = 31536000))]
    pub retention_seconds: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct AuditRetention {
    pub revision: u64,
    pub retention_seconds: u64,
    pub high_watermark: u64,
    pub pruned_through: u64,
    pub last_cleanup_at_unix_ms: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayQuotaLimits {
    #[schemars(range(max = 128))]
    pub max_allocations: u16,
    #[schemars(range(max = 256))]
    pub max_account_endpoints: u16,
    #[schemars(range(min = 1, max = 1073741824))]
    pub bytes_per_second: u64,
    #[schemars(range(min = 1, max = 1099511627776u64))]
    pub bytes_per_allocation: u64,
}
impl RelayQuotaLimits {
    pub fn valid(self) -> bool {
        self.max_allocations <= 128
            && self.max_account_endpoints <= 256
            && (1..=1073741824).contains(&self.bytes_per_second)
            && (1..=1099511627776).contains(&self.bytes_per_allocation)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RelayQuota {
    pub revision: u64,
    pub limits: RelayQuotaLimits,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayQuotaUpdate {
    pub expected_revision: u64,
    pub limits: RelayQuotaLimits,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RelayUsage {
    pub runtime_id: String,
    pub report_sequence: u64,
    pub quota_revision: u64,
    pub allocations: u16,
    pub endpoints: u16,
    pub admitted_bytes: u64,
    pub closed_allocations: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct IdResponse {
    pub id: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct PathLimit {
    pub scope: String,
    pub resource_id: String,
    pub path_mode: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct PathLimitsResponse {
    pub limits: Vec<PathLimit>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    pub product: String,
    pub version: String,
    pub api_base: String,
    pub alpn: String,
    pub deployment_id: String,
    pub security_epoch: u64,
    pub permit_issuer: String,
    pub node_policy_issuer: String,
    /// Optional native ICE signaling dialect. Absent on older deployments.
    #[serde(default)]
    pub native_ice_version: u32,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentityChallenge {
    pub nonce: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentityClaims {
    pub nonce: String,
    pub management_origin: String,
    pub product: String,
    pub version: String,
    pub api_base: String,
    pub alpn: String,
    pub deployment_id: String,
    pub security_epoch: u64,
    pub permit_issuer: String,
    pub node_policy_issuer: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentityProof {
    pub claims: ServerIdentityClaims,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ErrorResponse {
    pub code: crate::ErrorCode,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Quic,
    Tls,
    Wss,
    WebRtc,
}
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    Lan,
    Ipv6,
    Reflexive,
    Relay,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub address: std::net::SocketAddr,
    pub transport: Transport,
    pub kind: CandidateKind,
    pub generation: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRtcDescription {
    pub kind: String,
    pub sdp: String,
    pub dtls_sha256: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to_sequence: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignalPayload {
    pub connection_generation: u64,
    pub lease_sequence: u64,
    pub network_generation: u64,
    pub sequence: u64,
    pub candidates: Vec<Candidate>,
    pub description: Option<WebRtcDescription>,
    /// Cumulative, bounded ICE snapshot. Every revision retains its original
    /// description so polling cannot deliver candidates without their parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice: Option<WebRtcIceSnapshot>,
    /// Address-free native rendezvous through each endpoint's trusted
    /// management origin. This declaration grants no target or business right.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous: Option<NativeRendezvous>,
    /// Endpoint-signed credentials for the native Quinn/ICE dialect. It is
    /// independent of browser SDP and never replaces a business permission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_ice: Option<NativeIceParameters>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeIceParameters {
    pub version: u32,
    pub username_fragment: String,
    pub password: String,
    pub candidate: String,
}
impl std::fmt::Debug for NativeIceParameters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeIceParameters")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}
impl Drop for NativeIceParameters {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.username_fragment.zeroize();
        self.password.zeroize();
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NativeRendezvous {
    CombinedRelay,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRtcIceSnapshot {
    pub description_sequence: u64,
    pub candidates: Vec<WebRtcIceCandidate>,
    pub end_of_candidates: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRtcIceCandidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_m_line_index: u16,
    pub username_fragment: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignalSubmission {
    pub device_id: String,
    pub payload: SignalPayload,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignalView {
    pub account_id: String,
    pub public_key: String,
    pub submission: SignalSubmission,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct SignalsResponse {
    pub signals: Vec<SignalView>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayChallenge {
    pub nonce: String,
    pub lease_sequence: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayHello {
    pub device_id: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayChallenge {
    pub nonce: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayHello {
    pub device_id: String,
    pub public_key: String,
    pub allocation: String,
    pub signature: String,
}
/// Fresh socket admission for the independent network datagram ALPN.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkNodeChallenge {
    pub schema_version: u32,
    pub nonce: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkNodeHello {
    pub schema_version: u32,
    pub allocation_id: String,
    pub binding_sha256: String,
    pub device_id: String,
    pub public_key: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkNodeReady {
    pub schema_version: u32,
    pub allocation_id: String,
    pub binding_sha256: String,
}
/// NRD2 admission proves both fixed neighbors on the same pinned TLS socket.
/// The return allocation is derived from the original complete chain snapshot.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkChainNodeHello {
    pub schema_version: u32,
    pub allocation_id: String,
    pub binding_sha256: String,
    pub public_key: String,
    pub signature: String,
    pub return_allocation_id: String,
    pub nonce: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkChainNodeProof {
    pub schema_version: u32,
    pub allocation_id: String,
    pub binding_sha256: String,
    pub public_key: String,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayReady {
    pub ready: bool,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRegistration {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub roles: Vec<i32>,
    pub max_connections: u32,
    pub bytes_per_second: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct NodeView {
    pub node: NodeRegistration,
    pub revoked: bool,
    pub last_issued_at_unix_ms: u64,
    pub runtime_id: Option<String>,
    pub runtime_generation: u64,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct NodesResponse {
    pub nodes: Vec<NodeView>,
}

/// Operator-declared relay selection hints. These confer no forwarding rights
/// and are not a price, metered charge or enforceable spending limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayAttributes {
    pub region: Option<String>,
    /// A lower known weight is preferred. None means unknown, never zero cost.
    pub cost_weight: Option<u32>,
}
impl NodeRelayAttributes {
    pub fn validate(&self) -> Result<(), crate::ContractError> {
        if self.region.as_ref().is_some_and(|region| {
            region.is_empty()
                || region.len() > 32
                || !region
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) || self.cost_weight.is_some_and(|weight| weight > 1_000_000)
        {
            return Err(crate::ContractError::new(
                crate::ErrorCode::InvalidMessage,
                "invalid relay attributes",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayAttributesUpdate {
    pub expected_revision: u64,
    pub attributes: NodeRelayAttributes,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayAttributesView {
    pub node_id: String,
    /// Zero is the default for a registered relay with no stored attributes.
    pub revision: u64,
    pub attributes: NodeRelayAttributes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct NodeEndpoints {
    pub quic_uri: Option<String>,
    pub wss_origin: Option<String>,
    #[serde(default)]
    pub allow_loopback: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeEndpointsUpdate {
    pub expected_revision: u64,
    pub endpoints: NodeEndpoints,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeEndpointsView {
    pub node_id: String,
    pub revision: u64,
    pub endpoints: NodeEndpoints,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeDiscoveryRequest {
    pub device_id: String,
    pub nonce: String,
    pub permit_sha256: String,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeDiscoveryResponse {
    pub discovery: String,
}
/// The unchanged signed discovery establishes eligible node identities. Only
/// those nodes have advisory attributes; attributes establish no grant rights.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeRelayCandidatesResponse {
    pub discovery: String,
    pub attributes: Vec<NodeRelayAttributesView>,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayAllocationRequest {
    pub allocation_id: String,
    pub node_id: String,
    pub device_id: String,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RelayAllocationResponse {
    pub allocation: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnCredentialRequest {
    pub allocation_id: String,
    pub device_id: String,
    pub network_generation: u64,
    pub signature: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnEndpointConfig {
    pub realm: String,
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub allow_loopback: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnEndpointsUpdate {
    pub expected_revision: u64,
    pub config: TurnEndpointConfig,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnEndpointsView {
    pub node_id: String,
    pub revision: u64,
    pub config: TurnEndpointConfig,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnPeerSubmission {
    pub device_id: String,
    pub claims: Vec<u8>,
    pub signature: Vec<u8>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnBindingState {
    pub controller_allocation_id: Option<String>,
    pub host_allocation_id: Option<String>,
    pub controller_expires_at_unix_ms: Option<u64>,
    pub host_expires_at_unix_ms: Option<u64>,
    pub binding: Option<crate::SignedTurnPeerBinding>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RelayReservationUsage {
    pub security_epoch: u64,
    pub held_allocations: u32,
    pub held_endpoint_slots: u32,
    pub independent_allocations: u32,
    pub combined_allocations: u32,
    #[serde(default)]
    pub turn_allocations: u32,
    pub restore_fenced: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeUsageQuery {
    pub security_epoch: u64,
    #[serde(default)]
    pub after_generation: u64,
    #[serde(default = "audit_page_size")]
    pub limit: u16,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct NodeUsageView {
    pub runtime_id: String,
    pub runtime_generation: u64,
    pub security_epoch: u64,
    pub started_at_unix_ms: u64,
    pub report_sequence: u64,
    pub opened_connections: u64,
    pub closed_connections: u64,
    pub admitted_bytes: u64,
    pub sampled_at_unix_ms: u64,
    pub accepted_at_unix_ms: u64,
    pub current: bool,
}
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct NodeUsagePage {
    pub node_id: String,
    pub security_epoch: u64,
    pub entries: Vec<NodeUsageView>,
    pub next_generation: u64,
    pub more: bool,
}

/// Requested ingress only. Creating or approving a record opens no listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceIngress {
    Http { hostname: String },
    Https { hostname: String },
    Tcp { port: u16 },
    Udp { port: u16 },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceSourceNetwork {
    pub address: String,
    pub prefix: u8,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceLimits {
    pub maximum_connections: u16,
    pub bytes_per_second: u64,
    pub maximum_bytes: u64,
    pub idle_timeout_seconds: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinition {
    pub name: String,
    pub host_device_id: String,
    /// Empty for an installation-hosted private-only service. Public access
    /// still requires a registered edge; existing nonempty values are stable.
    pub edge_node_id: String,
    pub requested_ingress: ServiceIngress,
    /// An empty list denies all visitors; /0 is an explicit public choice.
    pub allowed_sources: Vec<ServiceSourceNetwork>,
    pub limits: ServiceLimits,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceCreate {
    pub id: String,
    pub definition: ServiceDefinition,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceUpdate {
    pub expected_revision: u64,
    pub definition: ServiceDefinition,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceRevocation {
    pub expected_revision: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceQuery {
    pub security_epoch: u64,
    #[serde(default)]
    pub after_id: Option<String>,
    #[serde(default = "audit_page_size")]
    pub limit: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceApprovalState {
    Pending,
    ApprovedTarget,
    Invalidated,
    Revoked,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServicePublicationStatus {
    NotPublished,
    Published,
    Stopping,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceView {
    pub id: String,
    pub account_id: String,
    pub management_session_id: String,
    pub revision: u64,
    pub definition: ServiceDefinition,
    pub definition_sha256: String,
    pub approval: ServiceApprovalState,
    pub target_id: Option<String>,
    pub target_sha256: Option<String>,
    pub approval_expires_at_unix_ms: Option<u64>,
    pub publication: ServicePublicationStatus,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServicePage {
    pub security_epoch: u64,
    pub services: Vec<ServiceView>,
    pub next_id: Option<String>,
    pub more: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTrafficQuery {
    pub security_epoch: u64,
    /// A comma-separated list of up to 16 service IDs.
    pub service_ids: String,
}
pub const SERVICE_TRAFFIC_BUCKET_MS: u64 = 15 * 60 * 1000;
pub const SERVICE_TRAFFIC_HISTORY_MS: u64 = 48 * 60 * 60 * 1000;
// A fully populated response stays below the management body limit.
pub const SERVICE_TRAFFIC_MAX_SERVICES: usize = 16;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTrafficBucket {
    pub starts_at_unix_ms: u64,
    /// Bytes admitted in reports accepted within this interval.
    pub admitted_bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTrafficSeries {
    pub service_id: String,
    /// Empty intervals are omitted.
    pub buckets: Vec<ServiceTrafficBucket>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTraffic {
    pub security_epoch: u64,
    pub observed_at_unix_ms: u64,
    /// Reports accepted before this instant may be missing.
    pub coverage_start_unix_ms: u64,
    pub bucket_width_ms: u64,
    pub series: Vec<ServiceTrafficSeries>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceApprovalChallengeRequest {
    pub expected_revision: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceApprovalChallenge {
    pub id: String,
    pub deployment_id: String,
    pub security_epoch: u64,
    pub policy_revision: u64,
    pub account_id: String,
    pub management_session_id: String,
    pub host_device_id: String,
    pub service_id: String,
    pub service_revision: u64,
    pub definition_sha256: String,
    pub nonce: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTargetChoice {
    pub expected_revision: u64,
    pub target_id: String,
    /// Commits to the actual locally selected, fixed address and target protocol.
    pub target_sha256: String,
    pub expires_at_unix_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceTargetApproval {
    pub challenge_id: String,
    pub choice: ServiceTargetChoice,
    pub signature: String,
}

/// Separate endpoints preserve the exact legacy registration/request JSON.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaAnnouncementSubmission {
    pub challenge_id: String,
    pub announcement: crate::media_authority::MediaAnnouncement,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaRemoteRequest {
    pub request: RemoteRequest,
    pub media_format_version: u32,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaApprovalChoice {
    pub choice: ApprovalChoice,
    pub media_format_sha256: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaApprovalSubmission {
    pub choice: MediaApprovalChoice,
    pub signature: String,
}

/// Manager delegation of exact prefix publication rights to a registered node.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkRouteExportRequest {
    pub grant_id: String,
    pub expected_revision: u64,
    pub expected_policy_epoch: u64,
    pub prefixes: Vec<crate::network::IpPrefix>,
    pub expires_at_ms: u64,
}

/// Explicit delegation to the current node runtime. Only stored export IDs
/// may extend its prefix publication rights.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkTopologyPublisherRequest {
    pub publisher_id: String,
    pub expected_policy_epoch: u64,
    pub allowed_node_ids: Vec<String>,
    #[serde(default)]
    pub route_export_grant_ids: Vec<String>,
    pub expires_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkTopologyQuery {
    pub after_cursor: Option<u64>,
    pub nonce: [u8; 32],
}

/// Canonical bytes and Ed25519 signature. Each endpoint has its own signing
/// domain; this common JSON shape never makes their credentials interchangeable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkTopologyEnvelope {
    pub claims: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Observation-only metadata from the current exact-query node policy snapshot.
/// A node can probe only these fixed, mutually delegated neighbors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkNodeTopologyNeighbor {
    pub public_key: [u8; 32],
    pub publisher_digest: [u8; 32],
    pub incarnation: crate::network_topology::BootIncarnation,
    pub expires_at_ms: u64,
    pub node: NodeEndpointsView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkNodeTopologyAuthority {
    pub authority_key: [u8; 32],
    pub publisher: crate::network_topology::SignedTopologyPublisher,
    pub publisher_digest: [u8; 32],
    pub route_exports: Vec<NetworkTopologyEnvelope>,
    pub local: NodeEndpointsView,
    pub neighbors: Vec<NetworkNodeTopologyNeighbor>,
}

/// One fresh, purpose-bound authenticated probe; never a data forwarding frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkTopologyProbe {
    pub schema_version: u32,
    pub space_id: String,
    pub publisher_digest: [u8; 32],
    pub remote_publisher_digest: [u8; 32],
    pub local_endpoint_revision: u64,
    pub remote_endpoint_revision: u64,
    pub nonce: [u8; 32],
}

/// A denied space cannot terminate observations for other spaces sharing the
/// same authenticated physical neighbor. Rejection acknowledges only the
/// bounded challenge; it provides no publisher or live-edge evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkTopologyProbeReply {
    Prepared {
        probe: NetworkTopologyProbe,
    },
    Observed {
        probe: NetworkTopologyProbe,
    },
    Rejected {
        schema_version: u32,
        space_id: String,
        nonce: [u8; 32],
    },
}
