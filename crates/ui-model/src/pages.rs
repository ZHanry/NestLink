use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePage {
    #[default]
    Devices,
    Tunnels,
    Spaces,
    History,
    Settings,
    Administration,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadState {
    Loading,
    Ready,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    Pending,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Activity {
    pub attempt: u32,
    pub state: ActivityState,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PageView {
    #[default]
    Devices,
    Tunnels {
        state: LoadState,
        rows: Vec<Tunnel>,
        hosts: Vec<Choice>,
        edges: Vec<Choice>,
        more: bool,
        private_services: PrivateTunnels,
    },
    Spaces {
        state: LoadState,
        spaces: Vec<Choice>,
        selected: Option<SpaceOverview>,
    },
    History {
        state: LoadState,
        entries: Vec<ConnectionRecord>,
        #[serde(default)]
        sessions: Vec<crate::SessionRecord>,
    },
    Settings {
        state: LoadState,
        sessions: Vec<Login>,
        can_manage_sessions: bool,
        local_network: LocalNetwork,
        network_saved: bool,
        #[serde(default)]
        trusted: Option<Vec<TrustedController>>,
    },
    Administration {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deployment_policy: Option<DeploymentPolicy>,
        accounts_state: LoadState,
        accounts: Vec<Account>,
        relays_state: LoadState,
        relays: Vec<Relay>,
        audit_state: LoadState,
        audit: Vec<AuditRecord>,
        more_audit: bool,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeploymentPolicy {
    pub state: LoadState,
    pub settings: Option<DeploymentPolicySettings>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeploymentPolicySettings {
    pub forwarding: String,
    pub peer_path: String,
    pub public_ingress: String,
}

impl PageView {
    pub fn page(&self) -> WorkspacePage {
        match self {
            Self::Devices => WorkspacePage::Devices,
            Self::Tunnels { .. } => WorkspacePage::Tunnels,
            Self::Spaces { .. } => WorkspacePage::Spaces,
            Self::History { .. } => WorkspacePage::History,
            Self::Settings { .. } => WorkspacePage::Settings,
            Self::Administration { .. } => WorkspacePage::Administration,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SpaceOverview {
    pub id: String,
    pub name: String,
    pub revision: u64,
    pub devices: Vec<Choice>,
    pub more_devices: bool,
    pub local_joined: bool,
    pub can_join: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TrustedController {
    pub device: Choice,
    pub revision: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Choice {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelProtocol {
    Http,
    Https,
    #[default]
    Tcp,
    Udp,
}

impl TunnelProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn is_web(self) -> bool {
        matches!(self, Self::Http | Self::Https)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    PendingApproval,
    Unpublished,
    Starting,
    Running,
    Stopping,
    Failed,
    ApprovalExpired,
    HostOffline,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Tunnel {
    pub draft: TunnelDraft,
    pub host_name: String,
    pub address: Option<String>,
    pub state: TunnelState,
    pub local_address: Option<String>,
    pub can_start: bool,
    pub can_stop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TunnelTraffic>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelTraffic {
    pub observed_at_unix_ms: u64,
    pub coverage_start_unix_ms: u64,
    pub bucket_width_ms: u64,
    /// Pairs of interval start (Unix milliseconds) and confirmed bytes.
    pub buckets: Vec<(u64, u64)>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelTarget {
    pub protocol: TunnelProtocol,
    pub address: String,
    pub tls_name: String,
    pub private: Option<TunnelPrivateTarget>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelPrivateTarget {
    pub space_id: String,
    pub listen_ip: String,
    pub selected_members: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelPrivateOptions {
    pub spaces: Vec<Choice>,
    pub addresses: Vec<Choice>,
    pub selected_members: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelSetup {
    pub id: u32,
    pub name: String,
    pub ingress_protocol: TunnelProtocol,
    pub ingress: String,
    pub suggested_address: Option<String>,
    pub private: Option<TunnelPrivateOptions>,
    pub edge_name: Option<String>,
    pub source_networks: Vec<String>,
    pub limits: TunnelLimits,
    pub certificate: Option<String>,
    pub pending: bool,
    pub starting: bool,
    pub save_needed: bool,
    pub review: Option<TunnelTargetReview>,
    pub problem: Option<crate::Problem>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelTargetReview {
    pub id: u32,
    pub address: String,
    pub protocol: TunnelProtocol,
    pub tls_name: Option<String>,
    pub private: Option<TunnelPrivateReview>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelPrivateReview {
    pub space_name: String,
    pub listen_ip: String,
    pub selected_members: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelAccessView {
    pub service_name: String,
    pub loading: bool,
    pub unavailable: bool,
    pub details: Option<TunnelAccessDetails>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelAccessDetails {
    pub space_name: String,
    pub can_grant_own_account: bool,
    pub recipients: Vec<TunnelRecipient>,
    pub grants: Vec<TunnelGrant>,
    pub paged: bool,
    pub more_recipients: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum TunnelRecipientKey {
    Account(String),
    Device(String),
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelRecipient {
    pub key: TunnelRecipientKey,
    pub name: Option<String>,
    pub already_granted: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelGrant {
    pub id: String,
    pub name: Option<String>,
    pub own_account: bool,
    pub device: bool,
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelDraft {
    pub record: Option<TunnelRecordKey>,
    pub create_id: String,
    pub name: String,
    pub host_id: String,
    pub edge_id: String,
    pub protocol: TunnelProtocol,
    pub ingress: String,
    pub allowed_networks: String,
    pub limits: TunnelLimits,
}

impl Default for TunnelDraft {
    fn default() -> Self {
        Self {
            record: None,
            create_id: String::new(),
            name: String::new(),
            host_id: String::new(),
            edge_id: String::new(),
            protocol: TunnelProtocol::Tcp,
            ingress: "29100".into(),
            allowed_networks: String::new(),
            limits: TunnelLimits {
                connections: 8,
                bytes_per_second: 1_048_576,
                maximum_bytes: 1_073_741_824,
                idle_seconds: 60,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelRecordKey {
    pub id: String,
    pub revision: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct PrivateTunnels {
    pub registered: bool,
    pub state: LoadState,
    pub entries: Vec<PrivateTunnel>,
    pub more: bool,
    pub later_page: bool,
    pub proxy: Option<TunnelProxy>,
    pub route_state: LoadState,
    pub routes: Option<PrivateTunnelRoutes>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct PrivateTunnelRoutes {
    pub key: PrivateTunnelKey,
    pub direct: bool,
    pub relays: Vec<TunnelRelay>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelRelay {
    pub id: String,
    pub name: String,
    pub neighbors: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct PrivateTunnel {
    pub key: PrivateTunnelKey,
    pub name: String,
    pub protocol: TunnelProtocol,
    pub availability: PrivateTunnelAvailability,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateTunnelKey {
    pub service_id: String,
    pub service_revision: u64,
    pub exposure_revision: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateTunnelAvailability {
    Ready,
    Offline,
    QuotaExceeded,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelProxy {
    pub owner_id: String,
    pub service_name: String,
    pub relay_names: Vec<String>,
    pub state: TunnelProxyState,
    pub connection: Option<TunnelProxyConnection>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelProxyState {
    Running,
    Stopping,
    CleanupFailed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TunnelProxyConnection {
    pub socks_address: String,
    pub target: String,
    pub credentials_path: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelLimits {
    pub connections: u16,
    pub bytes_per_second: u64,
    pub maximum_bytes: u64,
    pub idle_seconds: u16,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub controller: Option<String>,
    pub host: Option<String>,
    pub files_only: bool,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Login {
    pub id: String,
    pub device_name: Option<String>,
    pub client: Option<String>,
    pub platform: Option<String>,
    pub last_used_unix_ms: Option<u64>,
    pub current: bool,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalNetwork {
    pub revision: u64,
    pub use_deployment_stun: bool,
    pub pcp_gateway: Option<String>,
    pub prefixes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Account {
    pub name: String,
    pub is_admin: bool,
    pub disabled: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Relay {
    pub name: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    pub event: String,
    pub actor: Option<String>,
    pub at_unix_ms: u64,
}
