use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePage {
    #[default]
    Devices,
    Tunnels,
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
    },
    History {
        state: LoadState,
        entries: Vec<ConnectionRecord>,
    },
    Settings {
        state: LoadState,
        sessions: Vec<Login>,
        can_manage_sessions: bool,
        local_network: LocalNetwork,
        network_saved: bool,
    },
    Administration {
        accounts_state: LoadState,
        accounts: Vec<Account>,
        relays_state: LoadState,
        relays: Vec<Relay>,
        audit_state: LoadState,
        audit: Vec<AuditRecord>,
        more_audit: bool,
    },
}

impl PageView {
    pub fn page(&self) -> WorkspacePage {
        match self {
            Self::Devices => WorkspacePage::Devices,
            Self::Tunnels { .. } => WorkspacePage::Tunnels,
            Self::History { .. } => WorkspacePage::History,
            Self::Settings { .. } => WorkspacePage::Settings,
            Self::Administration { .. } => WorkspacePage::Administration,
        }
    }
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
    Running,
    Stopping,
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
