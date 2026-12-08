use nestlink_protocol::{api::ServiceIngress, services::private::PrivateServiceAvailability};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateServiceDirectory {
    pub after_id: Option<String>,
    pub entries: Vec<PrivateServiceDirectoryEntry>,
    pub next_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateServiceDirectoryEntry {
    pub service_id: String,
    pub name: String,
    pub service_revision: u64,
    pub exposure_revision: u64,
    pub ingress: ServiceIngress,
    pub availability: PrivateServiceAvailability,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateServiceProxySelection {
    pub service_id: String,
    pub service_revision: u64,
    pub exposure_revision: u64,
    pub after_id: Option<String>,
    #[serde(default)]
    pub relay_nodes: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl PrivateServiceProxySelection {
    pub(crate) fn valid(&self) -> bool {
        use nestlink_protocol::{services::revision_valid, valid_id};
        valid_id(&self.service_id)
            && revision_valid(self.service_revision)
            && revision_valid(self.exposure_revision)
            && self.after_id.as_ref().is_none_or(|id| valid_id(id))
            && self.relay_nodes.len() <= 2
            && self.relay_nodes.iter().all(|id| valid_id(id))
            && (self.relay_nodes.len() != 2 || self.relay_nodes[0] != self.relay_nodes[1])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateServiceProxyState {
    Running,
    Stopping,
    CleanupFailed,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateServiceProxyView {
    pub owner_id: String,
    pub service_id: String,
    pub service_name: String,
    #[serde(default)]
    pub relay_names: Vec<String>,
    pub state: PrivateServiceProxyState,
    pub connection: Option<PrivateServiceProxyConnection>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateServiceProxyConnection {
    pub socks_address: std::net::SocketAddr,
    pub target_host: String,
    pub target_port: u16,
    /// The file is readable by the local OS owner. The password is absent from
    /// snapshots, operation receipts and WebView state.
    pub credentials_path: std::path::PathBuf,
}
