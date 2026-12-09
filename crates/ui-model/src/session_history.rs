use serde::{Deserialize, Serialize};

pub const SESSION_HISTORY_LIMIT: usize = 100;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRoute {
    Direct,
    Relay,
    Changed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SessionRecord {
    pub id: String,
    pub peer_name: Option<String>,
    pub device_id: Option<String>,
    pub files_only: bool,
    #[serde(default)]
    pub incoming: bool,
    pub started_unix_ms: u64,
    pub duration_ms: Option<u64>,
    pub route: Option<SessionRoute>,
}

impl SessionRecord {
    /// A route is reported only after a client has verified the selected path.
    pub fn observe_route(&mut self, path: SessionRoute) -> bool {
        let next = match self.route {
            Some(previous) if previous != path => SessionRoute::Changed,
            _ => path,
        };
        let changed = self.route != Some(next);
        self.route = Some(next);
        changed
    }
}
