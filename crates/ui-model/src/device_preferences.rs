use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionPath {
    DirectPreferred,
    #[default]
    DirectOnly,
    RelayOnly,
}

impl ConnectionPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectPreferred => "direct_preferred",
            Self::DirectOnly => "direct_only",
            Self::RelayOnly => "relay_only",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DesktopPermissions {
    pub input: bool,
    pub audio: bool,
    pub clipboard_read: bool,
    pub clipboard_write: bool,
    pub file_read: bool,
    pub file_write: bool,
}

impl DesktopPermissions {
    pub fn set_files(&mut self, enabled: bool) {
        self.file_read = enabled;
        self.file_write = enabled;
    }

    pub fn set_clipboard(&mut self, enabled: bool) {
        self.clipboard_read = enabled;
        self.clipboard_write = enabled;
    }
}

impl Default for DesktopPermissions {
    fn default() -> Self {
        Self {
            input: true,
            audio: true,
            clipboard_read: true,
            clipboard_write: true,
            file_read: false,
            file_write: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilePermissions {
    pub read: bool,
    pub write: bool,
}

impl Default for FilePermissions {
    fn default() -> Self {
        Self {
            read: true,
            write: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceConnectionOptions {
    /// Requests existing, host-issued trust. Never creates or broadens a grant.
    pub use_trust: bool,
    pub path: ConnectionPath,
    pub desktop: DesktopPermissions,
    pub files: FilePermissions,
}

impl DeviceConnectionOptions {
    pub fn valid(self) -> bool {
        self.files.read || self.files.write
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DevicePreferences {
    pub pinned: bool,
    pub last_connected_unix_ms: Option<u64>,
    pub connection: DeviceConnectionOptions,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceFilter {
    #[default]
    All,
    Online,
    Offline,
    Pinned,
    Recent,
}

impl DeviceFilter {
    pub fn includes(self, online: Option<bool>, preferences: DevicePreferences) -> bool {
        match self {
            Self::All => true,
            Self::Online => online == Some(true),
            Self::Offline => online == Some(false),
            Self::Pinned => preferences.pinned,
            Self::Recent => preferences.last_connected_unix_ms.is_some(),
        }
    }
}
