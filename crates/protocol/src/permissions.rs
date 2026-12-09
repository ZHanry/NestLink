use crate::Permission;
use serde::{Deserialize, Serialize};

/// A group the receiving device can withdraw from a live hosted session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPermissionGroup {
    Input,
    Clipboard,
    Files,
}

impl HostPermissionGroup {
    pub const ALL: [Self; 3] = [Self::Input, Self::Clipboard, Self::Files];

    pub fn for_permission(permission: Permission) -> Option<Self> {
        match permission {
            Permission::Input => Some(Self::Input),
            Permission::ClipboardRead | Permission::ClipboardWrite => Some(Self::Clipboard),
            Permission::FileRead | Permission::FileWrite => Some(Self::Files),
            _ => None,
        }
    }
}

/// A form's selected capabilities. Decisions to authorize these capabilities
/// are still made by the signed remote-access protocol.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "[bool; 7]", into = "[bool; 7]")]
pub struct PermissionSet {
    pub view: bool,
    pub input: bool,
    pub audio: bool,
    pub file_read: bool,
    pub file_write: bool,
    pub clipboard_read: bool,
    pub clipboard_write: bool,
}

impl PermissionSet {
    pub const VIEW_ONLY: Self = Self {
        view: true,
        input: false,
        audio: false,
        file_read: false,
        file_write: false,
        clipboard_read: false,
        clipboard_write: false,
    };

    pub const DESKTOP: Self = Self {
        input: true,
        audio: true,
        clipboard_read: true,
        clipboard_write: true,
        ..Self::VIEW_ONLY
    };

    pub fn wire(self) -> Vec<i32> {
        [
            (Permission::View, self.view),
            (Permission::Input, self.input),
            (Permission::Audio, self.audio),
            (Permission::FileRead, self.file_read),
            (Permission::FileWrite, self.file_write),
            (Permission::ClipboardRead, self.clipboard_read),
            (Permission::ClipboardWrite, self.clipboard_write),
        ]
        .into_iter()
        .filter_map(|(permission, enabled)| enabled.then_some(permission as i32))
        .collect()
    }

    pub fn enabled_mut(&mut self, permission: Permission) -> Option<&mut bool> {
        match permission {
            Permission::View => Some(&mut self.view),
            Permission::Input => Some(&mut self.input),
            Permission::Audio => Some(&mut self.audio),
            Permission::FileRead => Some(&mut self.file_read),
            Permission::FileWrite => Some(&mut self.file_write),
            Permission::ClipboardRead => Some(&mut self.clipboard_read),
            Permission::ClipboardWrite => Some(&mut self.clipboard_write),
            _ => None,
        }
    }

    pub fn choices_mut(&mut self) -> [(Permission, &mut bool); 7] {
        [
            (Permission::View, &mut self.view),
            (Permission::Input, &mut self.input),
            (Permission::Audio, &mut self.audio),
            (Permission::FileRead, &mut self.file_read),
            (Permission::FileWrite, &mut self.file_write),
            (Permission::ClipboardRead, &mut self.clipboard_read),
            (Permission::ClipboardWrite, &mut self.clipboard_write),
        ]
    }
}

impl From<[bool; 7]> for PermissionSet {
    fn from(
        [
            view,
            input,
            audio,
            file_read,
            file_write,
            clipboard_read,
            clipboard_write,
        ]: [bool; 7],
    ) -> Self {
        Self {
            view,
            input,
            audio,
            file_read,
            file_write,
            clipboard_read,
            clipboard_write,
        }
    }
}

impl From<PermissionSet> for [bool; 7] {
    fn from(value: PermissionSet) -> Self {
        [
            value.view,
            value.input,
            value.audio,
            value.file_read,
            value.file_write,
            value.clipboard_read,
            value.clipboard_write,
        ]
    }
}
