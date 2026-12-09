use crate::remote_access::RequestedPermissions;
use leptos::prelude::*;
use nestlink_web_ui::DevicePreferences;

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(super) struct BrowserDevicePreferences {
    pub(super) activity: DevicePreferences,
    pub(super) desktop: Option<RequestedPermissions>,
    pub(super) files: Option<RequestedPermissions>,
    pub(super) access_method: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) struct DeviceActivity {
    pub(super) scope: Memo<Option<String>>,
    changed: RwSignal<u64>,
}

impl DeviceActivity {
    pub(super) fn new(scope: Memo<Option<String>>) -> Self {
        Self {
            scope,
            changed: RwSignal::new(0),
        }
    }

    pub(super) fn read(self, device: &str) -> BrowserDevicePreferences {
        self.changed.track();
        self.scope.with(|scope| {
            scope
                .as_deref()
                .map(|scope| read(scope, device))
                .unwrap_or_default()
        })
    }

    pub(super) fn update(
        self,
        device: &str,
        edit: impl FnOnce(&mut BrowserDevicePreferences),
    ) -> bool {
        let Some(scope) = self.scope.get_untracked() else {
            return false;
        };
        let mut value = read(&scope, device);
        edit(&mut value);
        if write(&scope, device, value) {
            self.changed
                .update(|revision| *revision = revision.wrapping_add(1));
            true
        } else {
            false
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

#[cfg(target_arch = "wasm32")]
fn storage_key(scope: &str, device: &str) -> String {
    format!("nestlink.device-activity.{scope}.{device}")
}

fn read(scope: &str, device: &str) -> BrowserDevicePreferences {
    #[cfg(target_arch = "wasm32")]
    if let Some(value) = storage()
        .and_then(|storage| storage.get_item(&storage_key(scope, device)).ok().flatten())
        .and_then(|value| serde_json::from_str(&value).ok())
    {
        return value;
    }
    let _ = (scope, device);
    BrowserDevicePreferences::default()
}

fn write(scope: &str, device: &str, value: BrowserDevicePreferences) -> bool {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = storage()
        && let Ok(value) = serde_json::to_string(&value)
    {
        return storage
            .set_item(&storage_key(scope, device), &value)
            .is_ok();
    }
    let _ = (scope, device, value);
    false
}
