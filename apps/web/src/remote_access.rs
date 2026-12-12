use leptos::prelude::*;
use nestlink_protocol::Permission;
use nestlink_protocol::permissions::PermissionSet;
use nestlink_web::i18n::text as t;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(super) struct RequestedPermissions {
    pub(super) files_only: bool,
    pub(super) audio: bool,
    pub(super) input: bool,
    pub(super) file_read: bool,
    pub(super) file_write: bool,
    pub(super) clipboard_read: bool,
    pub(super) clipboard_write: bool,
}

impl Default for RequestedPermissions {
    fn default() -> Self {
        Self {
            files_only: false,
            audio: true,
            input: true,
            file_read: false,
            file_write: false,
            clipboard_read: true,
            clipboard_write: true,
        }
    }
}

impl RequestedPermissions {
    pub(super) fn scope(self) -> Vec<i32> {
        PermissionSet {
            view: !self.files_only,
            audio: !self.files_only && self.audio,
            input: !self.files_only && self.input,
            file_read: self.file_read,
            file_write: self.file_write,
            clipboard_read: !self.files_only && self.clipboard_read,
            clipboard_write: !self.files_only && self.clipboard_write,
        }
        .wire()
    }

    pub(super) fn valid(self) -> bool {
        !self.files_only || self.file_read || self.file_write
    }

    pub(super) fn for_device(device_id: &str, files_only: bool) -> Self {
        #[cfg(target_arch = "wasm32")]
        if let Some(saved) = web_sys::window()
            .and_then(|window| window.local_storage().ok().flatten())
            .and_then(|storage| {
                storage
                    .get_item(&Self::storage_key(device_id, files_only))
                    .ok()
                    .flatten()
            })
            .and_then(|value| serde_json::from_str::<Self>(&value).ok())
            .filter(|value| value.files_only == files_only && value.valid())
        {
            return saved;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = device_id;
        Self {
            files_only,
            file_read: files_only,
            file_write: files_only,
            ..Self::default()
        }
    }

    pub(super) fn remember(self, device_id: &str) {
        #[cfg(target_arch = "wasm32")]
        if let Some(storage) =
            web_sys::window().and_then(|window| window.local_storage().ok().flatten())
            && let Ok(value) = serde_json::to_string(&self)
        {
            let _ = storage.set_item(&Self::storage_key(device_id, self.files_only), &value);
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = device_id;
    }

    #[cfg(target_arch = "wasm32")]
    fn storage_key(device_id: &str, files_only: bool) -> String {
        let mode = if files_only { "files" } else { "desktop" };
        format!("nestlink.requested-permissions.{mode}.{device_id}")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct SessionOptions {
    pub(super) permissions: RequestedPermissions,
    pub(super) path_mode: String,
    pub(super) access_method: String,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            permissions: RequestedPermissions::default(),
            path_mode: "direct_only".into(),
            access_method: "local_approval".into(),
        }
    }
}

impl SessionOptions {
    pub(super) fn for_device(device_id: &str) -> Self {
        Self {
            permissions: RequestedPermissions::for_device(device_id, false),
            ..Self::default()
        }
    }
}

#[component]
fn AccessIcon(kind: Permission) -> impl IntoView {
    let path = match kind {
        Permission::Audio => "M3 9h4l5-4v14l-5-4H3z M15 9a4 4 0 0 1 0 6 M18 6a8 8 0 0 1 0 12",
        Permission::Input => "M3 6h18v12H3z M6 10h1 M10 10h1 M14 10h1 M18 10h1 M7 14h10",
        Permission::FileRead => "M3 6h7l2 2h9v11H3z",
        Permission::ClipboardRead => "M9 4H5v17h14V4h-4 M9 2h6v5H9z M8 12h8 M8 16h5",
        _ => return ().into_any(),
    };
    view! {
        <svg class="workspace-icon access-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d=path /></svg>
    }.into_any()
}

#[component]
pub(super) fn AccessFields(
    options: RwSignal<SessionOptions>,
    disabled: Signal<bool>,
) -> impl IntoView {
    let files_only = move || options.with(|draft| draft.permissions.files_only);
    view! {
        <section class="connection-facts session-options">
        <fieldset class="access-fields" disabled=move || disabled.get()>
            <legend class="access-group-title">{move || t("会话权限", "Session permissions")}</legend>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::Audio /><span>{move || t("系统声音", "System audio")}</span><input type="checkbox" name="system-audio" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.audio) on:change=move |ev| options.update(|v| v.permissions.audio = event_target_checked(&ev)) /></label>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::Input /><span>{move || t("键盘和鼠标控制", "Keyboard and mouse control")}</span><input type="checkbox" name="keyboard-input" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.input) on:change=move |ev| options.update(|v| v.permissions.input = event_target_checked(&ev)) /></label>
            <label class="access-option"><AccessIcon kind=Permission::FileRead /><span>{move || t("文件传输", "File transfer")}</span>
                <input type="checkbox" name="file-transfer" disabled=move || disabled.get()
                    prop:checked=move || options.with(|v| v.permissions.file_read && v.permissions.file_write)
                    prop:indeterminate=move || options.with(|v| v.permissions.file_read != v.permissions.file_write)
                    on:change=move |ev| options.update(|v| {
                        let enabled = event_target_checked(&ev);
                        v.permissions.file_read = enabled;
                        v.permissions.file_write = enabled;
                    }) /></label>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::ClipboardRead /><span>{move || t("剪贴板共享", "Clipboard sharing")}</span>
                <input type="checkbox" name="clipboard-sharing" disabled=move || disabled.get()
                    prop:checked=move || options.with(|v| v.permissions.clipboard_read && v.permissions.clipboard_write)
                    prop:indeterminate=move || options.with(|v| v.permissions.clipboard_read != v.permissions.clipboard_write)
                    on:change=move |ev| options.update(|v| {
                        let enabled = event_target_checked(&ev);
                        v.permissions.clipboard_read = enabled;
                        v.permissions.clipboard_write = enabled;
                    }) /></label>
            <div class="access-settings">
                <small hidden=move || options.with(|v| {
                    let p = v.permissions;
                    p.file_read == p.file_write && (p.files_only || p.clipboard_read == p.clipboard_write)
                })>{move || t("横线表示单向设置，勾选后请求双向使用。", "A dash indicates one-way access. Check to request both directions.")}</small>
            </div>
        </fieldset>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_mode_never_carries_permissions_from_a_desktop_request() {
        let mut access = RequestedPermissions {
            files_only: true,
            input: true,
            audio: true,
            clipboard_read: true,
            clipboard_write: true,
            ..Default::default()
        };
        assert!(!access.valid());
        assert!(access.scope().is_empty());
        access.file_read = true;
        assert_eq!(access.scope(), [Permission::FileRead as i32]);
        access.file_write = true;
        assert_eq!(
            access.scope(),
            [Permission::FileRead as i32, Permission::FileWrite as i32]
        );
        access.file_read = false;
        assert_eq!(access.scope(), [Permission::FileWrite as i32]);
        assert!(access.valid());
    }

    #[test]
    fn desktop_defaults_request_control_audio_and_clipboard_without_files() {
        assert_eq!(
            RequestedPermissions::default().scope(),
            [
                Permission::View,
                Permission::Input,
                Permission::Audio,
                Permission::ClipboardRead,
                Permission::ClipboardWrite
            ]
            .map(|permission| permission as i32)
        );
    }
}
