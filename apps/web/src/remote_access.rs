use leptos::prelude::*;
use nestlink_protocol::Permission;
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
        [
            (!self.files_only, Permission::View),
            (!self.files_only && self.audio, Permission::Audio),
            (!self.files_only && self.input, Permission::Input),
            (self.file_read, Permission::FileRead),
            (self.file_write, Permission::FileWrite),
            (
                !self.files_only && self.clipboard_read,
                Permission::ClipboardRead,
            ),
            (
                !self.files_only && self.clipboard_write,
                Permission::ClipboardWrite,
            ),
        ]
        .into_iter()
        .filter_map(|(enabled, capability)| enabled.then_some(capability as i32))
        .collect()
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
            path_mode: "direct_preferred".into(),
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
        Permission::FileRead => "M3 15v5h18v-5 M12 3v10 M8 9l4 4 4-4",
        Permission::FileWrite => "M3 15v5h18v-5 M12 13V3 M8 7l4-4 4 4",
        Permission::ClipboardRead => "M9 4H5v17h14V4h-4 M9 2h6v5H9z M8 12h8 M8 16h5",
        Permission::ClipboardWrite => {
            "M9 4H5v17h14V4h-4 M9 2h6v5H9z M9 17l2.5-.5L16 12l-2-2-4.5 4.5z"
        }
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
        <details class="connection-facts session-options" open=files_only>
        <summary>{move || t("会话选项", "Session options")}</summary>
        <fieldset class="access-fields" disabled=move || disabled.get()>
            <legend class="access-group-title">{move || t("会话权限", "Session permissions")}</legend>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::Audio /><span>{move || t("系统声音", "System audio")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.audio) on:change=move |ev| options.update(|v| v.permissions.audio = event_target_checked(&ev)) /></label>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::Input /><span>{move || t("键盘和鼠标控制", "Keyboard and mouse control")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.input) on:change=move |ev| options.update(|v| v.permissions.input = event_target_checked(&ev)) /></label>
            <label class="access-option"><AccessIcon kind=Permission::FileRead /><span>{move || t("文件下载", "File downloads")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.file_read) on:change=move |ev| options.update(|v| v.permissions.file_read = event_target_checked(&ev)) /></label>
            <label class="access-option"><AccessIcon kind=Permission::FileWrite /><span>{move || t("文件上传", "File uploads")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.file_write) on:change=move |ev| options.update(|v| v.permissions.file_write = event_target_checked(&ev)) /></label>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::ClipboardRead /><span>{move || t("读取设备剪贴板", "Read the remote clipboard")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.clipboard_read) on:change=move |ev| options.update(|v| v.permissions.clipboard_read = event_target_checked(&ev)) /></label>
            <label class="access-option" hidden=files_only><AccessIcon kind=Permission::ClipboardWrite /><span>{move || t("发送本机剪贴板", "Send the local clipboard")}</span><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.clipboard_write) on:change=move |ev| options.update(|v| v.permissions.clipboard_write = event_target_checked(&ev)) /></label>
            <details class="access-settings">
                <summary>
                    <svg class="workspace-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 6h16 M4 12h16 M4 18h16 M8 3v6 M15 9v6 M10 15v6" /></svg>
                    {move || t("连接选项", "Connection options")}
                </summary>
                <div class="access-settings-fields">
                    <label class="access-choice">{move || t("连接方式", "Connection mode")}<select name="connection-route" disabled=move || disabled.get() prop:value=move || options.with(|v| v.path_mode.clone()) on:change=move |ev| options.update(|v| v.path_mode = event_target_value(&ev))>
                        <option value="direct_preferred">{move || t("直连优先，允许中继", "Prefer direct, allow relay")}</option>
                        <option value="direct_only">{move || t("仅直连", "Direct only")}</option>
                        <option value="relay_only">{move || t("仅中继", "Relay only")}</option>
                    </select></label>
                    <label class="access-choice">{move || t("授权方式", "Access method")}<select name="access-method" disabled=move || disabled.get() prop:value=move || options.with(|v| v.access_method.clone()) on:change=move |ev| options.update(|v| v.access_method = event_target_value(&ev))>
                        <option value="local_approval">{move || t("在被控设备批准", "Approve on the host")}</option>
                        <option value="trusted_device">{move || t("已有受信设备授权", "Existing trusted-device approval")}</option>
                        <option value="password">{move || t("本次密码授权", "Password for this request")}</option>
                    </select></label>
                </div>
            </details>
        </fieldset>
        </details>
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
                Permission::Audio,
                Permission::Input,
                Permission::ClipboardRead,
                Permission::ClipboardWrite
            ]
            .map(|permission| permission as i32)
        );
    }
}
