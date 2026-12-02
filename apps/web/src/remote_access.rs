use leptos::prelude::*;
use nestlink_protocol::Permission;
use nestlink_web::i18n::text as t;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RequestedPermissions {
    pub(super) files_only: bool,
    pub(super) audio: bool,
    pub(super) input: bool,
    pub(super) file_read: bool,
    pub(super) file_write: bool,
    pub(super) clipboard_read: bool,
    pub(super) clipboard_write: bool,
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

#[component]
pub(super) fn AccessFields(
    options: RwSignal<SessionOptions>,
    disabled: Signal<bool>,
) -> impl IntoView {
    let files_only = move || options.with(|draft| draft.permissions.files_only);
    view! {
        <fieldset class="access-fields" disabled=move || disabled.get()>
            <legend class="access-group-title">{move || t("本次访问权限", "Access for this session")}</legend>
            <p class="connection-note access-hint">{move || if files_only() { t("文件会话只开放所选的传输方向。", "A file session opens only the transfer directions you choose.") } else { t("默认只查看屏幕。选择本次需要的其他权限。", "Screen viewing is included. Choose any additional access you need.") }}</p>
            <label class="access-option" hidden=files_only><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.audio) on:change=move |ev| options.update(|v| v.permissions.audio = event_target_checked(&ev)) />{move || t("请求系统声音", "Request system audio")}</label>
            <label class="access-option" hidden=files_only><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.input) on:change=move |ev| options.update(|v| v.permissions.input = event_target_checked(&ev)) />{move || t("请求键盘和鼠标控制", "Request keyboard and mouse control")}</label>
            <label class="access-option"><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.file_read) on:change=move |ev| options.update(|v| v.permissions.file_read = event_target_checked(&ev)) />{move || t("请求文件下载", "Request file downloads")}</label>
            <label class="access-option"><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.file_write) on:change=move |ev| options.update(|v| v.permissions.file_write = event_target_checked(&ev)) />{move || t("请求文件上传", "Request file uploads")}</label>
            <label class="access-option" hidden=files_only><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.clipboard_read) on:change=move |ev| options.update(|v| v.permissions.clipboard_read = event_target_checked(&ev)) />{move || t("请求接收设备剪贴板", "Request remote clipboard access")}</label>
            <label class="access-option" hidden=files_only><input type="checkbox" disabled=move || disabled.get() prop:checked=move || options.with(|v| v.permissions.clipboard_write) on:change=move |ev| options.update(|v| v.permissions.clipboard_write = event_target_checked(&ev)) />{move || t("请求发送本机剪贴板", "Request sending the local clipboard")}</label>
            <h3 class="access-group-title">{move || t("连接与授权", "Connection and authorization")}</h3>
            <label class="access-choice">{move || t("连接方式", "Connection mode")}<select disabled=move || disabled.get() prop:value=move || options.with(|v| v.path_mode.clone()) on:change=move |ev| options.update(|v| v.path_mode = event_target_value(&ev))>
                <option value="direct_preferred">{move || t("直连优先，允许中继", "Prefer direct, allow relay")}</option>
                <option value="direct_only">{move || t("仅直连", "Direct only")}</option>
                <option value="relay_only">{move || t("仅中继", "Relay only")}</option>
            </select></label>
            <label class="access-choice">{move || t("授权方式", "Access method")}<select disabled=move || disabled.get() prop:value=move || options.with(|v| v.access_method.clone()) on:change=move |ev| options.update(|v| v.access_method = event_target_value(&ev))>
                <option value="local_approval">{move || t("在被控设备批准", "Approve on the host")}</option>
                <option value="trusted_device">{move || t("已有受信设备授权", "Existing trusted-device approval")}</option>
                <option value="password">{move || t("本次密码授权", "Password for this request")}</option>
            </select></label>
        </fieldset>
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
}
