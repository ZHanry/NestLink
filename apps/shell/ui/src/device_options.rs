use crate::{native::NativeBackend, t};
use leptos::{prelude::*, task::spawn_local};
use nestlink_ui_model::{ConnectionPath, DesktopAction, DeviceConnectionOptions, Workspace};
use nestlink_web_ui::{Glyph, Icon};

#[component]
pub(super) fn DeviceDetail(
    id: String,
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    problem: Signal<Option<nestlink_ui_model::Problem>>,
    connection_ready: Signal<bool>,
    close: UnsyncCallback<()>,
) -> impl IntoView {
    let id = StoredValue::new(id);
    let device = Memo::new(move |_| {
        model.with(|workspace| {
            let workspace = workspace.as_ref()?;
            id.with_value(|id| {
                workspace
                    .devices
                    .iter()
                    .find(|device| &device.id == id)
                    .cloned()
            })
        })
    });
    let saved = Memo::new(move |_| {
        device.with(|device| {
            device
                .as_ref()
                .map(|device| DeviceConnectionOptions {
                    path: ConnectionPath::DirectOnly,
                    ..device.preferences.connection
                })
                .unwrap_or_default()
        })
    });
    let draft = RwSignal::new(saved.get_untracked());
    Effect::new(move |_| draft.set(saved.get()));
    let file_access =
        move || device.with(|device| device.as_ref().is_some_and(|device| device.file_access));
    let can_connect = move || {
        connection_ready.get()
            && device.with(|device| device.as_ref().is_some_and(|device| device.online))
    };
    let launch = move |files| {
        let options = draft.get_untracked();
        if options.valid() && can_connect() {
            close.run(());
            submit.run(DesktopAction::ConnectDevice {
                device_id: id.get_value(),
                files,
                options: Some(options),
            });
        }
    };
    let pinned = move || {
        device.with(|device| {
            device
                .as_ref()
                .is_some_and(|device| device.preferences.pinned)
        })
    };
    let code = Memo::new(move |_| {
        let code = device.with(|device| device.as_ref()?.connection_code)?;
        model.with(|workspace| {
            let mut matches = workspace
                .as_ref()?
                .devices
                .iter()
                .filter(|device| device.connection_code == Some(code));
            matches
                .next()
                .is_some_and(|_| matches.next().is_none())
                .then_some(code)
        })
    });
    let copied = RwSignal::new(None::<bool>);
    view! {
        <div class="device-sheet">
            <header class="desktop-detail-head">
                <span class="large-pc"><Glyph icon=Icon::Monitor /></span>
                <h2>{move || device.with(|device| device.as_ref().map(|device| device.name.clone()))}</h2>
                <div class="host-preference-actions">
                    <button type="button" class="secondary" aria-pressed=move || pinned().to_string()
                        on:click=move |_| submit.run(DesktopAction::PinDevice { device_id: id.get_value(), pinned: !pinned() })>
                        <Glyph icon=Icon::Pin />
                        {move || if pinned() { t("取消置顶", "Unpin device") } else { t("置顶设备", "Pin device") }}
                    </button>
                </div>
            </header>
            <div class="desktop-detail-body">
                <p>{move || device.with(|device| device.as_ref().map(crate::device_home::device_status))}</p>
                <Show when=move || code.get().is_some()>
                    <div class="host-preference-actions">
                        <code>{move || code.get().map(nestlink_ui_model::format_device_code)}</code>
                        <button type="button" class="reference-icon-button" aria-label=t("复制识别码", "Copy device code")
                            title=t("复制识别码", "Copy device code") on:click=move |_| {
                                if let Some(value) = code.get_untracked() {
                                    spawn_local(async move {
                                        let success = NativeBackend::copy(nestlink_ui_model::format_device_code(value)).await.is_ok();
                                        let _ = copied.try_set(Some(success));
                                    });
                                }
                            }><Glyph icon=Icon::Copy /></button>
                        <span role="status">{move || match copied.get() {
                            Some(true) => t("已复制", "Copied"),
                            Some(false) => t("复制失败", "Copy failed"),
                            None => "",
                        }}</span>
                    </div>
                </Show>
                <section class="host-connection-options">
                    <h3>{t("会话权限", "Session permissions")}</h3>
                    <p class="muted">{t("本次使用以下选项。保存后，快捷连接也会使用它们。", "These settings apply now. Save to reuse them for quick connections.")}</p>
                    <form on:submit=move |event: leptos::ev::SubmitEvent| {
                        event.prevent_default();
                        let options = draft.get_untracked();
                        if options.valid() && options != saved.get_untracked() {
                            submit.run(DesktopAction::SaveDeviceConnectionOptions { device_id: id.get_value(), options });
                        }
                    }>
                        <fieldset>
                            <legend>{t("远程桌面", "Remote desktop")}</legend>
                            <small>{t("桌面会话始终请求查看画面。", "Desktop sessions always request screen access.")}</small>
                            <label><input type="checkbox" prop:checked=move || draft.with(|d| d.desktop.input)
                                on:change=move |ev| draft.update(|d| d.desktop.input = event_target_checked(&ev)) />{t("键盘和鼠标", "Keyboard and mouse")}</label>
                            <label><input type="checkbox" prop:checked=move || draft.with(|d| d.desktop.audio)
                                on:change=move |ev| draft.update(|d| d.desktop.audio = event_target_checked(&ev)) />{t("系统声音", "System audio")}</label>
                            <label><input type="checkbox" name="file-transfer"
                                prop:checked=move || draft.with(|d| d.desktop.file_read && d.desktop.file_write)
                                prop:indeterminate=move || draft.with(|d| d.desktop.file_read != d.desktop.file_write)
                                on:change=move |ev| draft.update(|d| d.desktop.set_files(event_target_checked(&ev))) />{t("文件传输", "File transfer")}</label>
                            <label><input type="checkbox" name="clipboard-sharing"
                                prop:checked=move || draft.with(|d| d.desktop.clipboard_read && d.desktop.clipboard_write)
                                prop:indeterminate=move || draft.with(|d| d.desktop.clipboard_read != d.desktop.clipboard_write)
                                on:change=move |ev| draft.update(|d| d.desktop.set_clipboard(event_target_checked(&ev))) />{t("剪贴板共享", "Clipboard sharing")}</label>
                            <small hidden=move || !draft.with(|d| d.desktop.file_read != d.desktop.file_write || d.desktop.clipboard_read != d.desktop.clipboard_write)>
                                {t("横线表示保留原来的单向设置，勾选后请求双向使用。", "A dash keeps your previous one-way setting. Check to request both directions.")}
                            </small>
                        </fieldset>
                        <label hidden=move || !file_access() || draft.with(|d| d.files.read == d.files.write)>
                            <input type="checkbox" prop:checked=false prop:indeterminate=true
                                on:change=move |_| draft.update(|d| d.files = Default::default()) />
                            {t("仅传文件模式沿用单向设置，勾选改为双向。", "Files-only mode keeps your one-way setting. Check for both directions.")}
                        </label>
                        <div class="host-preference-actions">
                            <button type="submit" class="secondary" disabled=move || draft.with(|options| !options.valid() || *options == saved.get())>
                                {t("保存连接选项", "Save connection options")}
                            </button>
                            <button type="button" class="text-button" on:click=move |_| draft.set(DeviceConnectionOptions::default())>
                                {t("恢复默认值", "Restore defaults")}
                            </button>
                        </div>
                    </form>
                </section>
                {move || problem.get().map(|error| view! { <p class="form-error" role="alert">{crate::message(error)}</p> })}
                <footer class="desktop-detail-actions">
                    <button type="button" class="primary" disabled=move || !can_connect() || !draft.get().valid() on:click=move |_| launch(false)>
                        <Glyph icon=Icon::Monitor />{t("远程桌面", "Remote desktop")}
                    </button>
                    <Show when=file_access>
                        <button type="button" class="secondary" disabled=move || !can_connect() || !draft.get().valid() on:click=move |_| launch(true)>
                            <Glyph icon=Icon::Folder />{t("文件传输", "Transfer files")}
                        </button>
                    </Show>
                </footer>

            </div>
        </div>
    }
}
