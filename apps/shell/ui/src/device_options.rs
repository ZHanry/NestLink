use crate::t;
use leptos::prelude::*;
use nestlink_ui_model::{ConnectionPath, DesktopAction, DeviceConnectionOptions, Workspace};
use nestlink_web_ui::{Glyph, Icon};

#[component]
pub(super) fn DeviceDetail(
    id: String,
    model: RwSignal<Option<Workspace>>,
    selected: RwSignal<Option<String>>,
    submit: UnsyncCallback<DesktopAction>,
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
                .map(|device| device.preferences.connection)
                .unwrap_or_default()
        })
    });
    let draft = RwSignal::new(saved.get_untracked());
    Effect::new(move |_| draft.set(saved.get()));
    let file_access =
        move || device.with(|device| device.as_ref().is_some_and(|device| device.file_access));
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
    let choices: [(&str, &str, fn(&mut DeviceConnectionOptions) -> &mut bool); 6] = [
        ("键盘和鼠标", "Keyboard and mouse", |options| {
            &mut options.desktop.input
        }),
        ("系统声音", "System audio", |options| {
            &mut options.desktop.audio
        }),
        ("读取远端剪贴板", "Read remote clipboard", |options| {
            &mut options.desktop.clipboard_read
        }),
        ("发送本机剪贴板", "Send local clipboard", |options| {
            &mut options.desktop.clipboard_write
        }),
        ("下载文件", "Download files", |options| {
            &mut options.desktop.file_read
        }),
        ("上传文件", "Upload files", |options| {
            &mut options.desktop.file_write
        }),
    ];
    view! {
        <header class="desktop-detail-head">
            <h2>{move || device.with(|device| device.as_ref().map(|device| device.name.clone()))}</h2>
            <button type="button" class="text-button" on:click=move |_| selected.set(None)>{t("关闭", "Close")}</button>
        </header>
        <div class="desktop-detail-body">
            <p>{move || device.with(|device| device.as_ref().map(crate::device_status))}</p>
            {move || code.get().map(|value| view! { <code>{nestlink_ui_model::format_device_code(value)}</code> })}
            <div class="host-preference-actions">
                <button type="button" class="secondary" aria-pressed=move || pinned().to_string()
                    on:click=move |_| submit.run(DesktopAction::PinDevice { device_id: id.get_value(), pinned: !pinned() })>
                    <Glyph icon=Icon::Pin />
                    {move || if pinned() { t("取消置顶", "Unpin device") } else { t("置顶设备", "Pin device") }}
                </button>
            </div>
            <details class="host-connection-options">
                <summary>{t("连接选项", "Connection options")}</summary>
                <form on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    let options = draft.get_untracked();
                    if options.valid() && options != saved.get_untracked() {
                        submit.run(DesktopAction::SaveDeviceConnectionOptions { device_id: id.get_value(), options });
                    }
                }>
                    <label class="host-path-choice">
                        <span>{t("连接方式", "Connection mode")}</span>
                        <select prop:value=move || draft.with(|options| options.path.as_str())
                            on:change=move |event| draft.update(|options| options.path = match event_target_value(&event).as_str() {
                                "direct_only" => ConnectionPath::DirectOnly,
                                "relay_only" => ConnectionPath::RelayOnly,
                                _ => ConnectionPath::DirectPreferred,
                            })>
                            <option value="direct_preferred">{t("直连优先，允许中继", "Prefer direct, allow relay")}</option>
                            <option value="direct_only">{t("仅直连", "Direct only")}</option>
                            <option value="relay_only">{t("仅中继", "Relay only")}</option>
                        </select>
                    </label>
                    <fieldset>
                        <legend>{t("远程桌面", "Remote desktop")}</legend>
                        <small>{t("桌面会话始终请求查看画面。", "Desktop sessions always request screen access.")}</small>
                        {choices.into_iter().map(|(zh, en, field)| view! {
                            <label>
                                <input type="checkbox" prop:checked=move || *field(&mut draft.get())
                                    on:change=move |event| draft.update(|options| *field(options) = event_target_checked(&event)) />
                                {t(zh, en)}
                            </label>
                        }).collect_view()}
                    </fieldset>
                    <fieldset hidden=move || !file_access()>
                        <legend>{t("仅传文件", "Files only")}</legend>
                        <label><input type="checkbox" prop:checked=move || draft.with(|options| options.files.read)
                            on:change=move |event| draft.update(|options| options.files.read = event_target_checked(&event)) />{t("下载文件", "Download files")}</label>
                        <label><input type="checkbox" prop:checked=move || draft.with(|options| options.files.write)
                            on:change=move |event| draft.update(|options| options.files.write = event_target_checked(&event)) />{t("上传文件", "Upload files")}</label>
                        <small hidden=move || draft.with(|options| options.valid()) role="status">{t("请选择至少一个传输方向。", "Choose at least one transfer direction.")}</small>
                    </fieldset>
                    <div class="host-preference-actions">
                        <button type="submit" class="primary" disabled=move || draft.with(|options| !options.valid() || *options == saved.get())>
                            {t("保存连接选项", "Save connection options")}
                        </button>
                        <button type="button" class="text-button" on:click=move |_| draft.set(DeviceConnectionOptions::default())>
                            {t("恢复默认值", "Restore defaults")}
                        </button>
                    </div>
                </form>
            </details>
        </div>
    }
}
