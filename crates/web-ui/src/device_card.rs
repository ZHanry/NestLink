use crate::{Glyph, Icon, ScreenArt, Translate};
use leptos::prelude::*;

#[component]
pub fn DeviceCard(
    row_id: String,
    palette: usize,
    name: Signal<String>,
    status: Signal<String>,
    online: Signal<bool>,
    selected: Signal<bool>,
    can_transfer: Signal<bool>,
    #[prop(optional)] can_connect: Option<Signal<bool>>,
    #[prop(optional)] pinned: Option<Signal<bool>>,
    #[prop(optional)] thumbnail: Option<Signal<Option<String>, LocalStorage>>,
    translate: Translate,
    details: Callback<()>,
    connect: Callback<bool>,
) -> impl IntoView {
    let connection_available = move || can_connect.is_none_or(|available| available.get());
    view! {
        <article class="host-card" class:host-selected=move || selected.get()>
            <div class="host-preview" class:host-offline=move || !online.get()
                on:dblclick=move |_| if connection_available() { connect.run(false); } else { details.run(()); }>
                {move || {
                    thumbnail.and_then(|image| image.get()).and_then(jpeg_data_url)
                        .map(|source| view! { <img class="host-thumbnail" src=source alt="" decoding="async" /> }.into_any())
                        .unwrap_or_else(|| view! { <ScreenArt palette /> }.into_any())
                }}
                <span class="host-tag"><i class:online=move || online.get()></i>
                    {move || if online.get() { translate("在线", "Online") } else { translate("离线", "Offline") }}
                </span>
                <div class="host-actions" hidden=move || !connection_available() on:dblclick=move |event| event.stop_propagation()>
                    <button type="button" class="primary" on:click=move |_| connect.run(false)>
                        <Glyph icon=Icon::Monitor />{move || translate("远程桌面", "Remote desktop")}
                    </button>
                    <Show when=move || can_transfer.get()>
                        <button type="button" class="secondary" on:click=move |_| connect.run(true)>
                            <Glyph icon=Icon::Folder />{move || translate("文件", "Files")}
                        </button>
                    </Show>
                </div>
            </div>
            <div class="host-meta">
                <button type="button" class="host-identity" id=row_id aria-controls="device-detail"
                    aria-pressed=move || selected.get().to_string()
                    on:click=move |_| details.run(()) on:dblclick=move |_| if connection_available() { connect.run(false); }>
                    <strong title=move || name.get()>{move || name.get()}</strong>
                    <small class="device-presence">
                        <span class="presence-dot" class:online=move || online.get() aria-hidden="true"></span>
                        {move || status.get()}
                    </small>
                </button>
                <Show when=move || pinned.is_some_and(|value| value.get())>
                    <span class="host-pinned" role="img" aria-label=move || translate("已置顶", "Pinned")
                        title=move || translate("已置顶", "Pinned")><Glyph icon=Icon::Pin /></span>
                </Show>
                <button class="reference-icon-button" type="button" aria-label=move || translate("设备选项", "Device options")
                    title=move || translate("设备选项", "Device options") on:click=move |_| details.run(())>
                    <Glyph icon=Icon::More />
                </button>
            </div>
        </article>
    }
}

pub(crate) fn jpeg_data_url(mut encoded: String) -> Option<String> {
    if encoded.is_empty()
        || encoded.len() > 32 * 1024
        || encoded.len() % 4 == 1
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    encoded = encoded.replace('-', "+").replace('_', "/");
    while !encoded.len().is_multiple_of(4) {
        encoded.push('=');
    }
    Some(format!("data:image/jpeg;base64,{encoded}"))
}
