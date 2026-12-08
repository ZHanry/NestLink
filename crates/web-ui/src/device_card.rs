use crate::Translate;
use leptos::prelude::*;

#[component]
pub fn DeviceCard(
    row_id: String,
    name: Signal<String>,
    status: Signal<String>,
    online: Signal<bool>,
    selected: Signal<bool>,
    can_transfer: Signal<bool>,
    translate: Translate,
    details: Callback<()>,
    connect: Callback<bool>,
) -> impl IntoView {
    view! {
        <article class="host-card" class:host-selected=move || selected.get()>
            <div class="host-preview" class:host-offline=move || !online.get()
                on:dblclick=move |_| connect.run(false)>
                <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor"
                    stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="2" y="3" width="20" height="14" rx="2" />
                    <path d="M12 17v4M8 21h8" />
                </svg>
                <div class="host-actions" on:dblclick=move |event| event.stop_propagation()>
                    <button type="button" class="primary" on:click=move |_| connect.run(false)>
                        {move || translate("连接", "Connect")}
                    </button>
                    <Show when=move || can_transfer.get()>
                        <button type="button" class="secondary" on:click=move |_| connect.run(true)>
                            {move || translate("文件", "Files")}
                        </button>
                    </Show>
                </div>
            </div>
            <button type="button" class="host-identity" id=row_id aria-controls="device-detail"
                aria-pressed=move || selected.get().to_string()
                on:click=move |_| details.run(()) on:dblclick=move |_| connect.run(false)>
                <strong title=move || name.get()>{move || name.get()}</strong>
                <small class="device-presence">
                    <span class="presence-dot" class:online=move || online.get() aria-hidden="true"></span>
                    {move || status.get()}
                </small>
            </button>
        </article>
    }
}
