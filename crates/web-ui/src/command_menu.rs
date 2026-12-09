use crate::{Glyph, Icon, Translate};
use leptos::{html, prelude::*};

#[derive(Clone)]
pub struct CommandItem {
    pub icon: Icon,
    pub title: String,
    pub detail: &'static str,
    pub choose: UnsyncCallback<()>,
}

#[component]
pub fn CommandMenu(
    open: RwSignal<bool>,
    query: RwSignal<String>,
    items: Signal<Vec<CommandItem>, LocalStorage>,
    loading: Signal<bool>,
    unavailable: Signal<bool>,
    translate: Translate,
) -> impl IntoView {
    let dialog = NodeRef::<html::Dialog>::new();
    let input = NodeRef::<html::Input>::new();
    let active = RwSignal::new(0usize);
    let results = RwSignal::new_local(Vec::<CommandItem>::new());
    Effect::new(move |_| results.set(items.get()));
    let selected = move || results.with(|items| active.get().min(items.len().saturating_sub(1)));
    let title = move || translate("搜索设备、隧道或操作", "Search devices, tunnels or actions");
    Effect::new(move |_| {
        let shown = open.get();
        if let Some(dialog) = dialog.get() {
            if shown && !dialog.open() {
                query.set(String::new());
                active.set(0);
                if dialog.show_modal().is_ok() {
                    if let Some(input) = input.get_untracked() {
                        let _ = input.focus();
                    }
                } else {
                    open.set(false);
                }
            } else if !shown && dialog.open() {
                dialog.close();
            }
        }
    });
    let close = move || {
        open.set(false);
        if let Some(dialog) = dialog.get_untracked() {
            dialog.close();
        }
    };
    let choose = move |action: UnsyncCallback<()>| {
        close();
        action.run(());
    };
    view! {
        <dialog class="task-dialog command-menu" node_ref=dialog aria-label=title
            on:close=move |_: leptos::ev::Event| {
                if dialog.get_untracked().is_some_and(|dialog| !dialog.open()) {
                    open.set(false);
                }
            }
            on:cancel=move |_: leptos::ev::Event| open.set(false)
            on:keydown=move |event: leptos::ev::KeyboardEvent| {
                if event.key() == "Escape" && !event.is_composing() {
                    event.prevent_default();
                    close();
                }
            }>
            <label class="command-input">
                <Glyph icon=Icon::Search />
                <input type="search" maxlength="128" node_ref=input
                    aria-label=title placeholder=title role="combobox"
                    aria-autocomplete="list" aria-controls="command-results"
                    aria-expanded=move || (!results.with(Vec::is_empty)).to_string()
                    aria-activedescendant=move || (!results.with(Vec::is_empty)).then(|| format!("command-result-{}", selected()))
                    prop:value=move || query.get()
                    on:input=move |event| {
                        active.set(0);
                        query.set(event_target_value(&event));
                    }
                    on:keydown=move |event: leptos::ev::KeyboardEvent| {
                        if event.is_composing() {
                            return;
                        }
                        let count = results.with_untracked(Vec::len);
                        if count == 0 {
                            return;
                        }
                        let index = active.get_untracked().min(count - 1);
                        match event.key().as_str() {
                            "ArrowDown" => active.set((index + 1).min(count - 1)),
                            "ArrowUp" => active.set(index.saturating_sub(1)),
                            "Enter" => {
                                if let Some(item) = results.with_untracked(|items| items.get(index).cloned()) {
                                    choose(item.choose);
                                }
                            }
                            _ => return,
                        }
                        event.prevent_default();
                    } />
            </label>
            <div id="command-results" class="command-results" role="listbox" aria-label=title>
                {move || results.get().into_iter().enumerate().map(|(index, item)| {
                    let button = NodeRef::<html::Button>::new();
                    Effect::new(move |_| {
                        if selected() == index
                            && let Some(button) = button.get()
                            && dialog.get_untracked().is_some_and(|dialog| dialog.open())
                        {
                            button.scroll_into_view_with_bool(false);
                        }
                    });
                    let CommandItem { icon, title, detail, choose: action } = item;
                    view! {
                        <button type="button" role="option" tabindex="-1" node_ref=button
                            id=format!("command-result-{index}")
                            aria-selected=move || (selected() == index).to_string()
                            on:click=move |_| choose(action)>
                            <Glyph icon /><span>{title}</span>
                            <small>{detail}</small>
                        </button>
                    }
                }).collect_view()}
            </div>
            <Show when=move || loading.get() || unavailable.get() || results.with(Vec::is_empty)>
                <p class="command-note" role="status">
                    {move || if loading.get() {
                        translate("正在查找设备和隧道…", "Loading devices and tunnels…")
                    } else if unavailable.get() {
                        translate("部分搜索结果暂时无法加载。", "Some search results are unavailable.")
                    } else {
                        translate("没有找到匹配的结果。", "No matching results.")
                    }}
                </p>
            </Show>
        </dialog>
    }
}
