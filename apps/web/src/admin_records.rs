use crate::{Record, Section, t};
use leptos::prelude::*;
use nestlink_web_ui::AdminTable;

#[component]
pub(super) fn AdminRecords(
    section: RwSignal<Section>,
    rows: Memo<Vec<Record>>,
    selected: RwSignal<Option<Record>>,
) -> impl IntoView {
    let headings = Signal::derive(move || match section.get() {
        Section::Audit => [t("事件", "Event"), t("操作者", "Actor"), t("时间", "Time")],
        Section::Nodes => [
            t("节点", "Node"),
            t("容量", "Capacity"),
            t("状态", "Status"),
        ],
        _ => [t("账号", "Account"), t("权限", "Role"), t("状态", "Status")],
    });
    view! {
        <Show when=move || !rows.with(Vec::is_empty)>
            <AdminTable headings=headings>
                <For each=move || rows.get()
                    key=|row| row.clone()
                    children=move |row| {
                        let key = row.key.clone();
                        let title = row.title.clone();
                        let detail = row.detail.clone();
                        let status = row.status.clone();
                        view! {
                            <tr>
                                <th scope="row">
                                    <button class="admin-record-button" type="button"
                                        aria-pressed=move || selected.with(|record| {
                                            record.as_ref().is_some_and(|record| record.key == key).to_string()
                                        })
                                        on:click=move |_| {
                                            if selected.with_untracked(|current| current.as_ref() != Some(&row)) {
                                                selected.set(Some(row.clone()));
                                            }
                                        }>{title}</button>
                                </th>
                                <td>{move || detail.current()}</td>
                                <td class="admin-record-status">{move || status.current()}</td>
                            </tr>
                        }
                    }
                />
            </AdminTable>
        </Show>
    }
}
