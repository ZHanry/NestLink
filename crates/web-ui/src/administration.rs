use leptos::prelude::*;

#[component]
pub fn AdminTable(headings: Signal<[&'static str; 3]>, children: Children) -> impl IntoView {
    view! {
        <table class="admin-table">
            <thead>
                <tr>{move || headings.get().into_iter().filter(|heading| !heading.is_empty())
                    .map(|heading| view! { <th scope="col">{heading}</th> }).collect_view()}</tr>
            </thead>
            <tbody>{children()}</tbody>
        </table>
    }
}
