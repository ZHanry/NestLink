use leptos::prelude::*;

#[derive(Clone, Copy)]
pub enum Icon {
    Monitor,
    Network,
    Folder,
    Link,
    Search,
    Shield,
    Eye,
    Arrow,
    Chevron,
    Plus,
    Grid,
    List,
    More,
    Pin,
    Copy,
    External,
    Minus,
    Square,
    Close,
    Clipboard,
    Keyboard,
    Pointer,
    Mouse,
    Volume,
    History,
    Settings,
    ChevronRight,
    Lock,
    Alert,
}

/// Decorative cover for incoming access and sign-in. No captured desktop data.
#[component]
pub fn LinkedScreens() -> impl IntoView {
    view! { <div class="linked-screens" aria-hidden="true" inner_html=include_str!("../static/linked-screens.svg")></div> }
}

#[component]
pub fn Glyph(icon: Icon) -> impl IntoView {
    let markup = match icon {
        Icon::Network => {
            r#"<rect x="9" y="2" width="6" height="6" rx="1.5"/><rect x="2" y="16" width="6" height="6" rx="1.5"/><rect x="16" y="16" width="6" height="6" rx="1.5"/><path d="M12 8v4m-7 4v-4h14v4"/>"#
        }
        Icon::Monitor => {
            r#"<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>"#
        }
        Icon::Folder => {
            r#"<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>"#
        }
        Icon::Link => {
            r#"<path d="M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1"/>"#
        }
        Icon::Search => r#"<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>"#,
        Icon::Shield => r#"<path d="M12 3 5 6v6c0 4 3 7.5 7 9 4-1.5 7-5 7-9V6zM9 12l2 2 4-4"/>"#,
        Icon::Eye => {
            r#"<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>"#
        }
        Icon::Arrow => r#"<path d="M4 12h16m-6-6 6 6-6 6"/>"#,
        Icon::Chevron => r#"<path d="m6 9 6 6 6-6"/>"#,
        Icon::Plus => r#"<path d="M12 5v14M5 12h14"/>"#,
        Icon::Grid => {
            r#"<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>"#
        }
        Icon::List => r#"<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>"#,
        Icon::More => {
            r#"<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>"#
        }
        Icon::Pin => r#"<path d="M16 9V4l1-1H7l1 1v5L5 14v1h14v-1l-3-5ZM12 15v7"/>"#,
        Icon::Keyboard => {
            r#"<rect width="20" height="14" x="2" y="5" rx="2"/><path d="M6 9h.01M10 9h.01M14 9h.01M18 9h.01M6 13h.01M10 13h.01M14 13h.01M18 13h.01M8 16h8"/>"#
        }
        Icon::Copy => {
            r#"<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>"#
        }
        Icon::External => r#"<path d="M13 5h6v6m0-6-8 8M17 13v6H5V7h6"/>"#,
        Icon::Minus => r#"<path d="M5 12h14"/>"#,
        Icon::Square => r#"<rect x="4" y="4" width="16" height="16" rx="2"/>"#,
        Icon::Close => r#"<path d="m18 6-12 12M6 6l12 12"/>"#,
        Icon::Clipboard => {
            r#"<rect width="8" height="4" x="8" y="2" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>"#
        }
        Icon::Pointer => r#"<path d="m4 4 7.07 17 2.51-7.39L21 11.07 4 4z"/>"#,
        Icon::Mouse => r#"<rect x="5" y="2" width="14" height="20" rx="7"/><path d="M12 6v4"/>"#,
        Icon::Volume => {
            r#"<path d="M11 5 6 9H3v6h3l5 4V5ZM15.54 8.46a5 5 0 0 1 0 7.07m3.53-10.6a10 10 0 0 1 0 14.14"/>"#
        }
        Icon::History => {
            r#"<path d="M3 12a9 9 0 1 1 9 9 9.75 9.75 0 0 1-6.74-2.74L3 16.5M3 22v-5.5h5.5M12 7v5l4 2"/>"#
        }
        Icon::Settings => {
            r#"<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.38a2 2 0 0 0-.73-2.73l-.15-.09a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>"#
        }
        Icon::ChevronRight => r#"<path d="m9 18 6-6-6-6"/>"#,
        Icon::Lock => {
            r#"<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 1 1 10 0v4"/>"#
        }
        Icon::Alert => r#"<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/>"#,
    };
    view! {
        <svg class="reference-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
            stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"
            aria-hidden="true" focusable="false" inner_html=markup></svg>
    }
}

#[component]
pub fn ScreenArt(#[prop(default = 0)] palette: usize) -> impl IntoView {
    view! {
        <div class=format!("screen-art palette-{}", palette % 4) aria-hidden="true">
            <span></span><span></span>
        </div>
    }
}
