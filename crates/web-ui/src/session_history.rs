use crate::{ScreenArt, SessionRecord, SessionRoute, Translate, device_card::jpeg_data_url};
use leptos::prelude::*;

#[component]
pub fn SessionHistoryRow(
    record: SessionRecord,
    timestamp: String,
    now_unix_ms: u64,
    translate: Translate,
    #[prop(optional)] thumbnail: Option<Signal<Option<String>, LocalStorage>>,
) -> impl IntoView {
    let palette = record.id.bytes().map(usize::from).sum();
    let name = record
        .peer_name
        .unwrap_or_else(|| translate("其他设备", "Other device").into());
    let kind = if record.files_only {
        translate("文件传输", "File transfer")
    } else {
        translate("远程桌面", "Remote desktop")
    };
    let route = record.route.map(|route| match route {
        SessionRoute::Direct => translate("直连", "Direct"),
        SessionRoute::Relay => translate("中继", "Relay"),
        SessionRoute::Changed => translate("切换过路径", "Route changed"),
    });
    let duration = record.duration_ms.map(|milliseconds| {
        let seconds = milliseconds / 1000;
        if seconds >= 3600 {
            format!(
                "{}:{:02}:{:02}",
                seconds / 3600,
                seconds / 60 % 60,
                seconds % 60
            )
        } else {
            format!("{}:{:02}", seconds / 60, seconds % 60)
        }
    });
    let ago = now_unix_ms.saturating_sub(record.started_unix_ms) / 60_000;
    let shown_time = match ago {
        0 => translate("刚刚", "Just now").into(),
        1..60 => format!("{ago} {}", translate("分钟前", "min ago")),
        60..1440 => format!("{} {}", ago / 60, translate("小时前", "h ago")),
        _ => timestamp.clone(),
    };

    view! {
        <li class="session-history-row">
            <div class="session-history-art" aria-hidden="true">
                {move || thumbnail.and_then(|image| image.get()).and_then(jpeg_data_url)
                    .map(|source| view! { <img class="host-thumbnail" src=source alt="" loading="lazy" decoding="async" /> }.into_any())
                    .unwrap_or_else(|| view! { <ScreenArt palette /> }.into_any())}
            </div>
            <div>
                <strong>{name}</strong>
                <p class="session-history-facts">
                    <span>{kind}</span>
                    {record.incoming.then(|| view! { <span>{translate("被控", "Incoming")}</span> })}
                    {route.map(|route| view! { <span>{route}</span> })}
                    {duration.map(|duration| view! {
                        <span title=translate("时长", "Duration")>{duration}</span>
                    })}
                </p>
            </div>
            <time title=timestamp>{shown_time}</time>
        </li>
    }
}
