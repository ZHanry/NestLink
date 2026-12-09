use crate::{Api, Section, format_time, t};
use leptos::prelude::*;
use nestlink_web_ui::{Glyph, Icon, SessionHistoryRow, SessionRecord};
#[cfg(target_arch = "wasm32")]
use nestlink_web_ui::{SESSION_HISTORY_LIMIT, SessionRoute};

#[derive(Clone, Copy)]
pub(super) struct BrowserHistory {
    scope: Memo<Option<String>>,
    changed: RwSignal<u64>,
}

impl BrowserHistory {
    pub(super) fn new(scope: Memo<Option<String>>) -> Self {
        Self {
            scope,
            changed: RwSignal::new(0),
        }
    }

    fn records(self) -> Vec<SessionRecord> {
        self.changed.track();
        let scope = self.scope.get();
        #[cfg(target_arch = "wasm32")]
        if let Some(scope) = scope.as_deref()
            && let Some(storage) = crate::device_activity::storage()
        {
            return stored_rows(&storage, &prefix(scope))
                .into_iter()
                .take(SESSION_HISTORY_LIMIT)
                .map(|(_, record)| record)
                .collect();
        }
        let _ = scope;
        Vec::new()
    }

    #[cfg(target_arch = "wasm32")]
    fn save(self, scope: &str, record: &SessionRecord, first: bool) {
        let Some(storage) = crate::device_activity::storage() else {
            return;
        };
        let prefix = prefix(scope);
        let key = format!("{prefix}{}", record.id);
        if !first && storage.get_item(&key).ok().flatten().is_none() {
            return;
        }
        if let Ok(data) = serde_json::to_string(record)
            && storage.set_item(&key, &data).is_ok()
        {
            if first {
                for (key, _) in stored_rows(&storage, &prefix)
                    .into_iter()
                    .skip(SESSION_HISTORY_LIMIT)
                {
                    let _ = storage.remove_item(&key);
                }
            }
            let _ = self
                .changed
                .try_update(|value| *value = value.wrapping_add(1));
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn prefix(scope: &str) -> String {
    format!("nestlink.session-history.{scope}.")
}

#[cfg(target_arch = "wasm32")]
fn stored_rows(storage: &web_sys::Storage, prefix: &str) -> Vec<(String, SessionRecord)> {
    let mut rows: Vec<(String, SessionRecord)> = (0..storage.length().unwrap_or(0))
        .filter_map(|index| {
            let key = storage.key(index).ok().flatten()?;
            let id = key.strip_prefix(prefix)?;
            let record: SessionRecord =
                serde_json::from_str(&storage.get_item(&key).ok().flatten()?).ok()?;
            (record.id == id && record.started_unix_ms > 0).then_some((key, record))
        })
        .collect();
    rows.sort_by(|(left_key, left), (right_key, right)| {
        right
            .started_unix_ms
            .cmp(&left.started_unix_ms)
            .then_with(|| left_key.cmp(right_key))
    });
    rows
}

#[cfg(target_arch = "wasm32")]
pub(super) struct BrowserVisit {
    history: BrowserHistory,
    scope: String,
    record: SessionRecord,
    since: Option<f64>,
}

#[cfg(target_arch = "wasm32")]
impl BrowserVisit {
    pub(super) fn new(history: BrowserHistory, scope: String, record: SessionRecord) -> Self {
        Self {
            history,
            scope,
            record,
            since: None,
        }
    }

    pub(super) fn observed(&mut self, route: Option<SessionRoute>, now: f64) -> bool {
        let first = self.since.is_none();
        let changed = route.is_some_and(|route| self.record.observe_route(route));
        if first {
            self.since = Some(now);
            self.record.started_unix_ms = js_sys::Date::now() as u64;
        }
        if first || changed {
            self.history.save(&self.scope, &self.record, first);
        }
        first
    }

    pub(super) fn finish(&mut self, now: Option<f64>) {
        if let Some((since, now)) = self.since.take().zip(now) {
            self.record.duration_ms = Some((now - since).max(0.0) as u64);
            self.history.save(&self.scope, &self.record, false);
        }
    }
}

#[component]
pub(super) fn Timeline(
    history: BrowserHistory,
    api: Api,
    session_revision: RwSignal<u64>,
    load: Callback<String>,
) -> impl IntoView {
    let records = Memo::new(move |_| history.records());
    view! {
        <section class="history-workspace" aria-label=move || t("已建立的会话", "Established sessions")>
            <Show when=move || records.with(Vec::is_empty) fallback=move || view! {
                <ol class="session-history-list">
                    {move || records.get().into_iter().map(|record| {
                        let id = StoredValue::new(record.device_id.clone());
                        let image = LocalResource::new(move || {
                            let revision = session_revision.get();
                            let sdk = api.get_value();
                            let id = id.get_value();
                            async move {
                                let id = id?;
                                let sdk = sdk?;
                                let request = sdk.lock().await.device_thumbnail_request(&id).ok()?;
                                let image = request.await.ok()??;
                                (session_revision.try_get_untracked() == Some(revision))
                                    .then_some((revision, image.jpeg_base64))
                            }
                        });
                        let timestamp = format_time(record.started_unix_ms).current();
                        #[cfg(target_arch = "wasm32")]
                        let now = js_sys::Date::now() as u64;
                        #[cfg(not(target_arch = "wasm32"))]
                        let now = record.started_unix_ms;
                        view! { <SessionHistoryRow record timestamp now_unix_ms=now translate=t
                            thumbnail=Signal::derive_local(move || image.get().flatten().and_then(|(revision, jpeg)|
                                (revision == session_revision.get()).then_some(jpeg))) /> }
                    }).collect_view()}
                </ol>
            }>
                <div class="empty-state"><Glyph icon=Icon::History /><h3>{move || t("此浏览器还没有连接记录", "No connections from this browser yet")}</h3>
                    <button class="secondary" type="button" on:click=move |_| load.run(Section::Desktop.key().to_owned())>{move || t("查看设备", "View devices")}</button>
                </div>
            </Show>
        </section>
    }
}
