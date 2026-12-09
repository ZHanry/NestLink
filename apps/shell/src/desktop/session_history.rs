use super::{device_preferences::account_key, pages};
use nestlink_app_core::Snapshot;
use nestlink_platform_security::{read_private, replace_private_metadata};
use nestlink_ui_model::{SESSION_HISTORY_LIMIT, SessionRecord, SessionRoute};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAXIMUM_BYTES: u64 = 1024 * 1024;
const SAVE_RETRY: Duration = Duration::from_secs(5);

pub(super) struct ObservedSession<'a> {
    pub(super) request_id: &'a str,
    pub(super) device_id: Option<&'a str>,
    pub(super) name: Option<&'a str>,
    pub(super) files_only: bool,
    pub(super) route: Option<SessionRoute>,
}

pub(super) fn observed_route(path: Option<i32>) -> Option<SessionRoute> {
    match nestlink_protocol::Path::try_from(path?).ok()? {
        nestlink_protocol::Path::Direct => Some(SessionRoute::Direct),
        nestlink_protocol::Path::Relay => Some(SessionRoute::Relay),
        _ => None,
    }
}

#[derive(Deserialize, Serialize)]
struct AccountRecord {
    account: String,
    record: SessionRecord,
}

struct ActiveRecord {
    account: String,
    id: String,
    since: Instant,
    elapsed_before_ms: u64,
}

pub(super) struct History {
    path: PathBuf,
    records: Vec<AccountRecord>,
    outgoing: Option<ActiveRecord>,
    incoming: Option<ActiveRecord>,
    save_at: Option<Instant>,
}

impl History {
    pub(super) fn load(directory: &Path) -> Self {
        let path = directory.join("workspace-history.json");
        let records = read_private(&path, MAXIMUM_BYTES)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        Self {
            path,
            records,
            outgoing: None,
            incoming: None,
            save_at: None,
        }
    }

    pub(super) fn for_account(&self, snapshot: &Snapshot) -> Vec<SessionRecord> {
        let Some(account) = account_key(snapshot) else {
            return Vec::new();
        };
        self.records
            .iter()
            .filter(|entry| entry.account == account)
            .map(|entry| entry.record.clone())
            .collect()
    }

    pub(super) fn observe(
        &mut self,
        snapshot: &Snapshot,
        outgoing: Option<ObservedSession<'_>>,
        incoming: Option<ObservedSession<'_>>,
    ) {
        let account = account_key(snapshot);
        let previous = self.outgoing.take();
        self.outgoing = self.update_session(previous, account.as_deref().zip(outgoing), false);
        let previous = self.incoming.take();
        self.incoming = self.update_session(previous, account.as_deref().zip(incoming), true);
        self.save();
    }

    fn update_session(
        &mut self,
        previous: Option<ActiveRecord>,
        visit: Option<(&str, ObservedSession<'_>)>,
        incoming: bool,
    ) -> Option<ActiveRecord> {
        if let Some((active, (account, visit))) = previous.as_ref().zip(visit.as_ref())
            && active.account == *account
            && active.id == visit.request_id
        {
            if let Some(route) = visit.route
                && let Some(entry) = self
                    .records
                    .iter_mut()
                    .find(|entry| entry.account == *account && entry.record.id == visit.request_id)
                && entry.record.observe_route(route)
            {
                self.mark_dirty();
            }
            return previous;
        }
        if let Some(previous) = previous {
            self.complete_record(previous);
        }
        let (account, visit) = visit?;
        let mut record = ActiveRecord {
            account: account.into(),
            id: visit.request_id.into(),
            since: Instant::now(),
            elapsed_before_ms: 0,
        };
        if let Some(entry) = self
            .records
            .iter_mut()
            .find(|entry| entry.account == account && entry.record.id == visit.request_id)
        {
            record.elapsed_before_ms = entry.record.duration_ms.take().unwrap_or(0);
            if let Some(route) = visit.route {
                entry.record.observe_route(route);
            }
            self.mark_dirty();
            return Some(record);
        }
        let wall_time = pages::now_ms();
        if wall_time == 0 {
            return None;
        }
        self.records.insert(
            0,
            AccountRecord {
                account: account.into(),
                record: SessionRecord {
                    id: visit.request_id.into(),
                    peer_name: visit.name.map(str::to_owned),
                    device_id: visit.device_id.map(str::to_owned),
                    files_only: visit.files_only,
                    incoming,
                    started_unix_ms: wall_time,
                    duration_ms: None,
                    route: visit.route,
                },
            },
        );
        self.records.truncate(SESSION_HISTORY_LIMIT);
        self.mark_dirty();
        Some(record)
    }

    pub(super) fn finish(&mut self) {
        for active in [self.outgoing.take(), self.incoming.take()]
            .into_iter()
            .flatten()
        {
            self.complete_record(active);
        }
    }

    fn complete_record(&mut self, active: ActiveRecord) {
        if let Some(entry) = self
            .records
            .iter_mut()
            .find(|entry| entry.account == active.account && entry.record.id == active.id)
        {
            entry.record.duration_ms = u64::try_from(active.since.elapsed().as_millis())
                .ok()
                .map(|elapsed| elapsed.saturating_add(active.elapsed_before_ms));
            self.mark_dirty();
        }
    }

    fn mark_dirty(&mut self) {
        self.save_at.get_or_insert_with(Instant::now);
    }

    pub(super) fn save(&mut self) {
        if self.save_at.is_some_and(|retry| retry <= Instant::now()) {
            let saved = serde_json::to_vec(&self.records)
                .ok()
                .is_some_and(|data| replace_private_metadata(&self.path, &data).is_ok());
            self.save_at = (!saved).then(|| Instant::now() + SAVE_RETRY);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_app_core::{Authentication, ServerView};
    use nestlink_protocol::api::Principal;

    fn account() -> Snapshot {
        Snapshot {
            authentication: Authentication::SignedIn,
            server: Some(ServerView {
                origin: "https://nestlink.example".into(),
                deployment_id: nestlink_auth::random_id(),
                approved_issuer: [4; 32],
                verified_health: None,
                error: None,
            }),
            principal: Some(Principal {
                account_id: nestlink_auth::random_id(),
                session_id: nestlink_auth::random_id(),
                name: "Fixture".into(),
                is_admin: false,
                access_expires: 100,
            }),
            ..Snapshot::default()
        }
    }

    fn observation(id: &str, route: SessionRoute) -> ObservedSession<'_> {
        ObservedSession {
            request_id: id,
            device_id: None,
            name: Some("Office PC"),
            files_only: false,
            route: Some(route),
        }
    }

    #[test]
    fn only_observed_sessions_are_recorded_and_route_and_duration_survive_reload() {
        let path =
            std::env::temp_dir().join(format!("nestlink-history-{}", nestlink_auth::random_id()));
        nestlink_platform_security::new_private_directory(&path).unwrap();
        let snapshot = account();
        let mut history = History::load(&path);
        history.observe(&snapshot, None, None);
        assert!(history.for_account(&snapshot).is_empty());
        history.observe(
            &snapshot,
            Some(observation("outgoing", SessionRoute::Direct)),
            Some(observation("incoming", SessionRoute::Relay)),
        );
        assert_eq!(history.for_account(&snapshot).len(), 2);
        history.outgoing.as_mut().unwrap().since -= Duration::from_secs(5);
        history.observe(
            &snapshot,
            Some(observation("outgoing", SessionRoute::Relay)),
            None,
        );
        history.observe(&snapshot, None, None);

        let from_disk = History::load(&path);
        let records = from_disk.for_account(&snapshot);
        let outgoing = records.iter().find(|record| !record.incoming).unwrap();
        assert_eq!(outgoing.route, Some(SessionRoute::Changed));
        assert!(
            outgoing
                .duration_ms
                .is_some_and(|duration| duration >= 5000)
        );
        let incoming = records.iter().find(|record| record.incoming).unwrap();
        assert_eq!(incoming.route, Some(SessionRoute::Relay));
        assert!(incoming.duration_ms.is_some());
        assert!(from_disk.for_account(&account()).is_empty());
        std::fs::remove_file(path.join("workspace-history.json")).unwrap();
        std::fs::remove_dir(&path).unwrap();
    }
}
