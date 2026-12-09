use nestlink_app_core::Snapshot;
use nestlink_platform_security::{read_private, replace_private_metadata};
use nestlink_ui_model::{DevicePreferences, Problem};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

const PREFERENCES_MAX_BYTES: u64 = 1024 * 1024;
type AccountDevices = BTreeMap<String, BTreeMap<String, DevicePreferences>>;

pub(super) struct Preferences {
    path: PathBuf,
    accounts: AccountDevices,
}

impl Preferences {
    pub(super) fn load(directory: &Path) -> Self {
        let path = directory.join("workspace-devices.json");
        let accounts = read_private(&path, PREFERENCES_MAX_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self { path, accounts }
    }

    pub(super) fn for_device(&self, snapshot: &Snapshot, id: &str) -> DevicePreferences {
        account_key(snapshot)
            .and_then(|account| self.accounts.get(&account)?.get(id).copied())
            .unwrap_or_default()
    }

    pub(super) fn update(
        &mut self,
        snapshot: &Snapshot,
        id: String,
        edit: impl FnOnce(&mut DevicePreferences),
    ) -> Result<(), Problem> {
        let account = account_key(snapshot).ok_or(Problem::PleaseSignIn)?;
        let previous = self.for_device(snapshot, &id);
        let mut value = previous;
        edit(&mut value);
        if value == previous {
            return Ok(());
        }
        let mut accounts = self.accounts.clone();
        let devices = accounts.entry(account.clone()).or_default();
        if value == DevicePreferences::default() {
            devices.remove(&id);
            if devices.is_empty() {
                accounts.remove(&account);
            }
        } else {
            devices.insert(id, value);
        }
        let bytes =
            serde_json::to_vec(&accounts).map_err(|_| Problem::LocalPreferencesUnavailable)?;
        if bytes.len() as u64 > PREFERENCES_MAX_BYTES {
            return Err(Problem::LocalPreferencesUnavailable);
        }
        replace_private_metadata(&self.path, &bytes)
            .map_err(|_| Problem::LocalPreferencesUnavailable)?;
        self.accounts = accounts;
        Ok(())
    }
}

pub(super) fn account_key(snapshot: &Snapshot) -> Option<String> {
    let server = snapshot.server.as_ref()?;
    let principal = snapshot.principal.as_ref()?;
    if snapshot.authentication != nestlink_app_core::Authentication::SignedIn
        || !nestlink_protocol::valid_id(&server.deployment_id)
        || !nestlink_protocol::valid_id(&principal.account_id)
    {
        return None;
    }
    Some(format!("{}/{}", server.deployment_id, principal.account_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_app_core::{Authentication, ServerView};
    use nestlink_protocol::api::Principal;
    use nestlink_ui_model::ConnectionPath;

    fn snapshot(deployment_id: &str, account_id: &str) -> Snapshot {
        Snapshot {
            authentication: Authentication::SignedIn,
            server: Some(ServerView {
                origin: "https://nestlink.example".into(),
                deployment_id: deployment_id.into(),
                approved_issuer: [5; 32],
                verified_health: None,
                error: None,
            }),
            principal: Some(Principal {
                account_id: account_id.into(),
                session_id: nestlink_auth::random_id(),
                name: "Fixture".into(),
                is_admin: false,
                access_expires: 100,
            }),
            ..Snapshot::default()
        }
    }

    #[test]
    fn preferences_are_isolated_by_deployment_and_account_and_survive_reload() {
        let directory =
            std::env::temp_dir().join(format!("nestlink-prefs-{}", nestlink_auth::random_id()));
        nestlink_platform_security::new_private_directory(&directory).unwrap();
        let deployment = nestlink_auth::random_id();
        let account = nestlink_auth::random_id();
        let device = nestlink_auth::random_id();
        let origin = snapshot(&deployment, &account);
        let mut preferences = Preferences::load(&directory);
        preferences
            .update(&origin, device.clone(), |value| {
                value.pinned = true;
                value.connection.path = ConnectionPath::RelayOnly;
            })
            .unwrap();
        let saved = Preferences::load(&directory);
        let actual = saved.for_device(&snapshot(&deployment, &account), &device);
        assert!(actual.pinned);
        assert_eq!(actual.connection.path, ConnectionPath::RelayOnly);
        assert_eq!(actual.last_connected_unix_ms, None);
        assert_eq!(
            saved.for_device(&snapshot(&deployment, &nestlink_auth::random_id()), &device),
            DevicePreferences::default()
        );
        assert_eq!(
            saved.for_device(&snapshot(&nestlink_auth::random_id(), &account), &device),
            DevicePreferences::default()
        );
        std::fs::remove_file(directory.join("workspace-devices.json")).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
