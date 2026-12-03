use super::*;
use rusqlite::Connection;
use std::collections::BTreeMap;

fn directory(store: &Store, actor: &Principal) -> Result<BTreeMap<String, Option<String>>> {
    Ok(store
        .devices_at(actor, 1001)?
        .into_iter()
        .map(|entry| (entry.device.id, entry.display_id))
        .collect())
}

#[test]
fn legacy_devices_receive_stable_account_scoped_numbers_and_temporary_endpoints_use_none() -> Result
{
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.sqlite3");
    let deployment = random_id();
    let (mut store, _, _, admin, member) = fixture_with_store(Store::open(&path, &deployment)?)?;
    let key = InstallationIdentity::generate();
    let first = enroll(&mut store, &admin, &key, "workstation")?;
    let second = enroll(
        &mut store,
        &member,
        &InstallationIdentity::generate(),
        "laptop",
    )?;
    let browser = enroll_browser(&mut store, &admin, &InstallationIdentity::generate(), 1000)?;
    store.revoke_device_as(&member, &random_id(), &second, 1001)?;
    drop(store);
    let original = Connection::open(&path)?;
    original.execute_batch("DROP TABLE device_display_ids; PRAGMA user_version=52;")?;
    drop(original);

    let mut store = Store::open_existing(&path, &deployment)?;
    let admin_numbers = directory(&store, &admin)?;
    let member_numbers = directory(&store, &member)?;
    assert_eq!(admin_numbers[&first].as_deref(), Some("100000"));
    assert_eq!(admin_numbers[&browser.device_id], None);
    assert!(!admin_numbers.contains_key(&second));
    assert_eq!(member_numbers[&second].as_deref(), Some("100001"));
    assert!(!member_numbers.contains_key(&first));
    assert!(enroll(&mut store, &admin, &key, "duplicate key").is_err());
    assert_eq!(directory(&store, &admin)?, admin_numbers);

    let mut other = Store::open_existing(&path, &deployment)?;
    let (a, b) = std::thread::scope(|threads| -> Result<_> {
        let a = threads.spawn(|| {
            enroll(&mut store, &admin, &InstallationIdentity::generate(), "one")
                .map_err(|error| error.to_string())
        });
        let b = enroll(&mut other, &admin, &InstallationIdentity::generate(), "two")?;
        Ok((a.join().map_err(|_| "device writer panicked")??, b))
    })?;
    let after = directory(&store, &admin)?;
    let mut added = [after[&a].as_deref(), after[&b].as_deref()];
    added.sort();
    assert_eq!(added, [Some("100002"), Some("100003")]);
    drop(other);
    drop(store);
    let reopened = Store::open_existing(&path, &deployment)?;
    assert_eq!(directory(&reopened, &admin)?, after);
    assert_eq!(directory(&reopened, &member)?, member_numbers);
    Ok(())
}

#[test]
fn final_number_is_six_digits_and_exhaustion_rolls_back_registration() -> Result {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.sqlite3");
    let deployment = random_id();
    let (mut store, _, _, actor, _) = fixture_with_store(Store::open(&path, &deployment)?)?;
    let sql = Connection::open(&path)?;
    sql.execute(
        "UPDATE sqlite_sequence SET seq=999998 WHERE name='device_display_ids'",
        [],
    )?;
    let end = enroll(
        &mut store,
        &actor,
        &InstallationIdentity::generate(),
        "last",
    )?;
    let error = enroll(
        &mut store,
        &actor,
        &InstallationIdentity::generate(),
        "full",
    )
    .err()
    .ok_or("registration succeeded after all six-digit device IDs were allocated")?;
    assert!(matches!(
        error.downcast_ref::<StorageError>(),
        Some(StorageError::DeviceIdsExhausted)
    ));
    assert_eq!(
        sql.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get::<_, u32>(0))?,
        1
    );
    assert_eq!(directory(&store, &actor)?[&end].as_deref(), Some("999999"));
    let browser = enroll_browser(&mut store, &actor, &InstallationIdentity::generate(), 1000)?;
    assert_eq!(directory(&store, &actor)?[&browser.device_id], None);
    Ok(())
}
