use super::*;
use rusqlite::{Transaction, TransactionBehavior};
use std::collections::BTreeSet;

fn start_of_bucket(unix_ms: u64) -> u64 {
    unix_ms - unix_ms % SERVICE_TRAFFIC_BUCKET_MS
}

fn earliest_bucket(now_ms: u64) -> u64 {
    start_of_bucket(now_ms.saturating_sub(SERVICE_TRAFFIC_HISTORY_MS))
}

pub(super) fn record(
    tx: &Transaction<'_>,
    service_id: &str,
    now_ms: u64,
    admitted_bytes: u64,
) -> Result<(), StorageError> {
    if admitted_bytes == 0 {
        return Ok(());
    }
    let admitted_bytes = admitted_bytes.min(i64::MAX as u64);
    tx.execute(
        "INSERT INTO service_traffic_buckets(service_id,starts_at,admitted_bytes)
         VALUES (?1,?2,?3)
         ON CONFLICT(service_id,starts_at) DO UPDATE SET
           admitted_bytes=admitted_bytes+MIN(excluded.admitted_bytes,9223372036854775807-admitted_bytes)",
        params![service_id, start_of_bucket(now_ms), admitted_bytes],
    )?;
    let earliest = earliest_bucket(now_ms);
    tx.execute(
        "DELETE FROM service_traffic_buckets WHERE starts_at<?1",
        [earliest],
    )?;
    tx.execute(
        "UPDATE service_traffic_coverage SET started_at=?1 WHERE singleton=1 AND started_at<?1",
        [earliest],
    )?;
    Ok(())
}

impl Store {
    pub fn service_traffic(
        &self,
        actor: &Principal,
        query: ServiceTrafficQuery,
        now_ms: u64,
    ) -> Result<ServiceTraffic, StorageError> {
        let ids: Vec<_> = query
            .service_ids
            .split(',')
            .take(SERVICE_TRAFFIC_MAX_SERVICES + 1)
            .collect();
        if ids.len() > SERVICE_TRAFFIC_MAX_SERVICES
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err(StorageError::Invalid("invalid service traffic IDs"));
        }
        for id in &ids {
            require_id(id)?;
        }

        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)?;
        self.validate_access(actor, now_ms / 1000)?;
        if query.security_epoch != self.security_epoch()? {
            return Err(StorageError::Conflict);
        }
        let earliest = earliest_bucket(now_ms);
        let covering_since: u64 = tx.query_row(
            "SELECT started_at FROM service_traffic_coverage WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let mut series = Vec::with_capacity(ids.len());
        {
            let mut owner = tx.prepare("SELECT 1 FROM services WHERE id=?1 AND account_id=?2")?;
            let mut traffic = tx.prepare(
                "SELECT starts_at,admitted_bytes FROM service_traffic_buckets
                 WHERE service_id=?1 AND starts_at BETWEEN ?2 AND ?3 ORDER BY starts_at",
            )?;
            for id in ids {
                if !owner.exists(params![id, actor.account_id])? {
                    return Err(StorageError::Forbidden);
                }
                let buckets = traffic
                    .query_map(params![id, earliest, start_of_bucket(now_ms)], |row| {
                        Ok(ServiceTrafficBucket {
                            starts_at_unix_ms: row.get(0)?,
                            admitted_bytes: row.get(1)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                series.push(ServiceTrafficSeries {
                    service_id: id.to_owned(),
                    buckets,
                });
            }
        }
        tx.commit()?;
        Ok(ServiceTraffic {
            security_epoch: query.security_epoch,
            observed_at_unix_ms: now_ms,
            coverage_start_unix_ms: covering_since.max(earliest),
            bucket_width_ms: SERVICE_TRAFFIC_BUCKET_MS,
            series,
        })
    }
}
