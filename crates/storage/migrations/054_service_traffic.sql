CREATE TABLE IF NOT EXISTS service_traffic_coverage (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 started_at INTEGER NOT NULL CHECK(started_at>=0)
);
INSERT OR IGNORE INTO service_traffic_coverage VALUES (1, CAST(unixepoch('subsec')*1000 AS INTEGER));

CREATE TABLE IF NOT EXISTS service_traffic_buckets (
 service_id TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
 starts_at INTEGER NOT NULL CHECK(starts_at>=0),
 admitted_bytes INTEGER NOT NULL CHECK(admitted_bytes>0),
 PRIMARY KEY (service_id,starts_at)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS service_traffic_expiration ON service_traffic_buckets(starts_at);
