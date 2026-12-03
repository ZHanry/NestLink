-- Display numbers belong to the deployment, independent of signed device UUIDs.
CREATE TABLE device_display_ids (
    display_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(display_id BETWEEN 100000 AND 999999),
    device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE
) STRICT;
INSERT INTO sqlite_sequence(name, seq) VALUES('device_display_ids', 99999);

-- Backfill persistent registrations, including revoked ones. Short-lived browser
-- endpoints have an expiry and do not consume a number when a page is opened.
INSERT INTO device_display_ids(device_id)
SELECT d.id FROM devices d JOIN device_details x ON x.device_id = d.id
WHERE d.expires_at IS NULL ORDER BY d.rowid;
