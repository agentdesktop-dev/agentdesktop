-- When the controller stored each telemetry event, in Unix seconds.
-- `telemetry.retention` expires events by this time rather than by the
-- device-reported `timestamp_unix_ms`, which a device could set in the future
-- to keep its events.
--
-- Events stored before this column existed count as received now, at upgrade.
-- SQLite cannot add a column whose default is not a constant, so the column
-- starts at 0 and existing rows are then set. Inserts always set the column.
ALTER TABLE telemetry_events ADD COLUMN received_at BIGINT NOT NULL DEFAULT 0;
UPDATE telemetry_events SET received_at = CAST(strftime('%s', 'now') AS INTEGER);
CREATE INDEX telemetry_events_received_at_idx ON telemetry_events(received_at);
