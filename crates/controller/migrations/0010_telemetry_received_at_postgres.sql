-- When the controller stored each telemetry event, in Unix seconds.
-- `telemetry.retention` expires events by this time rather than by the
-- device-reported `timestamp_unix_ms`, which a device could set in the future
-- to keep its events.
--
-- Events stored before this column existed count as received now, at upgrade.
-- The default is evaluated once here and kept in the table's metadata
-- (PostgreSQL 11+), so existing rows are not rewritten. Inserts always set the
-- column, so the default is then dropped.
ALTER TABLE telemetry_events
    ADD COLUMN received_at BIGINT NOT NULL
    DEFAULT (EXTRACT(EPOCH FROM now()))::BIGINT;
ALTER TABLE telemetry_events ALTER COLUMN received_at DROP DEFAULT;
CREATE INDEX telemetry_events_received_at_idx ON telemetry_events(received_at);
