-- How the latest scan of each program went in the device's last inventory,
-- as a JSON array of {program, state, last_scanned_at, reason}; state is
-- found, not_found or stale. NULL when the agent does not report it.
ALTER TABLE devices ADD COLUMN discovery_programs_json TEXT;
-- The program whose scan reported each entry; NULL for entries from an agent
-- that does not report per-program scans. A stale program that reports no
-- entries keeps its stored ones.
ALTER TABLE discoveries ADD COLUMN program TEXT;
ALTER TABLE model_runtimes ADD COLUMN program TEXT;
