-- The named configurations of the revision and the selectors that assign them
-- to devices, in order: a JSON array of {"name", "match", "yaml"}. `yaml` and
-- `sha256` stay those of the default configuration.
ALTER TABLE daemon_config_revisions ADD COLUMN assignments_json TEXT NOT NULL DEFAULT '[]';
