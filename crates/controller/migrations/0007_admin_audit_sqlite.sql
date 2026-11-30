-- Append-only management audit log (SQLite). The triggers reject updates,
-- deletes, and inserts that would replace an existing row. `seq` orders events for paging: as an INTEGER PRIMARY KEY it is the
-- rowid, which SQLite assigns on insert.
CREATE TABLE admin_audit_events (
    seq INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    time_ms BIGINT NOT NULL,
    event TEXT NOT NULL,
    actor_subject TEXT NOT NULL,
    action TEXT,
    target_id TEXT,
    outcome TEXT NOT NULL,
    event_json TEXT NOT NULL
);

CREATE INDEX admin_audit_events_time_idx ON admin_audit_events(time_ms);

CREATE TRIGGER admin_audit_events_no_update
BEFORE UPDATE ON admin_audit_events
BEGIN SELECT RAISE(ABORT, 'admin_audit_events is append-only'); END;

CREATE TRIGGER admin_audit_events_no_delete
BEFORE DELETE ON admin_audit_events
BEGIN SELECT RAISE(ABORT, 'admin_audit_events is append-only'); END;

-- `INSERT OR REPLACE` deletes the conflicting row without firing the DELETE
-- trigger unless `recursive_triggers` is on, so reject any insert that collides
-- with an existing `seq` or `id`. A `seq` left for SQLite to assign never does.
CREATE TRIGGER admin_audit_events_no_replace
BEFORE INSERT ON admin_audit_events
WHEN EXISTS (
    SELECT 1 FROM admin_audit_events WHERE seq = NEW.seq OR id = NEW.id
)
BEGIN SELECT RAISE(ABORT, 'admin_audit_events is append-only'); END;
