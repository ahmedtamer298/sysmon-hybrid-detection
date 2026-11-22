
-- Sysmon Hybrid Detection
-- SQLite Schema - Milestone 1
-- Import staging only (not the final events schema)

PRAGMA foreign_keys = ON;

-- Track imported source files
CREATE TABLE IF NOT EXISTS import_batches (
    import_id INTEGER PRIMARY KEY,
    source_filename TEXT NOT NULL,
    file_sha256 TEXT NOT NULL UNIQUE,
    imported_at_utc TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('started', 'completed', 'failed'))
);

-- Store records before final event identity is confirmed
CREATE TABLE IF NOT EXISTS staging_events (
    staging_id INTEGER PRIMARY KEY,
    import_id INTEGER NOT NULL,
    line_number INTEGER NOT NULL CHECK (line_number > 0),

    event_id INTEGER,
    event_record_id INTEGER,
    timestamp_utc TEXT,
    source_computer TEXT,
    log_channel TEXT,

    raw_record_json TEXT NOT NULL,

    FOREIGN KEY (import_id)
        REFERENCES import_batches(import_id),

    UNIQUE (import_id, line_number)
);

CREATE INDEX IF NOT EXISTS idx_staging_import
ON staging_events(import_id);

PRAGMA user_version = 1;
