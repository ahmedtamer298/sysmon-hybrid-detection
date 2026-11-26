
from pathlib import Path
import sqlite3


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_FILE = PROJECT_ROOT / "data" / "sysmon.db"


EVENTS_SCHEMA = """
CREATE TABLE events (
    event_uid TEXT NOT NULL PRIMARY KEY,

    host_id TEXT NOT NULL,
    log_channel TEXT NOT NULL,
    log_epoch TEXT NOT NULL,

    event_record_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    timestamp_utc TEXT NOT NULL,
    source_computer TEXT,

    process_guid TEXT,
    process_id INTEGER,
    parent_process_guid TEXT,
    parent_image TEXT,

    image TEXT,
    command_line TEXT,
    user TEXT,

    source_ip TEXT,
    source_port INTEGER,
    destination_ip TEXT,
    destination_port INTEGER,
    protocol TEXT,

    target_filename TEXT,
    target_object TEXT,
    details TEXT,

    target_process_guid TEXT,
    target_image TEXT,
    granted_access TEXT,

    query_name TEXT,

    raw_event TEXT NOT NULL,
    raw_xml TEXT NOT NULL,
    ingested_at_utc TEXT NOT NULL,

    CHECK (event_record_id > 0),
    CHECK (length(event_uid) = 64),

    UNIQUE (
        host_id,
        log_channel,
        log_epoch,
        event_record_id
    )
)
"""


INDEXES = [
    """
    CREATE INDEX idx_events_timestamp
    ON events(timestamp_utc)
    """,
    """
    CREATE INDEX idx_events_host_timestamp
    ON events(host_id, timestamp_utc)
    """,
    """
    CREATE INDEX idx_events_process_timestamp
    ON events(process_guid, timestamp_utc)
    """,
    """
    CREATE INDEX idx_events_type_timestamp
    ON events(event_id, timestamp_utc)
    """
]


def main():

    if not DATABASE_FILE.is_file():
        raise FileNotFoundError("Database not found")

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        old_version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        if old_version == 2:
            print("Database already at version 2.")
            connection.rollback()
            return

        if old_version != 1:
            raise RuntimeError(
                f"Unexpected schema version: {old_version}"
            )

        before_count = connection.execute(
            "SELECT COUNT(*) FROM staging_events"
        ).fetchone()[0]

        print("Starting database migration...")

        connection.execute(EVENTS_SCHEMA)

        for index_sql in INDEXES:
            connection.execute(index_sql)

        after_count = connection.execute(
            "SELECT COUNT(*) FROM staging_events"
        ).fetchone()[0]

        if before_count != after_count:
            raise RuntimeError("Staging data count changed")

        connection.execute("PRAGMA user_version = 2")

        connection.commit()

        events_count = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        print("\n" + "=" * 50)
        print("DATABASE MIGRATION SUMMARY")
        print("=" * 50)

        print("Previous schema version:", old_version)
        print("Current schema version: 2")
        print("Events table: CREATED")
        print("Indexes created:", len(INDEXES))
        print("Staging events preserved:", after_count)
        print("Events table records:", events_count)
        print("Migration: PASSED")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    main()
