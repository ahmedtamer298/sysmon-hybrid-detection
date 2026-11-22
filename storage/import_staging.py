
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import sqlite3


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = (
    PROJECT_ROOT / "data" / "processed" /
    "sysmon_sample_v2_normalized.jsonl"
)

DATABASE_FILE = PROJECT_ROOT / "data" / "sysmon.db"


def calculate_file_hash(path):
    """Calculate SHA256 without loading the whole file."""

    digest = hashlib.sha256()

    with path.open("rb") as file:
        while True:
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def main():

    if not INPUT_FILE.is_file():
        print("ERROR: Normalized JSONL file not found!")
        print(INPUT_FILE)
        return

    if not DATABASE_FILE.is_file():
        print("ERROR: Database not found. Run init_db.py first.")
        return

    print("Starting SQLite staging import...")

    file_hash = calculate_file_hash(INPUT_FILE)

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        # Lock the write transaction before checking duplicates
        connection.execute("BEGIN IMMEDIATE")

        # Check whether this exact file was imported before
        existing = connection.execute(
            """
            SELECT import_id, status
            FROM import_batches
            WHERE file_sha256 = ?
            """,
            (file_hash,)
        ).fetchone()

        if existing is not None:
            connection.rollback()

            print("This exact file is already registered.")
            print("Existing Import ID:", existing[0])
            print("Status:", existing[1])
            print("No new records inserted.")
            return

        # Register the import batch
        cursor = connection.execute(
            """
            INSERT INTO import_batches (
                source_filename,
                file_sha256,
                imported_at_utc,
                status
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                INPUT_FILE.name,
                file_hash,
                utc_now(),
                "started"
            )
        )

        import_id = cursor.lastrowid
        imported_count = 0

        # Read normalized events one line at a time
        with INPUT_FILE.open("r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    raise ValueError(
                        f"Empty record at line {line_number}"
                    )

                event = json.loads(line)

                if not isinstance(event, dict):
                    raise ValueError(
                        f"Invalid event at line {line_number}"
                    )

                for field in (
                    "event_id",
                    "event_record_id",
                    "timestamp_utc",
                    "log_channel"
                ):
                    if event.get(field) is None:
                        raise ValueError(
                            f"Missing {field} at line {line_number}"
                        )

                if not isinstance(event["raw_event"], dict):
                    raise ValueError(
                        f"Invalid raw_event at line {line_number}"
                    )

                connection.execute(
                    """
                    INSERT INTO staging_events (
                        import_id,
                        line_number,
                        event_id,
                        event_record_id,
                        timestamp_utc,
                        source_computer,
                        log_channel,
                        raw_record_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        import_id,
                        line_number,
                        event["event_id"],
                        event["event_record_id"],
                        event["timestamp_utc"],
                        event.get("source_computer"),
                        event["log_channel"],
                        line.rstrip("\r\n")
                    )
                )

                imported_count += 1

        # Mark the import completed
        connection.execute(
            """
            UPDATE import_batches
            SET status = 'completed'
            WHERE import_id = ?
            """,
            (import_id,)
        )

        # Save everything together
        connection.commit()

        total_staged = connection.execute(
            "SELECT COUNT(*) FROM staging_events"
        ).fetchone()[0]

        print("\n" + "=" * 50)
        print("SQLITE IMPORT SUMMARY")
        print("=" * 50)

        print("Import ID:", import_id)
        print("Imported events:", imported_count)
        print("Total staging events:", total_staged)
        print("Status: completed")
        print("Import completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    main()
