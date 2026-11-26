
from pathlib import Path
from datetime import datetime, timedelta
from uuid import UUID
import hashlib
import json
import sqlite3
import xml.etree.ElementTree as ET


PROJECT_ROOT = Path(__file__).resolve().parent.parent

METADATA_FILE = (
    PROJECT_ROOT / "data" / "raw" / "log_metadata.json"
)

DATABASE_FILE = PROJECT_ROOT / "data" / "sysmon.db"

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def generate_event_uid(
    host_id,
    log_channel,
    log_epoch,
    event_record_id
):
    """Generate a deterministic event identity."""

    if type(event_record_id) is not int or event_record_id <= 0:
        raise ValueError("Invalid Event Record ID")

    identity = [
        str(UUID(host_id)),
        log_channel,
        str(UUID(log_epoch)),
        event_record_id
    ]

    encoded = json.dumps(
        identity,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def parse_timestamp(value):

    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        raise ValueError("Timestamp has no timezone")

    return dt


def verify_anchor(metadata, event):

    if event["event_record_id"] != metadata["anchor_record_id"]:
        raise ValueError("Anchor Record ID mismatch")

    if event["event_id"] != metadata["anchor_event_id"]:
        raise ValueError("Anchor Event ID mismatch")

    if event["source_computer"] != metadata["source_computer"]:
        raise ValueError("Anchor computer mismatch")

    if event["log_channel"] != metadata["log_channel"]:
        raise ValueError("Anchor channel mismatch")

    difference = abs(
        parse_timestamp(event["timestamp_utc"])
        - parse_timestamp(metadata["anchor_timestamp_utc"])
    )

    if difference > timedelta(microseconds=1):
        raise ValueError("Anchor timestamp mismatch")

    root = ET.fromstring(metadata["anchor_xml"])

    anchor_data = {
        field.get("Name"): field.text
        for field in root.findall("./e:EventData/e:Data", NS)
        if field.get("Name")
    }

    for field in (
        "ProcessGuid",
        "ProcessId",
        "Image",
        "CommandLine",
        "ParentProcessGuid"
    ):
        expected = anchor_data.get(field)

        if not expected or event["raw_event"].get(field) != expected:
            raise ValueError(f"Anchor {field} mismatch")


def main():

    print("Starting Event Identity verification...")

    with METADATA_FILE.open("r", encoding="utf-8-sig") as file:
        metadata = json.load(file)

    UUID(metadata["host_id"])
    UUID(metadata["log_epoch"])

    if metadata["continuity_status"] != "anchor_verified_lab":
        raise ValueError("Unsupported continuity status")

    connection = sqlite3.connect(
        DATABASE_FILE.as_uri() + "?mode=ro",
        uri=True
    )

    try:
        # Use the existing laboratory import batch
        import_id = 1

        anchor_rows = connection.execute(
            """
            SELECT raw_record_json
            FROM staging_events
            WHERE import_id = ?
              AND event_record_id = ?
            """,
            (import_id, metadata["anchor_record_id"])
        ).fetchall()

        if len(anchor_rows) != 1:
            raise ValueError("Expected exactly one anchor event")

        anchor_event = json.loads(anchor_rows[0][0])

        verify_anchor(metadata, anchor_event)

        print("Metadata validation: PASSED")
        print("Anchor verification: PASSED")

        rows = connection.execute(
            """
            SELECT raw_record_json
            FROM staging_events
            WHERE import_id = ?
            ORDER BY line_number
            """,
            (import_id,)
        )

        unique_ids = set()
        total = 0
        first_uid = None

        for row in rows:

            event = json.loads(row[0])

            if event["source_computer"] != metadata["source_computer"]:
                raise ValueError("Source computer mismatch")

            if event["log_channel"] != metadata["log_channel"]:
                raise ValueError("Log channel mismatch")

            event_uid = generate_event_uid(
                metadata["host_id"],
                event["log_channel"],
                metadata["log_epoch"],
                event["event_record_id"]
            )

            if first_uid is None:
                first_uid = event_uid

            unique_ids.add(event_uid)
            total += 1

        print("\n" + "=" * 50)
        print("EVENT IDENTITY SUMMARY")
        print("=" * 50)

        print("Events processed:", total)
        print("Unique candidate UIDs:", len(unique_ids))
        print("Duplicate UIDs:", total - len(unique_ids))
        print("First Event UID:", first_uid)
        print("Identity status: LAB CANDIDATE")
        print("Database modified: No")

    finally:
        connection.close()


if __name__ == "__main__":
    main()
