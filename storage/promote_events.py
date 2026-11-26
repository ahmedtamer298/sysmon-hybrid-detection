
from datetime import datetime, timezone
from uuid import UUID
import json
import sqlite3
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

from parser.parse_events import (
    parse_event,
    normalize_timestamp,
    INPUT_FILE,
    PROJECT_ROOT,
    NS
)

from storage.event_identity import (
    generate_event_uid,
    verify_anchor,
    METADATA_FILE,
    DATABASE_FILE
)


REFERENCE_FILE = (
    PROJECT_ROOT / "data" / "raw" /
    "sysmon_identity_reference.evtx"
)

IMPORT_ID = 1

EXPECTED_IDS = set(range(4126987, 4127217))


COLUMNS = (
    "event_uid",
    "host_id",
    "log_channel",
    "log_epoch",
    "event_record_id",
    "event_id",
    "timestamp_utc",
    "source_computer",
    "process_guid",
    "process_id",
    "parent_process_guid",
    "parent_image",
    "image",
    "command_line",
    "user",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "protocol",
    "target_filename",
    "target_object",
    "details",
    "target_process_guid",
    "target_image",
    "granted_access",
    "query_name",
    "raw_event",
    "raw_xml",
    "ingested_at_utc"
)


def canonical_xml(xml):

    return ET.canonicalize(xml)


def load_reference():

    reference = {}

    with Evtx(str(REFERENCE_FILE)) as log:

        for record in log.records():

            xml = record.xml()
            root = ET.fromstring(xml)

            record_id = int(
                root.findtext(
                    "./e:System/e:EventRecordID",
                    namespaces=NS
                )
            )

            if record_id in reference:
                raise ValueError(
                    f"Duplicate reference record: {record_id}"
                )

            reference[record_id] = canonical_xml(xml)

    if set(reference) != EXPECTED_IDS:
        raise ValueError("Reference record range mismatch")

    return reference


def load_verified_events(metadata, reference):

    events = {}

    with INPUT_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            raw = json.loads(line)
            event = parse_event(raw)

            record_id = event["event_record_id"]

            if record_id in events:
                raise ValueError(
                    f"Duplicate source record: {record_id}"
                )

            if record_id not in reference:
                raise ValueError(
                    f"Missing reference: {record_id}"
                )

            if canonical_xml(raw["raw_xml"]) != reference[record_id]:
                raise ValueError(
                    f"XML mismatch: {record_id}"
                )

            root = ET.fromstring(raw["raw_xml"])

            xml_fields = {
                "event_id": int(root.findtext(
                    "./e:System/e:EventID",
                    namespaces=NS
                )),
                "event_record_id": int(root.findtext(
                    "./e:System/e:EventRecordID",
                    namespaces=NS
                )),
                "source_computer": root.findtext(
                    "./e:System/e:Computer",
                    namespaces=NS
                ),
                "log_channel": root.findtext(
                    "./e:System/e:Channel",
                    namespaces=NS
                ),
                "timestamp_utc": normalize_timestamp(
                    root.find(
                        "./e:System/e:TimeCreated", NS
                    ).get("SystemTime")
                )
            }

            for field, value in xml_fields.items():

                if event[field] != value:
                    raise ValueError(
                        f"Source field mismatch: {field}"
                    )

            if event["source_computer"] != metadata["source_computer"]:
                raise ValueError("Computer mismatch")

            if event["log_channel"] != metadata["log_channel"]:
                raise ValueError("Channel mismatch")

            events[record_id] = event

    if set(events) != EXPECTED_IDS:
        raise ValueError("Original record range mismatch")

    verify_anchor(
        metadata,
        events[metadata["anchor_record_id"]]
    )

    return events


def verify_staging(connection, events):

    rows = connection.execute(
        """
        SELECT raw_record_json
        FROM staging_events
        WHERE import_id = ?
        """,
        (IMPORT_ID,)
    ).fetchall()

    seen = set()

    for row in rows:

        staged = json.loads(row[0])
        record_id = staged["event_record_id"]

        if record_id in seen or record_id not in events:
            raise ValueError("Invalid staging record")

        event = events[record_id]

        for field in (
            "event_id",
            "event_record_id",
            "timestamp_utc",
            "source_computer",
            "log_channel",
            "raw_event"
        ):

            if staged[field] != event[field]:
                raise ValueError(
                    f"Staging mismatch: {field}"
                )

        seen.add(record_id)

    if seen != set(events):
        raise ValueError("Staging record count mismatch")


def main():

    print("Starting verified event storage...")

    for path in (
        REFERENCE_FILE,
        INPUT_FILE,
        METADATA_FILE,
        DATABASE_FILE
    ):
        if not path.is_file():
            raise FileNotFoundError(path)

    with METADATA_FILE.open(
        "r", encoding="utf-8-sig"
    ) as file:
        metadata = json.load(file)

    if metadata["continuity_status"] != "anchor_verified_lab":
        raise ValueError("Invalid continuity status")

    host_id = str(UUID(metadata["host_id"]))
    log_epoch = str(UUID(metadata["log_epoch"]))

    reference = load_reference()

    events = load_verified_events(
        metadata,
        reference
    )

    print("Reference events:", len(reference))
    print("XML verification: PASSED")
    print("Anchor verification: PASSED")

    connection = sqlite3.connect(DATABASE_FILE)

    inserted = 0
    duplicates = 0

    try:

        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        if version != 2:
            raise RuntimeError("Schema version 2 required")

        verify_staging(connection, events)

        print("Staging verification: PASSED")

        placeholders = ", ".join(
            "?" for _ in COLUMNS
        )

        insert_sql = (
            f"INSERT INTO events ({', '.join(COLUMNS)}) "
            f"VALUES ({placeholders})"
        )

        for event in events.values():

            event["host_id"] = host_id
            event["log_epoch"] = log_epoch

            event["event_uid"] = generate_event_uid(
                host_id,
                event["log_channel"],
                log_epoch,
                event["event_record_id"]
            )

            existing = connection.execute(
                """
                SELECT host_id, log_channel, log_epoch,
                       event_record_id, raw_xml
                FROM events
                WHERE event_uid = ?
                """,
                (event["event_uid"],)
            ).fetchone()

            if existing is not None:

                identity = (
                    host_id,
                    event["log_channel"],
                    log_epoch,
                    event["event_record_id"]
                )

                if (
                    existing[:4] != identity
                    or canonical_xml(existing[4])
                    != canonical_xml(event["raw_xml"])
                ):
                    raise ValueError(
                        "Event identity conflict detected"
                    )

                duplicates += 1
                continue

            event["raw_event"] = json.dumps(
                event["raw_event"],
                ensure_ascii=False
            )

            event["ingested_at_utc"] = (
                datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )

            connection.execute(
                insert_sql,
                tuple(event[column] for column in COLUMNS)
            )

            inserted += 1

        total = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        connection.commit()

        print("\n" + "=" * 50)
        print("VERIFIED EVENT STORAGE SUMMARY")
        print("=" * 50)

        print("Verified events:", len(events))
        print("Inserted events:", inserted)
        print("Duplicates skipped:", duplicates)
        print("Total final events:", total)
        print("Identity scope: VERIFIED LAB BATCH")
        print("Storage: PASSED")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    main()
