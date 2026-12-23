
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
import json
import xml.etree.ElementTree as ET


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = (
    PROJECT_ROOT / "data" / "raw" / "sysmon_sample_v2.jsonl"
)

# Windows Event Log namespace
NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def normalize_timestamp(value):
    """Convert event timestamps to UTC ISO 8601."""

    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if dt.tzinfo is None:
        raise ValueError("Timestamp has no timezone")

    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")



def optional_int(value, field_name, maximum=None):

    if value is None or value in ("", "-"):
        return None

    number = int(value)

    if number < 0:
        raise ValueError(f"Invalid {field_name}")

    if maximum is not None and number > maximum:
        raise ValueError(f"Invalid {field_name}")

    return number


def parse_event(record):
    """Convert one Sysmon record into normalized fields."""

    root = ET.fromstring(record["raw_xml"])

    event_data = {}

    for field in root.findall("./e:EventData/e:Data", NS):

        name = field.get("Name")

        if name:
            event_data[name] = field.text

    process_guid = (
        event_data.get("ProcessGuid")
        or event_data.get("SourceProcessGUID")
        or event_data.get("SourceProcessGuid")
    )

    image = (
        event_data.get("Image")
        or event_data.get("SourceImage")
    )

    process_id = (
        event_data.get("ProcessId")
        or event_data.get("SourceProcessId")
    )

    normalized = {

        # Core event information
        "event_id": int(record["event_id"]),
        "event_record_id": int(record["event_record_id"]),

        "timestamp_utc": normalize_timestamp(
            record["timestamp_utc"]
        ),

        "source_computer": record.get("source_computer"),
        "log_channel": record.get("log_channel"),
        "source_file": record.get("source_file"),

        # Process information
        "process_guid": process_guid,

        "process_id": optional_int(
            process_id, "process_id"
        ),

        "parent_process_guid": event_data.get(
            "ParentProcessGuid"
        ),

        "parent_image": event_data.get("ParentImage"),

        "image": image,
        "command_line": event_data.get("CommandLine"),

        "user": (
            event_data.get("User")
            or event_data.get("SourceUser")
        ),

        # Network information
        "source_ip": event_data.get("SourceIp"),

        "source_port": optional_int(
            event_data.get("SourcePort"),
            "source_port",
            65535
        ),

        "destination_ip": event_data.get(
            "DestinationIp"
        ),

        "destination_port": optional_int(
            event_data.get("DestinationPort"),
            "destination_port",
            65535
        ),

        "protocol": event_data.get("Protocol"),

        # File information
        "target_filename": event_data.get(
            "TargetFilename"
        ),

        # Registry information
        "target_object": event_data.get("TargetObject"),
        "details": event_data.get("Details"),

        # Process access information
        "target_process_guid": event_data.get(
            "TargetProcessGUID"
        ) or event_data.get("TargetProcessGuid"),

        "target_image": event_data.get("TargetImage"),

        "granted_access": event_data.get(
            "GrantedAccess"
        ),

        # DNS information
        "query_name": event_data.get("QueryName"),

        # Original evidence
        "raw_event": event_data,
        "raw_xml": record["raw_xml"]
    }

    return normalized



def main():

    if not INPUT_FILE.is_file():
        print("ERROR: JSONL input file not found!")
        print("Expected:", INPUT_FILE)
        return

    print("Starting Sysmon Parser...")
    print("Input:", INPUT_FILE.name)
    print("-" * 50)

    parsed_count = 0
    failed_count = 0
    event_counts = Counter()

    examples = {}

    # Read records one line at a time
    with INPUT_FILE.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                if not line.strip():
                    raise ValueError("Empty JSONL line")

                raw_record = json.loads(line)

                normalized = parse_event(raw_record)

            except (
                json.JSONDecodeError,
                ET.ParseError,
                KeyError,
                ValueError,
                TypeError
            ) as error:

                failed_count += 1
                print(f"Error at line {line_number}: {error}")
                continue

            parsed_count += 1

            event_id = normalized["event_id"]
            event_counts[event_id] += 1

            # Keep small examples for inspection
            if event_id in (1, 3, 10):
                examples.setdefault(event_id, normalized)

    print("\n" + "=" * 50)
    print("SYSMON PARSER SUMMARY")
    print("=" * 50)

    print("Successfully parsed:", parsed_count)
    print("Failed records:", failed_count)

    print("\nEVENT DISTRIBUTION:")

    for event_id, count in event_counts.most_common():
        print(f"Event ID {event_id}: {count}")

    print("\nNORMALIZED EVENT EXAMPLES:")

    for event_id in sorted(examples):

        event = examples[event_id].copy()

        # Avoid printing the full original EventData
        event.pop("raw_event", None)
        event.pop("raw_xml", None)
        print(f"\nEvent ID {event_id}:")
        print(json.dumps(event, indent=2, ensure_ascii=False))

    print("\nParser test completed.")


if __name__ == "__main__":
    main()
