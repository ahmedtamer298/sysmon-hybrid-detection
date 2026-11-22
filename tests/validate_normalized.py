
import json
from pathlib import Path
from itertools import zip_longest
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parent.parent

RAW_FILE = (
    PROJECT_ROOT / "data" / "raw" /
    "sysmon_sample_v2.jsonl"
)

NORMALIZED_FILE = (
    PROJECT_ROOT / "data" / "processed" /
    "sysmon_sample_v2_normalized.jsonl"
)


def to_utc(value):
    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        raise ValueError("Timestamp has no timezone")

    return dt.astimezone(timezone.utc)


def main():

    if not RAW_FILE.is_file() or not NORMALIZED_FILE.is_file():
        print("ERROR: Missing input file.")
        return

    checked = 0

    with RAW_FILE.open("r", encoding="utf-8") as raw_file, \
         NORMALIZED_FILE.open("r", encoding="utf-8") as normalized_file:

        for line_number, (raw_line, normalized_line) in enumerate(
            zip_longest(raw_file, normalized_file), start=1
        ):

            if raw_line is None or normalized_line is None:
                raise ValueError(
                    f"Record count mismatch at line {line_number}"
                )

            raw = json.loads(raw_line)
            normalized = json.loads(normalized_line)

            for field in (
                "event_id",
                "event_record_id",
                "source_computer",
                "log_channel"
            ):
                if raw.get(field) != normalized.get(field):
                    raise ValueError(
                        f"{field} mismatch at line {line_number}"
                    )

            if to_utc(raw["timestamp_utc"]) != to_utc(
                normalized["timestamp_utc"]
            ):
                raise ValueError(
                    f"Timestamp mismatch at line {line_number}"
                )

            if not isinstance(normalized.get("raw_event"), dict):
                raise ValueError(
                    f"Missing raw EventData at line {line_number}"
                )

            checked += 1

    print("=" * 45)
    print("DATA INTEGRITY VALIDATION")
    print("=" * 45)
    print("Records checked:", checked)
    print("Identity fields: MATCH")
    print("Timestamps: MATCH")
    print("Raw EventData: PRESENT")
    print("Validation: PASSED")


if __name__ == "__main__":
    main()
