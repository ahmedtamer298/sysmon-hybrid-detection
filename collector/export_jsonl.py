
from pathlib import Path
import json
import os
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx


# 1. Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_ROOT / "data" / "raw" / "sysmon_sample_v2.evtx"
OUTPUT_FILE = PROJECT_ROOT / "data" / "raw" / "sysmon_sample_v2.jsonl"

TEMP_FILE = OUTPUT_FILE.with_suffix(".jsonl.tmp")


# 2. Windows Event XML namespace
NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def main():

    if not INPUT_FILE.is_file():
        print("ERROR: EVTX file not found!")
        print("Expected:", INPUT_FILE)
        return

    print("Starting EVTX to JSONL export...")
    print("Input:", INPUT_FILE.name)

    count = 0
    first_event = None

    try:
        # 3. Open the EVTX file and output file
        with Evtx(str(INPUT_FILE)) as log, TEMP_FILE.open(
            "w", encoding="utf-8"
        ) as output:

            # 4. Read one event at a time
            for record in log.records():

                raw_xml = record.xml()
                root = ET.fromstring(raw_xml)

                # 5. Extract System fields
                event_id_text = root.findtext(
                    "./e:System/e:EventID", namespaces=NS
                )

                record_id_text = root.findtext(
                    "./e:System/e:EventRecordID", namespaces=NS
                )

                time_node = root.find(
                    "./e:System/e:TimeCreated", NS
                )

                if (
                    event_id_text is None
                    or record_id_text is None
                    or time_node is None
                ):
                    raise ValueError(
                        f"Missing required fields in record {count + 1}"
                    )

                timestamp = time_node.get("SystemTime")

                if not timestamp:
                    raise ValueError(
                        f"Missing timestamp in record {count + 1}"
                    )

                # 6. Build a structured record
                event = {
                    "event_id": int(event_id_text),
                    "event_record_id": int(record_id_text),
                    "timestamp_utc": timestamp,
                    "source_computer": root.findtext(
                        "./e:System/e:Computer",
                        namespaces=NS
                    ),
                    "log_channel": root.findtext(
                        "./e:System/e:Channel",
                        namespaces=NS
                    ),
                    "source_file": INPUT_FILE.name,
                    "raw_xml": raw_xml
                }

                # 7. Write one JSON object per line
                output.write(
                    json.dumps(event, ensure_ascii=False) + "\n"
                )

                count += 1

                if first_event is None:
                    first_event = {
                        key: value
                        for key, value in event.items()
                        if key != "raw_xml"
                    }

        # 8. Replace the output only after successful export
        os.replace(TEMP_FILE, OUTPUT_FILE)

    except Exception:
        TEMP_FILE.unlink(missing_ok=True)
        raise

    # 9. Display the result
    print("\n" + "=" * 50)
    print("JSONL EXPORT SUMMARY")
    print("=" * 50)

    print("Successfully exported events:", count)
    print("Output:", OUTPUT_FILE)
    print("File size:", OUTPUT_FILE.stat().st_size, "bytes")

    if first_event is not None:
        print("\nFIRST EVENT PREVIEW:")
        print(json.dumps(first_event, indent=2))

    print("\nExport completed successfully.")


if __name__ == "__main__":
    main()
