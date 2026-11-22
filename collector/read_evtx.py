
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVTX_PATH = PROJECT_ROOT / "data" / "raw" / "sysmon_sample_v2.evtx"

# Windows Event Log XML namespace
NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def main():

    if not EVTX_PATH.is_file():
        print("ERROR: EVTX file not found!")
        print("Expected path:", EVTX_PATH)
        return

    print("Reading Sysmon EVTX file...")
    print("File:", EVTX_PATH.name)
    print("-" * 50)

    total_events = 0
    failed_events = 0
    event_counts = Counter()

    first_record_id = None
    last_record_id = None

    # Read one record at a time
    with Evtx(str(EVTX_PATH)) as log:

        for record in log.records():

            try:
                # Parse the event XML
                root = ET.fromstring(record.xml())

                event_id_node = root.find(
                    "./e:System/e:EventID", NS
                )

                record_id_node = root.find(
                    "./e:System/e:EventRecordID", NS
                )

                if event_id_node is None or record_id_node is None:
                    raise ValueError("Missing event ID or record ID")

                event_id = int(event_id_node.text)
                record_id = int(record_id_node.text)

            except (ET.ParseError, ValueError, TypeError) as error:
                failed_events += 1

                if failed_events <= 3:
                    print("Parsing error:", error)

                continue

            # Update statistics
            total_events += 1
            event_counts[event_id] += 1

            if first_record_id is None:
                first_record_id = record_id

            last_record_id = record_id

    # Display summary
    print("\n" + "=" * 50)
    print("EVTX COLLECTION SUMMARY")
    print("=" * 50)

    print("Successfully parsed events:", total_events)
    print("Failed events:", failed_events)

    print("First Record ID:", first_record_id)
    print("Last Record ID:", last_record_id)

    print("\nEVENT DISTRIBUTION:")
    print("-" * 30)

    for event_id, count in event_counts.most_common():
        print(f"Event ID {event_id}: {count}")

    print("-" * 30)
    print("Collection test completed.")


if __name__ == "__main__":
    main()
