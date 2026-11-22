
import json
import os
import xml.etree.ElementTree as ET

from parse_events import PROJECT_ROOT, INPUT_FILE, parse_event


# Output paths
OUTPUT_FILE = (
    PROJECT_ROOT / "data" / "processed" /
    "sysmon_sample_v2_normalized.jsonl"
)

TEMP_FILE = OUTPUT_FILE.with_suffix(".jsonl.tmp")


def main():

    if not INPUT_FILE.is_file():
        print("ERROR: Input file not found:", INPUT_FILE)
        return

    # Create the processed folder if it does not exist
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    exported = 0
    failed = 0

    print("Starting normalized JSONL export...")
    print("Input:", INPUT_FILE.name)

    try:
        with INPUT_FILE.open(
            "r", encoding="utf-8"
        ) as source, TEMP_FILE.open(
            "w", encoding="utf-8"
        ) as destination:

            # Process one event at a time
            for line_number, line in enumerate(source, start=1):

                try:
                    raw_record = json.loads(line)

                    normalized = parse_event(raw_record)

                    # Save each normalized event as one JSON line
                    destination.write(
                        json.dumps(
                            normalized,
                            ensure_ascii=False
                        ) + "\n"
                    )

                    exported += 1

                except (
                    json.JSONDecodeError,
                    ET.ParseError,
                    ValueError,
                    KeyError,
                    TypeError
                ) as error:

                    failed += 1
                    print(f"Error at line {line_number}: {error}")

        # Do not publish incomplete output
        if failed > 0:
            TEMP_FILE.unlink(missing_ok=True)
            print("Export not finalized due to errors.")
            return

        # Replace output only after successful processing
        os.replace(TEMP_FILE, OUTPUT_FILE)

    except Exception:
        TEMP_FILE.unlink(missing_ok=True)
        raise

    print("\n" + "=" * 50)
    print("NORMALIZED EXPORT SUMMARY")
    print("=" * 50)

    print("Exported events:", exported)
    print("Failed events:", failed)
    print("Output:", OUTPUT_FILE)
    print("Output size:", OUTPUT_FILE.stat().st_size, "bytes")

    print("\nExport completed successfully.")


if __name__ == "__main__":
    main()
