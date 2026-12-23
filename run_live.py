"""Poll the local Sysmon channel into a dedicated V4 database."""
import argparse
import hashlib
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from run_v4 import CHANNEL, NS, ROOT, ingest, setup

DEFAULT = ROOT / "data/sysmon_live_v4.db"
LIMIT = 128


def decode(xml):
    system = ET.fromstring(xml).find("e:System", NS)
    if (system is None or system.find("e:Provider", NS) is None or
            system.find("e:Provider", NS).get("Name") != "Microsoft-Windows-Sysmon" or
            system.findtext("e:Channel", namespaces=NS) != CHANNEL):
        raise ValueError("Unexpected provider or channel")
    return dict(raw_xml=xml, source_file="live",
                event_id=int(system.findtext("e:EventID", namespaces=NS)),
                event_record_id=int(system.findtext("e:EventRecordID", namespaces=NS)),
                timestamp_utc=system.find("e:TimeCreated", NS).attrib["SystemTime"],
                source_computer=system.findtext("e:Computer", namespaces=NS),
                log_channel=CHANNEL)


def windows_read(after, oldest):
    import win32evtlog as evt
    flags = evt.EvtQueryChannelPath
    query, size = "*", LIMIT
    if after is not None:
        # Re-read the checkpoint to detect an overwritten or cleared log.
        query = f"*[System[EventRecordID >= {after}]]"
        size += 1
    elif not oldest:
        flags |= evt.EvtQueryReverseDirection
        size = 1
    handle = evt.EvtQuery(CHANNEL, flags, query)
    rows = []
    while len(rows) < size:
        try:
            items = evt.EvtNext(handle, size - len(rows))
        except Exception as exc:
            if getattr(exc, "winerror", None) == 259:
                break
            raise
        if not items:
            break
        rows.extend(evt.EvtRender(item, evt.EvtRenderEventXml) for item in items)
    return rows


def prepare(db):
    setup(db)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='live_state'").fetchone():
        if db.execute("SELECT 1 FROM import_batches LIMIT 1").fetchone():
            raise ValueError("Use a dedicated live database. Offline data left unchanged.")
        db.executescript("""
            BEGIN IMMEDIATE;
            CREATE INDEX live_record ON events(event_record_id);
            CREATE VIEW live_state AS
                SELECT event_record_id, raw_xml FROM events
                ORDER BY event_record_id DESC LIMIT 1;
            COMMIT;
        """)


def poll(db, read=windows_read, oldest=False):
    # The last committed event is the checkpoint. A failed batch cannot move it.
    state = db.execute("SELECT * FROM live_state").fetchone()
    after = state[0] if state else None
    rows = [decode(x) for x in read(after, oldest)]
    if state:
        if not rows or ET.canonicalize(rows[0]["raw_xml"]) != ET.canonicalize(state[1]):
            raise ValueError("Checkpoint missing or changed. Check log retention/reset and use a new --db.")
        rows = rows[1:]
    if not rows:
        return 0
    first = rows[0]["event_record_id"]
    for i, row in enumerate(rows):
        if row["event_record_id"] != (after + 1 if state else first) + i:
            raise ValueError("Gap or out-of-order records. Check the channel before restarting.")
    digest = hashlib.sha256()
    for row in rows:
        digest.update(row["raw_xml"].encode("utf-8") + b"\0")
    last = rows[-1]["event_record_id"]
    ingest(db, Path(f"live-{first}-{last}"), digest.hexdigest(), rows)
    print("Checkpoint:", last, flush=True)
    return len(rows)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--db", type=Path, default=DEFAULT)
    cli.add_argument("--oldest", action="store_true", help="Start with oldest retained event on first run")
    cli.add_argument("--status", action="store_true", help="Show committed event count and checkpoint")
    args = cli.parse_args()
    if args.status:
        db = sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            print("Events, unique records, checkpoint:", db.execute(
                "SELECT count(*), count(DISTINCT event_record_id), max(event_record_id) FROM events").fetchone())
        finally:
            db.close()
        return
    if sys.platform != "win32":
        cli.error("Run inside the Windows VM.")
    import win32evtlog
    args.db.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(args.db, timeout=10)
    try:
        prepare(db)
        print("Listening on", CHANNEL, "->", args.db, "(Ctrl+C to stop)", flush=True)
        while True:
            if poll(db, oldest=args.oldest) < LIMIT:
                time.sleep(2)
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped. Resume using the same database.")
    except Exception as exc:
        sys.exit(f"Collector stopped: {exc}")
