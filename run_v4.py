"""Offline Sysmon V4 importer. One database per computer and continuous log epoch."""
import argparse
import hashlib
import json
import sqlite3
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from Evtx.Evtx import Evtx
from parser.parse_events import NS
from parser.v4 import normalize, EXTRA
from storage.event_identity import generate_event_uid
from storage.migrate_v2 import EVENTS_SCHEMA, INDEXES

ROOT = Path(__file__).resolve().parent
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def records(path):
    with Evtx(str(path)) as log:
        for item in log.records():
            xml = item.xml()
            system = ET.fromstring(xml).find("e:System", NS)
            if system.find("e:Provider", NS).get("Name") != "Microsoft-Windows-Sysmon":
                raise ValueError("Expected a Sysmon export")
            yield dict(raw_xml=xml, source_file=path.name,
                       event_id=int(system.findtext("e:EventID", namespaces=NS)),
                       event_record_id=int(system.findtext("e:EventRecordID", namespaces=NS)),
                       timestamp_utc=system.find("e:TimeCreated", NS).attrib["SystemTime"],
                       source_computer=system.findtext("e:Computer", namespaces=NS),
                       log_channel=system.findtext("e:Channel", namespaces=NS))


def setup(db):
    db.execute("PRAGMA foreign_keys=ON")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version == 4:
        return
    if version or db.execute("SELECT 1 FROM sqlite_master").fetchone():
        raise ValueError("Use a new V4 database. Existing legacy database left unchanged.")
    schema = (ROOT / "storage/schema.sql").read_text(encoding="utf-8")
    db.executescript("BEGIN IMMEDIATE;\n" + schema)
    db.execute(EVENTS_SCHEMA)
    for sql in INDEXES:
        db.execute(sql)
    for col, kind in EXTRA.items():
        db.execute(f"ALTER TABLE events ADD COLUMN {col} {kind}")
    db.execute("CREATE TABLE identity(computer TEXT PRIMARY KEY, host_id TEXT, epoch TEXT)")
    db.execute("""CREATE TABLE batch_events(
        import_id INTEGER REFERENCES import_batches, event_uid TEXT REFERENCES events,
        PRIMARY KEY(import_id,event_uid))""")
    db.execute("PRAGMA user_version=4")
    db.commit()


def ingest(db, path, digest, rows):
    now = datetime.now(timezone.utc).isoformat()
    counts = Counter()
    inserted = 0
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM import_batches WHERE file_sha256=?", (digest,)).fetchone():
            print("Already imported. No changes.")
            return 0
        batch = db.execute("INSERT INTO import_batches VALUES(NULL,?,?,?,'started')",
                           (path.name, digest, now)).lastrowid
        identity = db.execute("SELECT * FROM identity").fetchone()
        for line, raw in enumerate(rows, 1):
            e = normalize(raw)
            computer = e["source_computer"]
            if not computer or e["log_channel"] != CHANNEL:
                raise ValueError("Missing computer or unexpected channel")
            if identity is None:
                identity = (computer, str(uuid4()), str(uuid4()))
                db.execute("INSERT INTO identity VALUES(?,?,?)", identity)
            name, host, epoch = identity
            if computer != name:
                raise ValueError("Use a separate database for another computer")
            rid = e["event_record_id"]
            uid = generate_event_uid(host, CHANNEL, epoch, rid)
            db.execute("INSERT INTO staging_events VALUES(NULL,?,?,?,?,?,?,?,?)",
                       (batch, line, e["event_id"], rid, e["timestamp_utc"], computer,
                        CHANNEL, json.dumps(raw, ensure_ascii=False)))
            old = db.execute("SELECT raw_xml FROM events WHERE event_uid=?", (uid,)).fetchone()
            if old:
                if ET.canonicalize(old[0]) != ET.canonicalize(e["raw_xml"]):
                    raise ValueError(f"Conflicting record {rid}. Verify log continuity.")
            else:
                e.pop("source_file")
                e.update(event_uid=uid, host_id=host, log_epoch=epoch, ingested_at_utc=now,
                         raw_event=json.dumps(e["raw_event"], ensure_ascii=False))
                db.execute(f"INSERT INTO events ({','.join(e)}) VALUES ({','.join('?' for _ in e)})",
                           tuple(e.values()))
                inserted += 1
            db.execute("INSERT INTO batch_events VALUES(?,?)", (batch, uid))
            counts[e["event_id"]] += 1
        if not counts:
            raise ValueError("Empty batch")
        db.execute("UPDATE import_batches SET status='completed' WHERE import_id=?", (batch,))
    print("Events:", sum(counts.values()), "New:", inserted, "By ID:", dict(counts.most_common()))
    return inserted


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("file", type=Path, nargs="?", default=ROOT/"data/raw/sysmon_sample_v4.evtx")
    cli.add_argument("--db", type=Path, default=ROOT/"data/sysmon_v4.db")
    args = cli.parse_args()
    with args.file.open("rb") as src:
        digest = hashlib.file_digest(src, "sha256").hexdigest()
    args.db.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(args.db)
    try:
        setup(db)
        ingest(db, args.file, digest, records(args.file))
        print("Stored:", db.execute("SELECT count(*) FROM events").fetchone()[0], args.db)
    finally:
        db.close()


if __name__ == "__main__":
    main()
