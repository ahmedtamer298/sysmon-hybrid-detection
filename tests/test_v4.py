import sqlite3
import unittest
from pathlib import Path
from run_v4 import CHANNEL, setup, ingest, normalize


def row(number, value="source"):
    xml = (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
           f'<EventData><Data Name="SourceProcessGuid">{value}</Data>'
           '<Data Name="TargetProcessId">44</Data></EventData></Event>')
    return dict(event_id=8, event_record_id=number, source_computer="lab", log_channel=CHANNEL,
                timestamp_utc="2026-01-01T00:00:00Z", raw_xml=xml)


class TestV4(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        setup(self.db)

    def load(self, key, rows):
        return ingest(self.db, Path("test.evtx"), key, rows)

    def test_event8(self):
        event = normalize(row(1))
        self.assertEqual(event["process_guid"], "source")
        self.assertEqual(event["target_process_id"], 44)

    def test_overlap(self):
        self.assertEqual(self.load("a", [row(1), row(2)]), 2)
        self.assertEqual(self.load("a", [row(1), row(2)]), 0)
        self.assertEqual(self.load("b", [row(2), row(3)]), 1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM batch_events").fetchone()[0], 4)

    def test_conflict_rolls_back(self):
        self.load("a", [row(1)])
        with self.assertRaises(ValueError):
            self.load("b", [row(2), row(1, "changed")])
        for table in ["staging_events", "import_batches", "events", "batch_events"]:
            self.assertEqual(self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 1)
