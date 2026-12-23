import sqlite3
import unittest
from run_live import CHANNEL, NS, poll, prepare


def event(n, pc="VM"):
    return f"""<Event xmlns="{NS['e']}"><System>
    <Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
    <TimeCreated SystemTime="2026-12-23T01:02:03Z"/>
    <EventRecordID>{n}</EventRecordID><Channel>{CHANNEL}</Channel>
    <Computer>{pc}</Computer></System><EventData/></Event>"""


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        prepare(self.db)

    def feed(self, *items):
        return poll(self.db, lambda after, oldest: items)

    def test_resume(self):
        self.assertEqual(self.feed(), 0)
        self.feed(event(10))
        prepare(self.db)
        self.assertEqual(self.feed(event(10)), 0)
        self.assertEqual(self.feed(event(10), event(11)), 1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 2)

    def test_rollback(self):
        self.feed(event(1))
        with self.assertRaises(ValueError):
            self.feed(event(1), event(2), event(3, "Other"))
        self.assertEqual(self.feed(event(1), event(2)), 1)

    def test_missing_changed_or_gap(self):
        self.feed(event(5))
        for batch in [[], [event(6)], [event(5, "Other")], [event(5), event(7)]]:
            with self.assertRaises(ValueError):
                self.feed(*batch)
