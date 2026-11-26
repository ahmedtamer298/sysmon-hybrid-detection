
import unittest
from uuid import uuid4

from storage.event_identity import generate_event_uid


class TestEventIdentity(unittest.TestCase):

    def setUp(self):

        self.host_id = str(uuid4())
        self.log_epoch = str(uuid4())
        self.channel = "Microsoft-Windows-Sysmon/Operational"

    def uid(self, record_id):

        return generate_event_uid(
            self.host_id,
            self.channel,
            self.log_epoch,
            record_id
        )

    def test_same_event_same_uid(self):

        self.assertEqual(
            self.uid(100),
            self.uid(100)
        )

    def test_different_records(self):

        self.assertNotEqual(
            self.uid(100),
            self.uid(101)
        )

    def test_overlapping_batches(self):

        batch_a = [
            self.uid(i) for i in range(1, 151)
        ]

        batch_b = [
            self.uid(i) for i in range(101, 231)
        ]

        combined = batch_a + batch_b
        unique = set(combined)

        self.assertEqual(len(combined), 280)
        self.assertEqual(len(unique), 230)
        self.assertEqual(len(combined) - len(unique), 50)

    def test_log_epoch_change(self):

        old_uid = self.uid(100)

        new_uid = generate_event_uid(
            self.host_id,
            self.channel,
            str(uuid4()),
            100
        )

        self.assertNotEqual(old_uid, new_uid)

    def test_different_hosts(self):

        other_uid = generate_event_uid(
            str(uuid4()),
            self.channel,
            self.log_epoch,
            100
        )

        self.assertNotEqual(
            self.uid(100),
            other_uid
        )

    def test_invalid_record_id(self):

        for record_id in (0, -1, "100", None):

            with self.subTest(record_id=record_id):

                with self.assertRaises(ValueError):
                    self.uid(record_id)


if __name__ == "__main__":
    unittest.main()
