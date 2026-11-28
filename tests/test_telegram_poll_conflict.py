import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from lab.telegram_bridge import (TelegramPollingConflict, apply_update, database,
                                 initialize, record_poll_conflict, telegram)


class TelegramPollConflictTests(unittest.TestCase):
    def test_get_updates_conflict_is_identified_without_exposing_details(self):
        description = "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running"
        with patch("lab.telegram_bridge.json_request", return_value={"ok": False, "description": description}):
            with self.assertRaisesRegex(TelegramPollingConflict, "telegram_poll_conflict"):
                telegram("token-is-not-real", "getUpdates", {"offset": 1})

    def test_status_reports_recent_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bridge.sqlite"
            chat = 8430522149
            with database(path) as db:
                initialize(db)
                record_poll_conflict(db, now=1000)
            update = {"update_id": 300, "message": {
                "chat": {"id": chat, "type": "private"},
                "from": {"id": chat}, "text": "/status"}}
            with patch("lab.telegram_bridge.time.time", return_value=1100):
                with database(path) as db:
                    apply_update(db, update, chat)
            with database(path) as db:
                row = db.execute("select text from outgoing where id='update:300'").fetchone()
            self.assertIn("more than one bot instance", row["text"])

    def test_poll_conflict_count_is_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bridge.sqlite"
            with database(path) as db:
                initialize(db)
                record_poll_conflict(db, now=1234)
                record_poll_conflict(db, now=1235)
                self.assertEqual(record_poll_conflict(db, now=1236), 3)


if __name__ == "__main__":
    unittest.main()
