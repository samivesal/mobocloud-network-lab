import json
import tempfile
from pathlib import Path
import unittest

from lab.telegram_bridge import apply_update, database, initialize, synchronize


class SubscriptionChoiceStabilityTests(unittest.TestCase):
    def test_repeated_test_menu_is_stable_and_rejects_stale_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bridge.sqlite"
            chat = 8430522149
            payload = {
                "feeds": [{"id": 3, "name": "اشتراک 3", "speed_hours": 3, "ping_hours": 0}],
                "reports": [],
                "acks": [],
                "schedule_version": 1,
            }
            with database(path) as db:
                initialize(db)
                synchronize(db, payload)

            for update_id in (100, 101):
                update = {"update_id": update_id, "message": {
                    "chat": {"id": chat, "type": "private"},
                    "from": {"id": chat}, "text": "/test"}}
                with database(path) as db:
                    apply_update(db, update, chat)
                with database(path) as db:
                    row = db.execute("select markup from outgoing where id=?",
                                     (f"update:{update_id}",)).fetchone()
                markup = json.loads(row["markup"])
                callbacks = [button["callback_data"] for buttons in markup["inline_keyboard"]
                             for button in buttons]
                self.assertEqual(callbacks, ["test:3"])

            stale = {"update_id": 102, "callback_query": {
                "id": "stale", "data": "test:1", "from": {"id": chat},
                "message": {"chat": {"id": chat, "type": "private"}}}}
            with database(path) as db:
                apply_update(db, stale, chat)
            with database(path) as db:
                message = db.execute("select text from outgoing where id='update:102'").fetchone()[0]
                command_count = db.execute("select count(*) from commands").fetchone()[0]
            self.assertIn("Subscription unavailable", message)
            self.assertEqual(command_count, 0)

            valid = {"update_id": 103, "callback_query": {
                "id": "valid", "data": "test:3", "from": {"id": chat},
                "message": {"chat": {"id": chat, "type": "private"}}}}
            with database(path) as db:
                apply_update(db, valid, chat)
            with database(path) as db:
                command = db.execute("select feed,operation from commands where id=103").fetchone()
            self.assertEqual(tuple(command), (3, "speed"))


if __name__ == "__main__":
    unittest.main()
