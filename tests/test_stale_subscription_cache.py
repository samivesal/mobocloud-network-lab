import tempfile
from pathlib import Path
import unittest

from lab.telegram_bridge import apply_update, database, initialize, set_state


class StaleSubscriptionCacheTests(unittest.TestCase):
    def test_stale_cached_feed_is_not_offered_after_panel_sync_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bridge.sqlite"
            chat = 8430522149
            with database(path) as db:
                initialize(db)
                set_state(db, "feeds", [{"id": 1, "name": "اشتراک 1", "speed_hours": 3, "ping_hours": 0}])
                set_state(db, "scheduling", True)
                set_state(db, "agent_seen", 0)
            update = {"update_id": 200, "message": {
                "chat": {"id": chat, "type": "private"},
                "from": {"id": chat}, "text": "/test"}}
            with database(path) as db:
                apply_update(db, update, chat)
            with database(path) as db:
                row = db.execute("select text,markup from outgoing where id='update:200'").fetchone()
            self.assertIn("به‌روز نیست", row["text"])
            self.assertIsNone(row["markup"])


if __name__ == "__main__":
    unittest.main()
