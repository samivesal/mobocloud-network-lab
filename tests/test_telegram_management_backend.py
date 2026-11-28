"""Telegram management contract; no network access or production state."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet

from lab.config import parse
from lab.store import Store
from tests.test_lab import URI
from lab.telegram_agent import Relay, RelayError


class TelegramManagementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "local.sqlite", Fernet.generate_key())
        self.relay = Relay(self.store)
        self.command_id = 0
        self.environment = patch.dict(os.environ, LAB_LIVE="0", LAB_SPEED="0", LAB_SCHEDULE="0", LAB_INTERFACE="eth-fixture")
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def command(self, operation, feed=1, data=None, command_id=None):
        self.command_id += 1
        item = dict(id=self.command_id if command_id is None else command_id,
                    feed=feed, operation=operation, hours=None, data=data)
        with self.store.db(True) as db:
            self.relay.queue(db, "fixture", item, cipher=self.store.cipher)
        return self.store.rows("select * from telegram_commands where link='fixture' and id=?", (item["id"],))[0]

    def seed(self, **changes):
        with self.store.db(True) as db:
            fid = db.execute("insert into feeds(name,url,iface,hours,enabled,due) values('Saved',?,'eth-fixture',12,1,123)",
                             (self.store.cipher.encrypt(b"https://example.org/old-secret"),)).lastrowid
            for key, value in changes.items():
                db.execute(f"update feeds set {key}=? where id=?", (value, fid))
        return fid

    def test_missing_feeds_are_safe_acknowledgements(self):
        for operation, data in (("feed_rename", dict(name="Missing")), ("feed_url", dict(url="https://example.org/new")),
                                ("feed_enable", dict(enabled=True)), ("feed_delete", None)):
            self.assertIn("unavailable", self.command(operation, 999, data)["reply"])
        self.assertEqual(self.store.rows("select id from feeds"), [])

    def test_invalid_command_envelopes_cannot_mutate_or_persist(self):
        for item in (dict(id=True, feed=1, operation="feed_delete"),
                     dict(id=1, feed=True, operation="feed_delete"),
                     dict(id=-1, feed=1, operation="feed_delete"),
                     dict(id=2**52, feed=1, operation="feed_delete"),
                     dict(id=1, feed=0, operation="feed_delete"),
                     dict(id=1, feed=0, operation="ping"),
                     dict(id=1, feed=1, operation="feed_add"),
                     dict(id=1, feed=1, operation="unknown")):
            with self.subTest(item=item), self.store.db(True) as db:
                with self.assertRaisesRegex(RelayError, "relay_response_invalid"):
                    self.relay.queue(db, "fixture", item, cipher=self.store.cipher)
        self.assertEqual(self.store.rows("select id from telegram_commands"), [])

    def test_add_uses_env_interface_only_when_available_and_never_guesses(self):
        with patch("lab.telegram_agent.interfaces", return_value=[dict(name="eth-fixture", up=True)]):
            self.command("feed_add", 0, dict(name="New", url="https://example.org/new"))
        self.assertEqual(self.store.rows("select iface from feeds"), [dict(iface="eth-fixture")])
        with patch("lab.telegram_agent.interfaces", return_value=[dict(name="unrelated", up=True)]):
            reply = self.command("feed_add", 0, dict(name="No link", url="https://example.org/new"))
        self.assertIn("interface", reply["reply"])
        self.assertEqual(len(self.store.rows("select id from feeds")), 1)

    def test_disable_and_delete_cancel_queued_and_running_jobs_in_both_modes(self):
        for operation in ("feed_enable", "feed_delete"):
            fid = self.seed()
            ids = []
            with self.store.db(True) as db:
                for kind, state in (("ping", "running"), ("download", "queued")):
                    cid = self.store.add(db, parse(URI.replace("example.org", f"node{fid}-{kind}.example.org")), "Fixture", "Other", "")
                    with patch.dict(os.environ, LAB_LIVE="1", LAB_SPEED="1", LAB_DOWNLOAD_URL="https://example.org/download"):
                        jid = self.store.enqueue(db, cid, kind, subscription_test=True)
                    db.execute("update jobs set state=? where id=?", (state, jid))
                    db.execute("insert into feed_jobs(job,feed,iface,label) values(?,?,'eth-fixture','Fixture')", (jid, fid))
                    ids.append(jid)
            self.command(operation, fid, dict(enabled=False) if operation == "feed_enable" else None)
            self.assertEqual(self.store.rows("select state from jobs where id in (?,?) order by id", ids),
                             [dict(state="cancelling"), dict(state="cancelled")])

    def test_poll_advertises_safe_management_snapshot_and_executes_add(self):
        fid = self.seed(name="Label https://example.org/private-token", seen=7, rejected=2,
                        error="https://example.org/private-token", ping_hours=3)
        self.seed(deleted=1)
        with self.store.db(True) as db:
            db.execute("insert into telegram_link(id,secret) values(1,?)",
                       (self.store.cipher.encrypt(b'{"link_id":"fixture","since":0}'),))
        sent = []
        def exchange(config, payload):
            sent.append(payload)
            return dict(accepted=[], acknowledged=[], commands=[] if len(sent) > 1 else [
                dict(id=100, feed=0, operation="feed_add", hours=None,
                     data=dict(name="Added", url="https://example.org/new-private-token"))])
        with patch("lab.telegram_agent.exchange", side_effect=exchange), patch("lab.telegram_agent.interfaces",
                return_value=[dict(name="eth-fixture", up=True)]):
            self.relay.poll()
            self.relay.poll()
        self.assertEqual(sent[0]["management_version"], 1)
        self.assertEqual(sent[0]["schedule_version"], 1)
        self.assertEqual(len(sent[0]["feeds"]), 1)
        feed = sent[0]["feeds"][0]
        self.assertEqual((feed["id"], feed["enabled"], feed["status"], feed["config_count"]), (fid, True, "error", 5))
        self.assertTrue(feed["error"])
        self.assertNotIn("private-token", json.dumps(sent))
        self.assertNotIn("url", feed)
        self.assertEqual(len(sent[1]["feeds"]), 2)
        self.assertEqual(sent[1]["feeds"][1]["status"], "disabled")
        self.assertEqual(len(sent[1]["acks"]), 1)
        self.assertEqual(self.store.cipher.decrypt(self.store.rows("select url from feeds where name='Added'")[0]["url"]),
                         b"https://example.org/new-private-token")

    def test_invalid_management_data_is_acknowledged_without_secret_or_mutation(self):
        fid = self.seed()
        original = self.store.rows("select * from feeds")
        cases = [("feed_url", fid, dict(url=url)) for url in (
            "http://example.org/private-token", "https://user:private-token@example.org/",
            "https://example.org/#private-token", "https://example.org/\nprivate-token",
            "https://example.org:bad/private-token", "https://example.org/" + "x" * 4096)]
        cases += [("feed_rename", fid, dict(name="x" * 81)), ("feed_rename", fid, dict(name=123)),
                  ("feed_enable", fid, dict(enabled="false")), ("feed_enable", fid, dict(enabled=1)),
                  ("feed_url", fid, dict(url=None)), ("feed_add", 0, dict(name="New")),
                  ("feed_add", 0, dict(name="New", url="file:///private-token")),
                  ("feed_url", fid, []), ("feed_delete", fid, dict(unexpected=True))]
        with patch("lab.telegram_agent.interfaces", return_value=[dict(name="eth-fixture", up=True)]):
            for operation, target, data in cases:
                with self.subTest(operation=operation, data_type=type(data).__name__):
                    reply = self.command(operation, target, data)
                    self.assertIn("could not", reply["reply"])
                    self.assertNotIn("private-token", reply["reply"])
                    self.assertIsNone(reply["round_id"])
                    self.assertEqual(self.store.rows("select * from feeds"), original)

    def test_delete_soft_erases_url_stops_both_modes_and_cannot_be_revived(self):
        fid = self.seed(ping_hours=3, ping_due=456)
        with self.store.db(True) as db:
            for ping in (0, 1):
                db.execute("insert into feed_rounds(feed,iface,created,kind,state,ping_only) values(?,'eth-fixture',1,'manual','loading',?)", (fid, ping))
        first = self.command("feed_delete", fid, command_id=30)
        replay = self.command("feed_delete", fid, command_id=30)
        self.assertEqual(first, replay)
        row = self.store.rows("select * from feeds")[0]
        self.assertEqual((row["deleted"], row["url"], row["enabled"], row["ping_hours"], row["ping_due"]), (1, b"", 0, 0, 0))
        self.assertEqual(self.store.rows("select state,error from feed_rounds"), [dict(state="ready", error="cancelled")] * 2)
        for operation, data in (("feed_rename", dict(name="Revived")), ("feed_url", dict(url="https://example.org/new")),
                                ("feed_enable", dict(enabled=True)), ("feed_delete", None)):
            self.assertIn("unavailable", self.command(operation, fid, data)["reply"])
        self.assertEqual(self.store.rows("select deleted,url from feeds"), [dict(deleted=1, url=b"")])

    def test_disable_stops_both_modes_enable_restores_only_speed_preference(self):
        fid = self.seed(ping_hours=3, ping_due=456)
        with self.store.db(True) as db:
            for ping in (0, 1):
                db.execute("insert into feed_rounds(feed,iface,created,kind,state,ping_only) values(?,'eth-fixture',1,'manual','pending',?)", (fid, ping))
        reply = self.command("feed_enable", fid, dict(enabled=False), command_id=20)
        row = self.store.rows("select * from feeds")[0]
        self.assertEqual((row["enabled"], row["hours"], row["ping_hours"], row["ping_due"]), (0, 12, 0, 0))
        self.assertEqual(self.store.rows("select state,error from feed_rounds"),
                         [dict(state="ready", error="cancelled")] * 2)
        self.assertIn("Ping", reply["reply"])
        with patch("lab.telegram_agent.time.time", return_value=1000):
            self.command("feed_enable", fid, dict(enabled=True), command_id=21)
            self.command("feed_enable", fid, dict(enabled=False), command_id=20)
        row = self.store.rows("select * from feeds")[0]
        self.assertEqual((row["enabled"], row["hours"], row["due"], row["ping_hours"]), (1, 12, 44200, 0))

    def test_rename_and_url_edit_are_private_and_replay_safe(self):
        fid = self.seed()
        self.command("feed_rename", fid, dict(name=" Renamed "), command_id=10)
        self.command("feed_rename", fid, dict(name="Not applied"), command_id=10)
        url = "https://example.org/new-private-token"
        reply = self.command("feed_url", fid, dict(url=url), command_id=11)
        self.command("feed_url", fid, dict(url="https://example.org/wrong"), command_id=11)
        row = self.store.rows("select * from feeds")[0]
        self.assertEqual(row["name"], "Renamed")
        self.assertEqual(self.store.cipher.decrypt(row["url"]).decode(), url)
        self.assertNotIn(url.encode(), self.store.path.read_bytes())
        self.assertNotIn("private-token", reply["reply"])
        self.assertEqual(row["enabled"], 1)

    def test_add_is_disabled_encrypted_and_idempotent_with_flags_off(self):
        self.seed()
        url = "https://example.org/private-token"
        # Existing saved interfaces are preferred to a conflicting environment.
        with patch.dict(os.environ, LAB_INTERFACE="other"), patch("lab.telegram_agent.interfaces", create=True,
                return_value=[dict(name="eth-fixture", up=True), dict(name="other", up=True)]):
            reply = self.command("feed_add", 0, dict(name="New", url=url), command_id=99)
            self.command("feed_add", 0, dict(name="Duplicate", url=url), command_id=99)
        rows = self.store.rows("select * from feeds order by id")
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[1]["name"], rows[1]["iface"], rows[1]["enabled"], rows[1]["ping_hours"]),
                         ("New", "eth-fixture", 0, 0))
        self.assertEqual(self.store.cipher.decrypt(rows[1]["url"]).decode(), url)
        self.assertNotIn(url.encode(), self.store.path.read_bytes())
        self.assertIn("#2", reply["reply"])
        self.assertNotIn("private-token", reply["reply"])
        self.assertIsNone(reply["round_id"])
