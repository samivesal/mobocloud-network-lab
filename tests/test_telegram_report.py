import json
import tempfile
from pathlib import Path
import unittest

from cryptography.fernet import Fernet

from lab import feeds
from lab.store import Store
from lab.telegram_agent import alternate_summary, report_pages, tehran_time


class TelegramReportPolishTests(unittest.TestCase):
    def test_alternate_summary_formats_values_and_drops_empty(self):
        self.assertEqual(
            alternate_summary({"name": "Amsterdam", "ping_ms": 42.0, "download_mbps": 9.5, "upload_mbps": 4.2}),
            "Amsterdam: ping 42 ms · \u2193 9.5 · \u2191 4.2")
        self.assertIsNone(alternate_summary({"name": "X"}))
        self.assertIsNone(alternate_summary(None))

    def test_report_includes_alternate_destinations_and_status_marks(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "db", Fernet.generate_key())
            with store.db(True) as db:
                feeds.setup(db)
                db.execute("insert into feeds(name,url,iface,hours,enabled,due) values('My Sub',?,'lo',12,1,0)",
                           (store.cipher.encrypt(b"x"),))
                db.execute("""insert into configs(id,name,product,country,protocol,transport,secret,fingerprint)
                    values(1,'cfg','Pro','','VLESS','WS',?,'fp1')""", (store.cipher.encrypt(b"x"),))
                db.execute("insert into feed_rounds(id,feed,iface,created,kind,state,cloudflare_upload,ping_only) "
                           "values(1,1,'lo',0,'manual','ready',1,0)")
                db.execute("insert into jobs(id,config,agent,kind,state,created) values(1,1,'local','download','done',0)")
                db.execute("insert into feed_jobs(job,feed,iface,label,round) values(1,1,'lo','Node 1',1)")
                result = {
                    "ok": True, "ping_ms": 30.0, "mbps": 12.0,
                    "upload": {"ok": True, "mbps": 6.0},
                    "alternate_tests": [
                        {"id": "librespeed_amsterdam", "name": "LibreSpeed \u00b7 Amsterdam (Clouvider)",
                         "ping_ms": 42.0, "download_mbps": 9.5, "upload_mbps": 4.2},
                    ],
                }
                db.execute("insert into samples(job,created,baseline,result,confidence) "
                           "values(1,0,'{}',?,'valid')", (json.dumps(result),))
                row = {"id": 1, "name": "My Sub", "kind": "manual", "ping_only": 0,
                       "rejected": 0, "skipped": 0, "error": None, "created": 0}
                pages = report_pages(db, row)
                report = "\n".join(pages)
            self.assertIn("\u2713", report)
            self.assertIn("Ping: 30 ms", report)
            self.assertIn("Amsterdam (Clouvider): ping 42 ms · \u2193 9.5 · \u2191 4.2", report)
            self.assertNotIn("VLESS", report)
            self.assertNotIn("WS", report)
            self.assertNotIn("successful", report)
            self.assertNotIn("round #", report)


class TehranTimeTests(unittest.TestCase):
    def test_jalali_nowruz_and_known_date_in_tehran(self):
        # 2023-03-21 12:00 Tehran is Nowruz 1402/01/01
        import datetime as _dt
        ts = _dt.datetime(2023, 3, 21, 12, 0, tzinfo=_dt.timezone.utc).timestamp()
        self.assertEqual(tehran_time(ts), "1402/01/01 15:30 (Tehran)")
        # node sample mapped 2026-11-26 aghaz 1405/09/05
        ts2 = _dt.datetime(2026, 11, 26, 16, 31, tzinfo=_dt.timezone.utc).timestamp()
        self.assertEqual(tehran_time(ts2), "1405/09/05 20:01 (Tehran)")

    def test_empty_returns_empty(self):
        self.assertEqual(tehran_time(0), "")



if __name__ == "__main__":
    unittest.main()
