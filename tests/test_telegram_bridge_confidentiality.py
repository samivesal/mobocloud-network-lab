import json
import tempfile
import time
import unittest
from pathlib import Path

from lab import telegram_bridge as bridge
from tests.test_telegram_relay import callback, update


class ConfidentialityTests(unittest.TestCase):
    def test_legacy_wal_database_and_freelist_are_scrubbed_idempotently(self):
        import sqlite3
        url = 'https://private.example/legacy-migration-token'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'relay.sqlite'
            old = sqlite3.connect(path)
            self.addCleanup(old.close)
            old.executescript(bridge.SCHEMA)
            old.execute('pragma journal_mode=wal')
            old.execute('pragma secure_delete=off')
            for number, answered in ((1, 0), (2, 1), (3, 0)):
                old.execute("insert into commands(id,feed,operation,answered,data) values(?,1,'feed_url',?,?)",
                            (number, answered, json.dumps({'url': url})))
            old.execute('delete from commands where id=3')
            old.execute('insert into state values(?,?)', ('feeds', json.dumps([dict(id=1, name=url, url=url)])))
            old.execute('insert into outgoing(id,text) values(?,?)', ('old', url))
            old.commit()
            with bridge.database(path) as db:
                bridge.initialize(db, 'a' * 64)
                bridge.initialize(db, 'a' * 64)
            for item in Path(tmp).iterdir():
                self.assertFalse(url.encode() in item.read_bytes(), item.name)
            with bridge.database(path) as db:
                self.assertIsNone(db.execute('select data from commands where id=2').fetchone()[0])
                result = bridge.synchronize(db, dict(feeds=[], reports=[], acks=[], management_version=1), 'a' * 64)
                self.assertEqual(result['commands'][0]['data'], {'url': url})
            self.assertFalse(list(Path(tmp).glob('*.key')))

    def test_persistent_legacy_rollback_journal_is_scrubbed(self):
        import sqlite3
        url = 'https://private.example/persistent-journal-token'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'relay.sqlite'
            old = sqlite3.connect(path)
            old.executescript(bridge.SCHEMA)
            old.execute('pragma journal_mode=persist')
            old.execute("insert into commands(id,feed,operation,data) values(1,1,'feed_url',?)", (json.dumps({'url': url}),))
            old.commit()
            old.execute('update commands set answered=1 where id=1')
            old.commit()
            old.close()
            with bridge.database(path) as db:
                bridge.initialize(db, 'protected-config-secret')
            for item in Path(tmp).iterdir():
                self.assertFalse(url.encode() in item.read_bytes(), item.name)

    def test_corrupt_or_wrong_key_command_does_not_abort_sync_or_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'relay.sqlite'
            with bridge.database(path) as db:
                bridge.initialize(db, 'right-key')
                encrypted = bridge.encrypt_command(db, {'url': 'https://private.example/wrong-key-token'}, 'right-key')
                for number, value in ((1, encrypted), (2, bridge.DATA_PREFIX + 'invalid')):
                    db.execute("insert into commands(id,feed,operation,data) values(?,1,'feed_url',?)", (number, value))
                db.execute("insert into commands(id,feed,operation) values(3,1,'speed')")
            with bridge.database(path) as db:
                result = bridge.synchronize(db, dict(feeds=[dict(id=1, name='https://private.example/feed-token', url='https://private.example/feed-token')], reports=[], acks=[], management_version=1), 'wrong-key')
                self.assertEqual([c['id'] for c in result['commands']], [3])
                self.assertEqual(db.execute('select count(*) from commands where answered=1 and data is null').fetchone()[0], 2)
                self.assertNotIn('wrong-key-token', str(list(db.execute('select * from outgoing'))))
            for item in Path(tmp).iterdir():
                self.assertFalse(b'feed-token' in item.read_bytes(), item.name)

    def test_http_credential_secret_survives_process_restart_without_sidecar(self):
        import os
        import socket
        import subprocess
        import sys
        from urllib.request import Request, urlopen
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            listener.close()
            config = dict(link_id='fixture', port=port, secret='c' * 64, token='unused', chat=42)
            path = Path(tmp) / 'fixture.sqlite'
            code = ('from lab import telegram_bridge as b; import json,sys; '
                    'b.bot_loop=lambda *args: None; b.serve(json.loads(sys.argv[1]))')

            def start():
                process = subprocess.Popen([sys.executable, '-c', code, json.dumps(config)],
                                           env=dict(os.environ, STATE_DIRECTORY=tmp),
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(100):
                    try:
                        with urlopen(f'http://127.0.0.1:{port}/health', timeout=.2) as reply:
                            if json.load(reply).get('link_id') == 'fixture':
                                return process
                    except OSError:
                        pass
                    time.sleep(.02)
                process.terminate()
                process.wait(timeout=5)
                self.fail('fixture relay did not become healthy')

            def sync(acks=None):
                payload = dict(secret=config['secret'], feeds=[dict(id=1, name='نام')],
                               reports=[], acks=acks or [], management_version=1)
                request = Request(f'http://127.0.0.1:{port}/sync', json.dumps(payload).encode(),
                                  {'Content-Type': 'application/json'})
                with urlopen(request, timeout=3) as reply:
                    return json.load(reply)

            process = start()
            try:
                sync()
                with bridge.database(path) as db:
                    bridge.apply_update(db, callback(1, 42, 'manage:url:1'), 42, config['secret'])
                with bridge.database(path) as db:
                    bridge.apply_update(db, update(2, 42, 'https://private.example/process-token'), 42, config['secret'])
                self.assertEqual(sync()['commands'][0]['data'], {'url': 'https://private.example/process-token'})
            finally:
                process.terminate()
                process.wait(timeout=5)
            process = start()
            try:
                self.assertEqual(sync()['commands'][0]['data'], {'url': 'https://private.example/process-token'})
                self.assertEqual(sync([dict(id=2, text='done')])['commands'], [])
            finally:
                process.terminate()
                process.wait(timeout=5)
            self.assertFalse(list(Path(tmp).glob('*.key')))
            for item in Path(tmp).iterdir():
                self.assertFalse(b'process-token' in item.read_bytes(), item.name)

    def test_pending_payload_is_encrypted_on_disk_restart_decrypts_and_ack_erases(self):
        url = 'https://private.example/subscription/unique-confidential-token'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'relay.sqlite'
            with bridge.database(path) as db:
                bridge.initialize(db)
                bridge.set_state(db, 'feeds', [dict(id=1, name='name')])
                bridge.set_state(db, 'management', True)
                bridge.set_state(db, 'agent_seen', int(time.time()))
            with bridge.database(path) as db:
                bridge.apply_update(db, callback(1, 42, 'manage:url:1'), 42)
            with bridge.database(path) as db:
                bridge.apply_update(db, update(2, 42, url), 42)
            for item in Path(tmp).iterdir():
                self.assertNotIn(url.encode(), item.read_bytes(), item.name)
            sidecars = list(Path(tmp).glob('*.key'))
            self.assertEqual(len(sidecars), 1)
            self.assertEqual(sidecars[0].stat().st_mode & 0o777, 0o600)
            with bridge.database(path) as db:
                bridge.initialize(db)
            with bridge.database(path) as db:
                result = bridge.synchronize(db, dict(feeds=[], reports=[], acks=[], management_version=1))
                self.assertEqual(result['commands'][0]['data'], {'url': url})
            with bridge.database(path) as db:
                result = bridge.synchronize(db, dict(feeds=[], reports=[], acks=[dict(id=2, text='done')], management_version=1))
                self.assertEqual(result['commands'], [])
                self.assertIsNone(db.execute('select data from commands where id=2').fetchone()[0])
            for item in Path(tmp).iterdir():
                self.assertNotIn(url.encode(), item.read_bytes(), item.name)
