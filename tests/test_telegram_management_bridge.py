import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from lab import telegram_bridge as bridge


class ManagementBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'bridge.sqlite'
        self.number = 0
        with bridge.database(self.path) as db:
            bridge.initialize(db)
            bridge.set_state(db, 'feeds', [dict(id=1, name='اول', enabled=True, ping_hours=2, speed_hours=3, config_count=4),
                                           dict(id=2, name='دوم', enabled=False)])
            bridge.set_state(db, 'agent_seen', int(time.time()))
            bridge.set_state(db, 'management', True)
            bridge.set_state(db, 'scheduling', True)

    def send(self, text, *, callback=True, chat=42, sender=None, kind='private', number=None):
        self.number = self.number + 1 if number is None else number
        message = {'chat': {'id': chat, 'type': kind}, 'from': {'id': chat if sender is None else sender}, 'text': text}
        update = {'update_id': self.number, 'message': message}
        if callback:
            update = {'update_id': self.number, 'callback_query': {'id': str(self.number), 'data': text,
                      'from': message['from'], 'message': message}}
        with bridge.database(self.path) as db:
            bridge.apply_update(db, update, 42)
        return self.outgoing()

    def outgoing(self):
        with bridge.database(self.path) as db:
            row = db.execute('select text,markup from outgoing order by rowid desc limit 1').fetchone()
        return dict(row) if row else None

    def state(self, key, value):
        with bridge.database(self.path) as db:
            bridge.set_state(db, key, value)

    def decode_data(self, value):
        with bridge.database(self.path) as db:
            return bridge.decrypt_command(db, value)

    def commands(self):
        with bridge.database(self.path) as db:
            return [dict(row) for row in db.execute('select * from commands order by id')]

    def test_name_and_url_limits_match_panel(self):
        self.send('manage:rename:1')
        self.send('ن' * 81, callback=False)
        self.assertEqual(self.commands(), [])
        self.send('ن' * 80, callback=False)
        self.assertEqual(len(self.commands()), 1)
        self.send('manage:url:1')
        for value in ('http://private.example/token', 'https://private.example/' + 'x' * 4096):
            self.send(value, callback=False)
            self.assertEqual(len(self.commands()), 1)
        self.send('https://private.example/' + 'x' * (4096 - len('https://private.example/')), callback=False)
        self.assertEqual(len(self.commands()), 2)

    def test_ping_only_schedule_is_active_and_can_stop_all(self):
        self.state('feeds', [dict(id=1, name='پینگ', enabled=False, speed_hours=0, ping_hours=2)])
        shown = self.send('manage')
        self.assertIn('🟢', json.loads(shown['markup'])['inline_keyboard'][0][0]['text'])
        shown = self.send('manage:feed:1')
        self.assertIn('وضعیت: فعال', shown['text'])
        buttons = [b for row in json.loads(shown['markup'])['inline_keyboard'] for b in row]
        self.assertTrue(any(b['callback_data'] == 'manage:enable:1:0' and 'همه' in b['text'] for b in buttons))
        self.assertIn('فعال: 1', self.send('/status', callback=False)['text'])
        self.state('feeds', [dict(id=1, name='خاموش', enabled=True, speed_hours=0, ping_hours=0)])
        shown = self.send('manage:feed:1')
        self.assertIn('وضعیت: غیرفعال', shown['text'])
        self.assertIn('manage:enable:1:1', shown['markup'])

    def test_management_requires_fresh_capability_and_private_owner_on_every_route(self):
        routes = ['manage', 'manage:page:1', 'manage:add', 'manage:feed:1', 'manage:rename:1',
                  'manage:url:1', 'manage:enable:1:0', 'manage:delete:1',
                  'manage:confirm:1:abcdefghijklmnop']
        for route in routes:
            for identity in ({'chat': 99}, {'sender': 99}, {'kind': 'group'}):
                with self.subTest(route=route, identity=identity):
                    before = self.outgoing()
                    self.send(route, **identity)
                    self.assertEqual(self.outgoing(), before)
                    self.assertEqual(self.commands(), [])
            for guard in ('stale', 'capability'):
                with self.subTest(route=route, guard=guard):
                    self.state('agent_seen', 0 if guard == 'stale' else int(time.time()))
                    self.state('management', guard != 'capability')
                    self.send(route)
                    self.assertEqual(self.commands(), [])
                    with bridge.database(self.path) as db:
                        self.assertIsNone(bridge.get_state(db, 'management_pending', None))
        for guard in ('stale', 'capability'):
            self.state('management', True)
            self.state('agent_seen', int(time.time()))
            self.send('manage:url:1')
            self.state('agent_seen', 0 if guard == 'stale' else int(time.time()))
            self.state('management', guard != 'capability')
            self.send('https://private.example/secret-token', callback=False)
            self.assertEqual(self.commands(), [])
            with bridge.database(self.path) as db:
                self.assertIsNone(bridge.get_state(db, 'management_pending', None))

    def test_duplicate_wizard_updates_do_not_advance_twice(self):
        self.send('manage:add')
        self.send('نام تازه', callback=False)
        self.send('نام تازه', callback=False, number=self.number)
        with bridge.database(self.path) as db:
            self.assertEqual(bridge.get_state(db, 'management_pending', {})['step'], 'add_url')
        self.send('https://private.example/token', callback=False)
        self.assertEqual(len(self.commands()), 1)

    def test_management_status_is_persian_and_reports_feed_counts(self):
        shown = self.send('/status', callback=False)
        self.assertIn('متصل', shown['text'])
        self.assertIn('اشتراک‌ها: 2', shown['text'])
        self.assertIn('فعال: 1', shown['text'])
        self.assertIn('غیرفعال: 1', shown['text'])
        self.state('agent_seen', 0)
        self.assertIn('به‌روز نیست', self.send('/status', callback=False)['text'])

    def test_subscriptions_command_opens_management_and_persian_schedule_ui(self):
        shown = self.send('/subscriptions', callback=False)
        self.assertIn('manage:feed:1', shown['markup'])
        self.assertIn('اشتراک', shown['text'])
        for action in ('/start', 'menu', 'schedule:1', 'period:ping:1'):
            shown = self.send(action, callback=not action.startswith('/'))
            self.assertRegex(shown['text'], '[آ-ی]')
            buttons = json.loads(shown['markup'])['inline_keyboard']
            for row in buttons:
                for item in row:
                    self.assertNotRegex(item['text'], '[A-Za-z]')

    def test_all_outgoing_paths_redact_urls_and_long_names_cannot_smuggle_urls(self):
        self.send('manage:add')
        self.send('ن' * 61 + ' https://x.test/token', callback=False)
        self.send('https://private.example/second-token', callback=False)
        self.assertEqual(self.commands(), [])
        with bridge.database(self.path) as db:
            bridge.enqueue_message(db, 'defensive', 'خطا https://private.example/error-token',
                                   {'inline_keyboard': [[bridge.button('https://private.example/button-token', 'manage')]]})
            db.commit()
            bridge.synchronize(db, dict(feeds=[], reports=[{'id': '1', 'text': 'https://private.example/report-token'}], acks=[]))
            outgoing = str([tuple(r) for r in db.execute('select text,markup from outgoing')])
            for token in ('secret-token', 'second-token', 'error-token', 'button-token', 'report-token'):
                self.assertNotIn(token, outgoing)

    def test_legacy_selection_pages_reach_every_feed_without_url_leaks(self):
        feeds = [dict(id=i, name=f'نام {i}', enabled=True) for i in range(1, 34)]
        feeds[0]['name'] = 'https://private.example/secret-token'
        self.state('feeds', feeds)
        for action in ('test', 'ping', 'schedule'):
            reached = []
            page = 0
            while True:
                shown = self.send(action if page == 0 else f'page:{action}:{page}')
                actions = [b['callback_data'] for row in json.loads(shown['markup'])['inline_keyboard'] for b in row]
                reached.extend(int(a.split(':')[-1]) for a in actions if a.startswith(action + ':'))
                if f'page:{action}:{page + 1}' not in actions:
                    break
                page += 1
            self.assertEqual(reached, list(range(1, 34)))
        self.send('schedule:1')
        with bridge.database(self.path) as db:
            self.assertNotIn('secret-token', str([tuple(r) for r in db.execute('select text,markup from outgoing')]))

    def delete_confirmation(self, fid=1):
        shown = self.send(f'manage:delete:{fid}')
        actions = [b['callback_data'] for row in json.loads(shown['markup'])['inline_keyboard'] for b in row]
        return next(a for a in actions if a.startswith('manage:confirm:'))

    def test_delete_requires_one_time_confirmation_bound_to_feed_and_chat(self):
        confirm = self.delete_confirmation()
        self.assertEqual(self.commands(), [])
        self.send(confirm.replace(':1:', ':2:', 1))
        self.assertEqual(self.commands(), [])
        confirm = self.delete_confirmation()
        self.send(confirm, chat=99)
        self.assertEqual(self.commands(), [])
        self.send(confirm)
        self.send(confirm)
        self.send(confirm, number=self.number)
        commands = self.commands()
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0]['operation'], 'feed_delete')
        self.assertEqual(commands[0]['feed'], 1)
        self.assertIsNone(commands[0]['data'])
        confirm = self.delete_confirmation(2)
        self.send('/cancel', callback=False)
        self.send(confirm)
        self.assertEqual(len(self.commands()), 1)
        confirm = self.delete_confirmation(2)
        with patch('lab.telegram_bridge.time.time', return_value=time.time() + 301):
            self.state('agent_seen', int(time.time()))
            self.send(confirm)
        self.assertEqual(len(self.commands()), 1)
        confirm = self.delete_confirmation(2)
        self.state('management_pending', dict(step='delete', feed=2, chat=99, token=confirm.rsplit(':', 1)[-1], expires=time.time() + 100))
        self.send(confirm)
        self.assertEqual(len(self.commands()), 1)
        confirm = self.delete_confirmation(2)
        self.state('feeds', [])
        self.send(confirm)
        self.assertEqual(len(self.commands()), 1)

    def test_cancel_and_expiring_chat_bound_wizards(self):
        for cancel in ('/cancel', 'manage:cancel', 'menu'):
            with self.subTest(cancel=cancel):
                self.send('manage:add')
                self.send(cancel, callback=cancel != '/cancel')
                self.send('نام نباید ثبت شود', callback=False)
                with bridge.database(self.path) as db:
                    self.assertIsNone(bridge.get_state(db, 'management_pending', None))
        self.send('manage:rename:1')
        with patch('lab.telegram_bridge.time.time', return_value=time.time() + 301):
            self.state('agent_seen', int(time.time()))
            self.send('نام منقضی', callback=False)
        self.assertEqual(self.commands(), [])
        with bridge.database(self.path) as db:
            self.assertIsNone(bridge.get_state(db, 'management_pending', None))
        self.state('management_pending', {'step': 'rename', 'feed': 1, 'chat': 99, 'expires': time.time() + 100})
        self.send('نام چت دیگر', callback=False)
        self.assertEqual(self.commands(), [])
        self.send('manage:url:1')
        self.state('feeds', [])
        self.send('https://private.example/secret-token', callback=False)
        self.assertEqual(self.commands(), [])

    def test_rename_url_and_enable_disabled_feeds(self):
        self.send('manage:rename:2')
        self.send('نام جدید', callback=False)
        self.send('manage:url:2')
        self.send('not-a-url secret-token', callback=False)
        self.assertEqual(len(self.commands()), 1)
        self.send('https://private.example/secret-token', callback=False)
        self.send('manage:enable:2:1')
        self.send('manage:enable:1:0')
        commands = self.commands()
        self.assertEqual([c['operation'] for c in commands], ['feed_rename', 'feed_url', 'feed_enable', 'feed_enable'])
        self.assertEqual([self.decode_data(c['data']) for c in commands],
                         [{'name': 'نام جدید'}, {'url': 'https://private.example/secret-token'}, {'enabled': True}, {'enabled': False}])
        with bridge.database(self.path) as db:
            self.assertIsNone(bridge.get_state(db, 'management_pending', None))
            self.assertNotIn('secret-token', str([tuple(r) for r in db.execute('select text,markup from outgoing')]))

    def test_add_wizard_enqueues_private_payload_once_and_clears_pending(self):
        secret = 'https://private.example/subscription/secret-token'
        prompt = self.send('manage:add')
        self.assertIn('نام', prompt['text'])
        prompt = self.send('اشتراک تازه', callback=False)
        self.assertIn('نشانی', prompt['text'])
        self.send(secret, callback=False)
        self.send(secret, callback=False, number=self.number)
        commands = self.commands()
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0]['operation'], 'feed_add')
        self.assertEqual(commands[0]['feed'], 0)
        self.assertEqual(self.decode_data(commands[0]['data']), {'name': 'اشتراک تازه', 'url': secret})
        with bridge.database(self.path) as db:
            self.assertIsNone(bridge.get_state(db, 'management_pending', None))
            self.assertNotIn('secret-token', str([tuple(r) for r in db.execute('select text,markup from outgoing')]))
            self.assertNotIn('secret-token', str([tuple(r) for r in db.execute('select * from state')]))

    def test_persian_management_pages_and_feed_details(self):
        feeds = [dict(id=i, name=f'اشتراک {i}', enabled=i != 2, ping_hours=0 if i == 2 else 2, speed_hours=0 if i == 2 else 3, config_count=4)
                 for i in range(1, 46)]
        feeds[0]['name'] = 'https://secret.example/private-token'
        self.state('feeds', feeds)
        main = self.send('/start', callback=False)
        self.assertIn('manage', main['markup'])
        reached = []
        page = 0
        while True:
            shown = self.send('manage' if page == 0 else f'manage:page:{page}')
            self.assertIn('اشتراک', shown['text'])
            markup = json.loads(shown['markup'])['inline_keyboard']
            actions = [b['callback_data'] for row in markup for b in row]
            reached.extend(int(a.split(':')[-1]) for a in actions if a.startswith('manage:feed:'))
            if f'manage:page:{page + 1}' not in actions:
                break
            page += 1
        self.assertEqual(reached, list(range(1, 46)))
        detail = self.send('manage:feed:2')
        self.assertIn('غیرفعال', detail['text'])
        self.assertIn('4', detail['text'])
        self.assertIn('2', detail['text'])
        for action in ('test:2', 'ping:2', 'schedule:2', 'manage:rename:2', 'manage:url:2',
                       'manage:enable:2:1', 'manage:delete:2'):
            self.assertIn(action, detail['markup'])
        with bridge.database(self.path) as db:
            self.assertNotIn('private-token', str([tuple(r) for r in db.execute('select text,markup from outgoing')]))

    def test_migration_and_capability_gated_wire_shape(self):
        with bridge.database(self.path) as db:
            db.execute('drop table commands')
            db.execute("create table commands(id integer primary key,feed integer not null,answered integer not null default 0)")
            bridge.initialize(db)
            db.execute("insert into commands(id,feed,operation,data) values(1,0,'feed_add',?)", (json.dumps({'name': 'نام', 'url': 'https://secret.example/token'}),))
            db.execute("insert into commands(id,feed,operation) values(2,1,'speed'),(3,1,'ping'),(4,1,'feed_delete')")
            db.commit()
            bridge.initialize(db)  # Real legacy plaintext migration before serving.
            old = bridge.synchronize(db, dict(feeds=[], reports=[], acks=[], schedule_version=1))
            self.assertEqual([c['id'] for c in old['commands']], [2, 3])
            self.assertTrue(all('data' not in c for c in old['commands']))
            db.commit()
            new = bridge.synchronize(db, dict(feeds=[], reports=[], acks=[], management_version=1))
            self.assertEqual([c['id'] for c in new['commands']], [1, 2, 4])
            self.assertEqual(new['commands'][0]['data'], {'name': 'نام', 'url': 'https://secret.example/token'})
            self.assertEqual(new['commands'][2]['data'], {})
            self.assertNotIn('data', new['commands'][1])
            self.assertTrue(bridge.get_state(db, 'management', False))
