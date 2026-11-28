"""Promotion safety tests: no systemd, root writes, or live signals."""
import importlib.util
import contextlib
from pathlib import Path
import sqlite3
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'deployment/promote-copy.py'


@contextlib.contextmanager
def database(path):
    with contextlib.closing(sqlite3.connect(path)) as conn:
        with conn:
            yield conn


def load():
    spec = importlib.util.spec_from_file_location('promote_copy', SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SnapshotTests(unittest.TestCase):
    def test_sqlite_backup_includes_committed_wal_without_modifying_source(self):
        self.assertTrue(SCRIPT.exists(), 'transactional promotion script is missing')
        m = load()
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'live.sqlite', Path(tmp)/'snapshot.sqlite'
            with database(src) as db:
                db.execute('pragma journal_mode=wal')
                db.execute('create table settings(secret blob)')
                db.execute('insert into settings values (?)', (b'encrypted-fixture',))
                db.commit()
                m.sqlite_snapshot(src, dst)
                with database(dst) as backup:
                    self.assertEqual(backup.execute('select secret from settings').fetchone()[0], b'encrypted-fixture')
                self.assertEqual(db.execute('select count(*) from settings').fetchone()[0], 1)


    def test_actual_unprivileged_backup_helper_streams_valid_sqlite_with_wal(self):
        m = load()
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'live.sqlite', Path(tmp)/'stream.sqlite'
            with database(src) as db:
                db.execute('pragma journal_mode=wal')
                db.execute('create table fixture(value)')
                db.execute("insert into fixture values ('committed-wal')")
                db.commit()
                with dst.open('xb') as out:
                    subprocess.run(['/usr/bin/python3', '-c', m.SQLITE_BACKUP_HELPER, str(src)], stdout=out, check=True)
                with database(dst) as snapshot:
                    self.assertEqual(snapshot.execute('pragma integrity_check').fetchone()[0], 'ok')
                    self.assertEqual(snapshot.execute('select value from fixture').fetchone()[0], 'committed-wal')

    def test_root_snapshot_drops_to_database_owner_before_opening_copy(self):
        m = load()
        self.assertTrue(hasattr(m, 'SQLITE_BACKUP_HELPER'), 'root-safe SQLite reader missing')
        from unittest.mock import patch
        import os
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'live.sqlite', Path(tmp)/'snapshot.sqlite'
            with database(src) as db:
                db.execute('create table fixture(value)')
                db.commit()
                payload = db.serialize()
            def child(args, **kwargs):
                self.assertEqual(kwargs['user'], os.getuid())
                self.assertEqual(kwargs['group'], src.stat().st_gid)
                self.assertEqual(kwargs['extra_groups'], [])
                kwargs['stdout'].write(payload)
                return type('Result', (), {'returncode': 0})()
            with patch.object(m.os, 'geteuid', return_value=0), patch.object(m.subprocess, 'run', side_effect=child) as run:
                m.sqlite_snapshot(src, dst)
                run.assert_called_once()
            self.assertTrue(dst.exists())


class IdentitySafetyTests(unittest.TestCase):
    def test_rotation_preserves_fernet_key_and_replaces_weak_password(self):
        m = load()
        self.assertTrue(hasattr(m, 'rotated_identity'), 'password rotation missing')
        import base64
        import hashlib
        key = base64.urlsafe_b64encode(bytes(range(32))).decode()
        before = {'key': key, 'salt': 'old', 'password': 'weak', 'other': 'preserve'}
        after, password = m.rotated_identity(before)
        self.assertEqual(after['key'], key)
        self.assertEqual(before['password'], 'weak')
        self.assertEqual(after['other'], 'preserve')
        self.assertGreaterEqual(len(password), 20)
        self.assertEqual(after['password'], hashlib.scrypt(password.encode(), salt=bytes.fromhex(after['salt']), n=16384, r=8, p=1).hex())

    def test_symlink_and_outside_paths_rejected(self):
        m = load()
        self.assertTrue(hasattr(m, 'trusted_path'), 'path validation missing')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'real').mkdir(mode=0o700)
            (root/'link').symlink_to(root/'real', target_is_directory=True)
            self.assertEqual(m.trusted_path(root/'real', root), root/'real')
            with self.assertRaises(ValueError):
                m.trusted_path(root/'link', root)
            with self.assertRaises(ValueError):
                m.trusted_path(root.parent, root)
            log = root/'real/serve.log'
            log.write_text('existing user log')
            log.chmod(0o664)
            self.assertEqual(m.trusted_path(log, root, writable_log=True), log)
            log.chmod(0o666)
            with self.assertRaises(ValueError):
                m.trusted_path(log, root, writable_log=True)

    def test_process_validation_requires_exact_uid_cwd_argv_and_data_environment(self):
        m = load()
        self.assertTrue(hasattr(m, 'validate_process'), 'safe process validation missing')
        from unittest.mock import patch
        info = {'uid': 1000, 'cwd': '/trusted/copy', 'argv': ['/opt/mobohub-lab/current/.venv/bin/python', '-m', 'lab.main', 'serve'], 'start': '123', 'env': {'LAB_DATA': '/trusted/copy/var/data', 'LAB_KEY_DIR': '/trusted/copy/var/keys', 'LAB_PORT': '18765'}}
        m.validate_process(info, Path('/trusted/copy'), 1000)
        import copy
        for field, value in [('uid', 0), ('cwd', '/other'), ('argv', ['python', '-m', 'lab.main', 'serve']), ('env', {'LAB_PORT': '8765'})]:
            bad = copy.deepcopy(info)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                m.validate_process(bad, Path('/trusted/copy'), 1000)
        with patch.object(m.select, 'select', return_value=([], [], [])), patch.object(m.os, 'pidfd_open', return_value=77), patch.object(m.os, 'close'), patch.object(m, 'process_info', side_effect=[info, dict(info, start='999')]), patch.object(m.signal, 'pidfd_send_signal') as send:
            handle = m.CopyProcess(42, Path('/trusted/copy'), 1000)
            with self.assertRaises(ValueError):
                handle.stop()
            send.assert_not_called()


class TransactionTests(unittest.TestCase):
    def fixture(self, m, tmp):
        import os
        from unittest.mock import Mock, patch
        for name in ['chown', 'fchown']:
            mocker = patch.object(m.os, name)
            mocker.start()
            self.addCleanup(mocker.stop)
        root = Path(tmp)
        paths = m.Paths(root/'opt', root/'etc', root/'data', root/'unit', root/'cli', root/'alias')
        for path in [paths.base, paths.conf, paths.state]:
            path.mkdir(mode=0o700)
        (paths.base/'releases').mkdir(mode=0o700)
        old = paths.base/'releases'/'old'
        old.mkdir(mode=0o700)
        (old/'original').write_text('old-code')
        paths.current.symlink_to(old)
        (paths.conf/'settings').write_text('OLD=main\n')
        (paths.conf/'keys').mkdir()
        (paths.conf/'keys'/'identity.json').write_text('{"key":"old-main"}')
        with database(paths.state/'lab.sqlite') as db:
            db.execute('create table fixture(value)')
            db.execute("insert into fixture values ('old-main')")
        paths.unit.write_text('old-unit')
        paths.cli.write_text('old-cli')
        paths.alias.symlink_to('cli')
        copy = root/'copy'
        (copy/'var/data').mkdir(parents=True)
        (copy/'var/keys').mkdir()
        (copy/'settings').write_text('LAB_PORT=18765\nLAB_TELEGRAM=1\nLAB_DATA=/bad\n')
        from cryptography.fernet import Fernet
        key = Fernet.generate_key()
        identity = {'key': key.decode(), 'salt': 'old', 'password': 'weak'}
        import json
        (copy/'var/keys/identity.json').write_text(json.dumps(identity))
        with database(copy/'var/data/lab.sqlite') as db:
            db.execute('create table fixture(value)')
            db.execute('insert into fixture values (?)', (Fernet(key).encrypt(b'connected-secret'),))
        source = root/'source'
        (source/'deployment').mkdir(parents=True)
        (source/'deployment/mobohub-lab.service').write_text('new-unit')
        (source/'deployment/mobohub').write_text('new-cli')
        credentials = root/'credentials'
        account = type('Account', (), {'pw_uid': os.getuid(), 'pw_gid': os.getgid(), 'pw_name': 'sami'})()
        handle = Mock()
        handle.stopped = False
        handle.info = {'argv': ['python', '-m', 'lab.main', 'serve'], 'env': {}}
        handle.stop.side_effect = lambda: setattr(handle, 'stopped', True)
        events = []
        class Fake(m.Promotion):
            def command(self, args, **kwargs):
                events.append(tuple(args))
                return type('Result', (), {'returncode': 0})()
            def prepare_release(self):
                self.release.mkdir(mode=0o755)
                (self.release/'new-code').write_text('new')
                import shutil
                shutil.copytree(self.source/'deployment', self.release/'deployment')
                events.append(('prepare',))
            def verify(self):
                events.append(('verify',))
                if getattr(self, 'fail_health', False):
                    raise RuntimeError('fixture unhealthy')
            def restart_copy(self):
                events.append(('restart-copy',))
        tx = Fake(source, copy, handle, credentials, paths=paths, account=account, service_ids=(os.getuid(), os.getgid()))
        return tx, events, key

    def test_sigterm_timeout_requires_recovery_until_original_copy_exits(self):
        m = load()
        from unittest.mock import patch
        import json
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            tx.handle.pid = 42
            tx.handle.info.update(uid=tx.account.pw_uid, start='original-start', cwd=str(tx.copy))
            tx.manifest['copy_pid'] = 42
            def timeout():
                tx.handle.term_sent = True
                tx.handle.stopped = False
                raise TimeoutError('fixture still shutting down')
            tx.handle.stop.side_effect = timeout
            with patch.object(m, 'process_info', return_value=tx.handle.info), self.assertRaises((TimeoutError, RuntimeError)):
                tx.apply()
            persisted = json.loads((tx.directory/'manifest.json').read_text())
            self.assertEqual(persisted['status'], 'recovery-required')
            self.assertIs(persisted['term_sent'], True)
            self.assertNotIn(('restart-copy',), events)
            self.assertFalse(any(event[:2] == ('systemctl', 'stop') for event in events))
            with patch.object(m, 'process_info', side_effect=FileNotFoundError):
                tx.rollback()
            self.assertEqual(events.count(('restart-copy',)), 1)
            self.assertEqual(tx.manifest['status'], 'rolled-back')

    def test_retry_after_terminal_journal_failure_reuses_durable_restarted_copy(self):
        m = load()
        from unittest.mock import patch, Mock
        import json, io
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            (tx.copy/'serve.log').write_text('fixture log\n')
            tx.directory.mkdir(parents=True)
            tx.handle.info.update(uid=tx.account.pw_uid, cwd=str(tx.copy), start='old-start')
            m.atomic_write(tx.directory/'restart.json', json.dumps(tx.handle.info))
            tx.manifest['copy_stopped'] = True
            tx.restart_copy = m.Promotion.restart_copy.__get__(tx)
            info = dict(tx.handle.info, start='restarted-start')
            child = Mock(pid=777)
            child.poll.return_value = None
            class Response(io.BytesIO):
                status = 200
            opener = Mock()
            opener.open.side_effect = lambda *a, **k: Response(b'{"worker_alive":true}')
            original_save = tx.save
            failed = False
            def save(status=None):
                nonlocal failed
                if status == 'rolled-back' and not failed:
                    failed = True
                    raise OSError('fixture terminal journal failure')
                return original_save(status)
            with patch.object(tx, 'save', side_effect=save), patch.object(m.subprocess, 'Popen', return_value=child) as spawn, patch.object(m, 'process_info', return_value=info), patch.object(m.urllib.request, 'build_opener', return_value=opener):
                with self.assertRaises(OSError):
                    tx.rollback()
                on_disk = json.loads((tx.directory/'manifest.json').read_text())
                self.assertIn('restarted_copy', on_disk)
                self.assertEqual(on_disk['restarted_copy']['pid'], 777)
                self.assertEqual(on_disk['restarted_copy']['identity']['start'], 'restarted-start')
                tx.manifest = on_disk  # Simulate a new recovery invocation reading only durable state.
                tx.rollback()
                self.assertEqual(spawn.call_count, 1)
            self.assertEqual(tx.manifest['status'], 'rolled-back')

    def test_explicit_recovery_restores_successful_transaction_and_is_idempotent(self):
        m = load()
        from unittest.mock import patch
        import os
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            tx.apply()
            for tree in [tx.source, tx.copy]:
                for path in [tree, *tree.rglob('*')]:
                    path.chmod(path.stat().st_mode & ~0o022)
            original_stat = m.os.stat
            def root_journal_stat(path, *args, **kwargs):
                result = original_stat(path, *args, **kwargs)
                if Path(path) == tx.directory:
                    values = list(result)
                    values[4] = 0
                    return os.stat_result(values)
                return result
            with patch.object(m, 'WORKSPACE', Path(tmp)), patch.object(m, 'Paths', return_value=tx.paths), patch.object(m, 'Promotion', return_value=tx), patch.object(m.os, 'stat', side_effect=root_journal_stat), patch.object(m, 'validate_process'), patch.object(m.pwd, 'getpwnam', return_value=tx.account):
                m.recover(tx.directory)
                count = events.count(('restart-copy',))
                m.recover(tx.directory)
            self.assertEqual(events.count(('restart-copy',)), count)
            self.assertEqual(count, 1)
            self.assertFalse(tx.marker.exists())
            self.assertEqual(tx.paths.current.resolve().name, 'old')
            self.assertEqual(tx.manifest['status'], 'rolled-back')

    def test_prepare_failure_does_not_stop_services_or_copy(self):
        m = load()
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            with patch.object(tx, 'prepare_release', side_effect=RuntimeError('fixture dependency install failed')):
                with self.assertRaises(RuntimeError):
                    tx.apply()
            tx.handle.stop.assert_not_called()
            self.assertFalse(any('systemctl' in event for event in events))
            self.assertEqual(tx.paths.current.resolve().name, 'old')
            self.assertEqual(tx.manifest['status'], 'rolled-back')

    def test_failed_promotion_preserves_inactive_disabled_main_state(self):
        m = load()
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            original = tx.command
            def command(args, **kwargs):
                result = original(args, **kwargs)
                if args[1] in {'is-active', 'is-enabled'}:
                    result.returncode = 3
                return result
            tx.command = command
            tx.fail_health = True
            with self.assertRaises(RuntimeError):
                tx.apply()
            self.assertIn(('systemctl', 'disable', 'mobohub-lab.service'), events)
            last_stop = len(events) - 1 - events[::-1].index(('systemctl', 'stop', 'mobohub-lab.service'))
            self.assertNotIn(('systemctl', 'start', 'mobohub-lab.service'), events[last_stop:])
            self.assertIn(('restart-copy',), events)

    def test_transaction_failure_restores_old_release_database_settings_unit_and_copy(self):
        m = load()
        self.assertTrue(hasattr(m, 'Promotion'), 'transaction/rollback missing')
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            tx.fail_health = True
            with self.assertRaises(RuntimeError):
                tx.apply()
            self.assertEqual(tx.paths.current.resolve().name, 'old')
            self.assertEqual((tx.paths.conf/'settings').read_text(), 'OLD=main\n')
            self.assertEqual(tx.paths.unit.read_text(), 'old-unit')
            self.assertEqual(tx.paths.cli.read_text(), 'old-cli')
            with database(tx.paths.state/'lab.sqlite') as db:
                self.assertEqual(db.execute('select value from fixture').fetchone()[0], 'old-main')
            self.assertIn(('restart-copy',), events)
            self.assertFalse(tx.credentials.exists())
            self.assertEqual(tx.manifest['status'], 'rolled-back')

    def test_success_uses_connected_ciphertext_and_key_and_blocks_repeat(self):
        m = load()
        self.assertTrue(hasattr(m, 'Promotion'), 'transaction/rollback missing')
        from cryptography.fernet import Fernet
        import json, stat
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            tx.apply()
            identity = json.loads((tx.paths.conf/'keys/identity.json').read_text())
            self.assertEqual(identity['key'].encode(), key)
            with database(tx.paths.state/'lab.sqlite') as db:
                self.assertEqual(Fernet(key).decrypt(db.execute('select value from fixture').fetchone()[0]), b'connected-secret')
            settings = (tx.paths.conf/'settings').read_text()
            self.assertIn('LAB_PORT="8765"', settings)
            self.assertIn('LAB_TELEGRAM=1', settings)
            self.assertNotIn('LAB_DATA=', settings)
            self.assertEqual(stat.S_IMODE(tx.credentials.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((tx.paths.conf/'keys/identity.json').stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(tx.paths.state.stat().st_mode), 0o700)
            self.assertEqual(tx.manifest['status'], 'success')
            self.assertTrue(tx.marker.exists())
            with self.assertRaises(ValueError):
                tx.apply()
            stop = events.index(('systemctl', 'stop', 'mobohub-lab.service'))
            self.assertLess(events.index(('prepare',)), stop)
            self.assertIn(('systemctl', 'enable', 'mobohub-lab.service'), events)
            self.assertNotIn(('restart-copy',), events)
            self.assertEqual((tx.copy/'var/keys/identity.json').stat().st_uid, tx.account.pw_uid)


class GatewayPromotionTests(unittest.TestCase):
    fixture = TransactionTests.fixture

    def enable_gateway_fixture(self, tx):
        root = tx.copy.parent
        tx.gateway_key = root/'gateway-key'
        tx.gateway_key.write_text('fixture-private-key-not-real\n')
        tx.gateway_key.chmod(0o600)
        tx.gateway_known_hosts = root/'gateway-known-hosts'
        tx.gateway_known_hosts.write_text('206.245.166.242 ssh-ed25519 Zml4dHVyZQ==\n')
        tx.gateway_known_hosts.chmod(0o600)

    def test_gateway_flags_are_paired_and_fixed_host_inputs_are_validated(self):
        m = load()
        from unittest.mock import patch
        import io
        import os
        import pwd
        account = pwd.getpwuid(os.getuid())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            m.main(['--source', '/unused', '--copy', '/unused-copy', '--pid', '42', '--gateway-key', '/unused-key'])
        self.assertEqual(error.exception.code, 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, pins = root/'key', root/'known_hosts'
            key.write_text('fixture-not-a-real-key')
            key.chmod(0o600)
            pins.write_text('206.245.166.242 ssh-ed25519 Zml4dHVyZQ==\n')
            pins.chmod(0o600)
            with patch.object(m, 'WORKSPACE', root), patch.object(m.subprocess, 'run') as run, patch.object(m.pwd, 'getpwnam', return_value=account):
                m.validate_gateway_inputs(key, pins, root/'source', root/'copy')
                run.assert_called_once()
                pins.write_text('* ssh-ed25519 Zml4dHVyZQ==\n')
                with self.assertRaises(ValueError):
                    m.validate_gateway_inputs(key, pins, root/'source', root/'copy')
                pins.write_text('206.245.166.242 ssh-ed25519 Zml4dHVyZQ==\n')
                key.chmod(0o644)
                with self.assertRaises(ValueError):
                    m.validate_gateway_inputs(key, pins, root/'source', root/'copy')

    def test_gateway_is_not_started_when_rotated_login_verification_fails(self):
        m = load()
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            self.enable_gateway_fixture(tx)
            tx.fail_health = True
            with self.assertRaises(RuntimeError):
                tx.apply()
            self.assertNotIn(('systemctl', 'start', 'mobocloud-panel-connector.service'), events)
            self.assertFalse(tx.paths.connector.exists())
            self.assertFalse((tx.paths.conf/'public-gateway').exists())

    def test_gateway_activates_only_after_verified_rotated_login(self):
        m = load()
        self.assertTrue(hasattr(m.Promotion, 'install_gateway'), 'optional persistent connector missing')
        import json, stat
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            self.enable_gateway_fixture(tx)
            tx.apply()
            connector = 'mobocloud-panel-connector.service'
            self.assertLess(events.index(('verify',)), events.index(('systemctl', 'start', connector)))
            unit = tx.paths.connector.read_text()
            for required in ['User=mobohub-lab', 'Requires=mobohub-lab.service', 'PartOf=mobohub-lab.service', 'Restart=always', 'RestartSec=8', '-R127.0.0.1:18876:127.0.0.1:8765', 'mobocloud-panel-tunnel@206.245.166.242', 'StrictHostKeyChecking=yes', 'IdentitiesOnly=yes', '-F/dev/null']:
                self.assertIn(required, unit)
            installed = tx.paths.conf/'public-gateway/id_ed25519'
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o640)
            self.assertEqual(installed.read_text(), tx.gateway_key.read_text())
            status = json.loads((tx.paths.conf/'remote-status.json').read_text())
            self.assertEqual(status['mode'], 'SECURE_REMOTE')
            self.assertEqual(status['remote_url'], 'https://206.245.166.242:8443')
            self.assertIs(status['external_verified'], False)
            self.assertNotIn('fixture-private-key', json.dumps(tx.manifest))

    def test_post_connector_failure_restores_prior_connector_unit_config_and_state(self):
        m = load()
        self.assertTrue(hasattr(m.Promotion, 'install_gateway'), 'optional persistent connector missing')
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            tx, events, key = self.fixture(m, tmp)
            self.enable_gateway_fixture(tx)
            tx.paths.connector.write_text('previous connector unit')
            (tx.paths.conf/'public-gateway').mkdir()
            (tx.paths.conf/'public-gateway/id_ed25519').write_text('previous private key')
            (tx.paths.conf/'remote-status.json').write_text('{"mode":"LOCAL"}')
            with patch.object(tx, 'write_credentials', side_effect=RuntimeError('fixture credential failure')):
                with self.assertRaises(RuntimeError):
                    tx.apply()
            self.assertEqual(tx.paths.connector.read_text(), 'previous connector unit')
            self.assertEqual((tx.paths.conf/'public-gateway/id_ed25519').read_text(), 'previous private key')
            self.assertEqual((tx.paths.conf/'remote-status.json').read_text(), '{"mode":"LOCAL"}')
            connector = 'mobocloud-panel-connector.service'
            self.assertIn(('systemctl', 'disable', connector), events)
            self.assertEqual(events[-1], ('restart-copy',))
            self.assertGreaterEqual(events.count(('systemctl', 'start', connector)), 2)


class DurabilityTests(unittest.TestCase):
    def test_backup_tree_is_fsynced_before_journal_marks_backup_ready(self):
        m = load()
        self.assertTrue(hasattr(m, 'sync_tree'), 'durable backup flush missing')
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'payload').write_text('snapshot')
            with patch.object(m.os, 'fsync') as sync:
                m.sync_tree(root)
                self.assertGreaterEqual(sync.call_count, 2)


class CliTests(unittest.TestCase):
    def test_default_is_read_only_plan_and_requires_explicit_apply(self):
        m = load()
        self.assertTrue(hasattr(m, 'main'), 'dry-run CLI missing')
        from unittest.mock import patch, Mock
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = ['--source', str(root/'source'), '--copy', str(root/'copy'), '--pid', '42']
            handle = Mock()
            with patch.object(m, 'preflight', return_value=handle), patch.object(m.Promotion, 'apply') as apply:
                self.assertEqual(m.main(args), 0)
                apply.assert_not_called()
                handle.close.assert_called_once()

    def test_health_verification_requires_http_200_worker_and_real_password_login(self):
        m = load()
        self.assertTrue(hasattr(m, 'main'), 'health/login contract pending CLI')
        import io, json
        from unittest.mock import patch, Mock
        class Response(io.BytesIO):
            status = 200
            headers = {'Set-Cookie': 'lab_session=fixture; HttpOnly'}
        opener = Mock()
        opener.open.side_effect = [Response(b'{"worker_alive":true}'), Response(b'{"ok":true}')]
        tx = object.__new__(m.Promotion)
        tx.password = 'private-fixture-password'
        tx.command = Mock(return_value=type('Result', (), {'returncode': 0})())
        with patch.object(m.urllib.request, 'build_opener', return_value=opener):
            tx.verify()
        req = opener.open.call_args_list[1].args[0]
        self.assertEqual(req.full_url, 'http://127.0.0.1:8765/api/v1/login')
        self.assertEqual(json.loads(req.data), {'password': tx.password})
        self.assertEqual(req.get_header('X-lab-request'), '1')
        opener.open.side_effect = [Response(b'{"worker_alive":true}'), Response(b'{"ok":false}')]
        with patch.object(m.urllib.request, 'build_opener', return_value=opener), self.assertRaises(RuntimeError):
            tx.verify()


if __name__ == '__main__':
    unittest.main()
