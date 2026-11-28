"""Deterministic cancellation/auth races using real shared state, no listeners."""
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab import public_ip, remote_access as remote


class PublicActivationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.configdir = base
        (base / 'keys').mkdir()
        self.identity = base / 'keys/identity.json'
        self.identity.write_text(json.dumps({'salt': '01' * 16, 'password': '02' * 64}))
        self.stack.enter_context(patch.object(remote, 'CONFIG', base))
        self.stack.enter_context(patch.object(remote, 'ROOT', base / 'remote'))
        self.stack.enter_context(patch.object(remote, 'STATUS', base / 'remote-status.json'))
        self.stack.enter_context(patch.object(public_ip, 'STATE', base / 'public-ip.json'))
        self.stack.enter_context(patch.object(remote, 'systemctl'))
        self.stack.enter_context(patch.object(remote.os, 'fchown'))

    def config(self):
        config = public_ip.configuration('8.8.8.8', '192.168.1.2', 8443, 443, 8765, 'fixture@example.com')
        with remote.locked():
            stamp = remote.administrator_stamp()
            config.update(activation_generation=remote.begin_public_activation(stamp), administrator_stamp=stamp)
        public_ip.save_state(config, remote)
        return config

    def test_generic_disable_revokes_generation_before_attempting_service_stop(self):
        config = self.config()
        with remote.locked():
            remote.check_public_activation(config)
            remote.systemctl.side_effect = remote.RemoteError('stop failed')
            with self.assertRaisesRegex(remote.RemoteError, 'stop failed'):
                remote.disable('SSH_ONLY')
            self.assertFalse(remote.public_activation_current(config))
            with self.assertRaisesRegex(remote.RemoteError, 'cancelled'):
                remote.check_public_activation(config)
        state = json.loads((remote.ROOT / 'public-activation.json').read_text())
        self.assertFalse(state['enabled'])
        self.assertNotEqual(state['generation'], config['activation_generation'])
        self.assertEqual((remote.ROOT / 'public-activation.json').stat().st_mode & 0o777, 0o600)

    def test_generic_gateway_disable_stops_only_scoped_connector_and_revokes_direct_grant(self):
        for marker in ({'proxy': 'gateway_https'}, {'certificate_mode': 'gateway'},
                       {'proxy': 'public-gateway', 'connector': 'mobocloud-panel-connector.service'}):
            with self.subTest(marker=marker):
                config = self.config()
                remote.publish_status(dict(mode='SECURE_REMOTE', remote_url='https://8.8.8.8:8443', **marker))
                remote.systemctl.reset_mock()
                with remote.locked():
                    remote.disable('LOCAL')
                    self.assertFalse(remote.public_activation_current(config))
                remote.systemctl.assert_called_once_with('disable', 'mobocloud-panel-connector.service', '--now')
                self.assertEqual(remote.status()['mode'], 'LOCAL')
                self.assertNotIn('remote_url', remote.status())

    def test_gateway_status_blocks_both_public_and_generic_direct_renewal(self):
        config = self.config()
        remote.publish_status(dict(mode='SECURE_REMOTE', proxy='public-gateway',
                                   connector='mobocloud-panel-connector.service', remote_url='https://8.8.8.8:8443'))
        with patch.object(public_ip, 'issue') as issue, patch.object(public_ip, 'deploy') as deploy, \
                patch.object(remote, 'check_port'):
            public_ip.renew(config, remote)
        issue.assert_not_called()
        deploy.assert_not_called()
        with patch.object(remote, 'read_release', return_value=(Path('/fixture'), dict(config, certificate_mode='acme'))), \
                patch.object(remote, 'acme') as acme, patch.object(remote, 'activate') as activate:
            with remote.locked():
                remote.renew()
        acme.assert_not_called()
        activate.assert_not_called()
        self.assertEqual(remote.status()['proxy'], 'public-gateway')

    def test_expired_failure_is_recoverable_but_explicit_disable_is_not(self):
        config = self.config()
        remote.publish_status(dict(mode='LOCAL', proxy='off', remote_url='https://8.8.8.8', diagnostic='expired'))
        with patch.object(public_ip, 'issue') as issue, patch.object(public_ip, 'deploy') as deploy, \
                patch.object(remote, 'check_port'):
            public_ip.renew(config, remote)
            issue.assert_called_once_with(config, renew=True)
            deploy.assert_called_once_with(config, remote)
            with remote.locked():
                remote.disable('LOCAL')
            issue.reset_mock()
            deploy.reset_mock()
            public_ip.renew(config, remote)
            issue.assert_not_called()
            deploy.assert_not_called()

    def test_verify_administrator_returns_identity_bound_strong_auth_stamp_not_password(self):
        from lab.main import digest
        password = 'fixture-Strong-Password-123'
        salt = bytes.fromhex('01' * 16)
        identity = dict(salt=salt.hex(), password=digest(password, salt).hex())
        self.identity.write_text(json.dumps(identity))
        with remote.locked(), patch('getpass.getpass', return_value=password):
            stamp = remote.verify_administrator()
            self.assertEqual(stamp, remote.administrator_stamp())
            generation = remote.begin_public_activation(stamp)
        serialized = (remote.ROOT / 'public-activation.json').read_text()
        self.assertNotIn(password, serialized)
        self.assertNotIn(identity['password'], serialized)
        self.assertNotIn(identity['salt'], serialized)
        self.assertTrue(generation)

    def test_public_proxy_startup_guard_rejects_revoked_or_changed_auth(self):
        config = self.config()
        with remote.locked():
            remote.cancel_public_activation()
        with patch.object(remote.os, 'geteuid', return_value=0), \
                patch.object(remote, 'read_release', return_value=(Path('/fixture'), config)), \
                patch.object(remote, 'credential_info') as info:
            with self.assertRaisesRegex(remote.RemoteError, 'cancelled'):
                remote.cli(['cert-guard'])
        info.assert_not_called()

    def test_changed_identity_cannot_pass_old_strong_password_attestation(self):
        config = self.config()
        self.identity.write_text(json.dumps({'salt': '03' * 16, 'password': '04' * 64}))
        with remote.locked(), self.assertRaisesRegex(remote.RemoteError, 'administrator'):
            remote.check_public_activation(config)

    def test_generic_disable_during_issuance_blocks_hook_and_post_renew_activation(self):
        config = self.config()
        remote.publish_status({'mode': 'SECURE_REMOTE', 'remote_url': 'https://8.8.8.8'})
        def issue(*args, **kwargs):
            with remote.locked():
                remote.disable('SSH_ONLY')
            # Certbot hook loads persisted state exactly as the production CLI does.
            with self.assertRaisesRegex(remote.RemoteError, 'cancelled'):
                public_ip.deploy(json.loads(public_ip.STATE.read_text()), remote)
        with patch.object(public_ip, 'issue', side_effect=issue), patch.object(remote, 'check_port'), \
                patch.object(remote, 'prepare') as prepare, patch.object(remote, 'activate') as activate:
            with self.assertRaisesRegex(remote.RemoteError, 'cancelled'):
                public_ip.renew(config, remote)
        prepare.assert_not_called()
        activate.assert_not_called()
        self.assertEqual(remote.status()['mode'], 'SSH_ONLY')
        self.assertNotIn('remote_url', remote.status())

    def test_disable_during_initial_setup_cannot_be_undone_by_hook_or_cleanup(self):
        # Fake the interactive check only; real fingerprint/generation persistence is exercised.
        stamp = remote.administrator_stamp()
        def issue(config, **kwargs):
            with remote.locked():
                remote.disable('SSH_ONLY')
            public_ip.deploy(json.loads(public_ip.STATE.read_text()), remote)
        with patch.object(remote, 'verify_administrator', return_value=stamp), \
                patch.object(remote, 'local_health'), patch.object(remote, 'bound_address'), \
                patch.object(remote, 'check_port'), patch.object(remote, 'require_nginx'), \
                patch.object(public_ip, 'install_certbot'), patch.object(public_ip, 'install_units'), \
                patch.object(public_ip, 'issue', side_effect=issue), patch.object(remote, 'activate') as activate:
            config = public_ip.configuration('8.8.8.8', '192.168.1.2', 8443, 443, 8765, 'fixture@example.com')
            with self.assertRaisesRegex(remote.RemoteError, 'cancelled'):
                public_ip.setup(config, remote, approved=True)
        activate.assert_not_called()
        self.assertEqual(remote.status()['mode'], 'SSH_ONLY')

    def test_password_change_during_issuance_blocks_activation_under_shared_lock(self):
        config = self.config()
        remote.publish_status({'mode': 'SECURE_REMOTE', 'remote_url': 'https://8.8.8.8'})
        def issue(*args, **kwargs):
            with remote.locked():
                self.identity.write_text(json.dumps({'salt': '05' * 16, 'password': '06' * 64}))
        with patch.object(public_ip, 'issue', side_effect=issue), patch.object(remote, 'check_port'), \
                patch.object(remote, 'prepare') as prepare, patch.object(remote, 'activate') as activate, \
                patch.object(remote, 'renew'):
            with self.assertRaisesRegex(remote.RemoteError, 'administrator'):
                public_ip.renew(config, remote)
        prepare.assert_not_called()
        activate.assert_not_called()
