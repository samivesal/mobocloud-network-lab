"""Offline public-IP deployment contract; never acquire a real certificate."""
import importlib
import unittest
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, Mock, call, patch



class PublicIPTests(unittest.TestCase):
    def module(self):
        try:
            return importlib.import_module('lab.public_ip')
        except ImportError:
            self.fail('public-IP deployment module is missing')

    def config(self):
        return self.module().configuration('8.8.8.8', '192.168.1.2', 8443, 443, 8765, 'admin@example.com')

    def test_certbot_uses_isolated_state_shortlived_ip_and_deploy_hook(self):
        m = self.module()
        args = m.certbot_command(self.config())
        self.assertIn('--standalone', args)
        self.assertIn('--ip-address', args)
        self.assertEqual(args[args.index('--preferred-profile') + 1], 'shortlived')
        self.assertEqual(args[args.index('--http-01-port') + 1], '80')
        self.assertEqual(args[0], '/opt/mobohub-lab/certbot/bin/python')
        self.assertIn('--deploy-hook', args)
        self.assertIn('lab.public_ip deploy', args[args.index('--deploy-hook') + 1])
        renew = m.certbot_command(self.config(), renew=True)
        self.assertIn('renew', renew)
        self.assertIn('--cert-name', renew)
        self.assertNotIn('--force-renewal', renew)
        self.assertNotIn('--nginx', args)
        for version in ('certbot 5.3.0', 'unknown'):
            with self.assertRaises(ValueError):
                m.validate_version(version)
        m.validate_version('certbot 5.4.0')
        m.validate_version('certbot 6.0.0')

    def test_certbot_invocation_uses_pinned_isolated_wrapper_and_sanitized_environment(self):
        m = self.module()
        args = m.certbot_command(self.config(), renew=True)
        self.assertEqual(args[:3], ['/opt/mobohub-lab/certbot/bin/python', '-I',
                                    '/opt/mobohub-lab/current/lab/certbot_isolated.py'])
        self.assertIn('--no-directory-hooks', args)
        self.assertEqual(args[args.index('--pre-hook') + 1], '')
        self.assertEqual(args[args.index('--post-hook') + 1], '')
        self.assertIn('--no-random-sleep-on-renew', args)
        import os
        with patch.dict(os.environ, {'PYTHONPATH': '/unrelated', 'PYTHONHOME': '/unrelated',
                                      'PIP_CONFIG_FILE': '/unrelated/pip.conf', 'HOME': '/unrelated',
                                      'XDG_CONFIG_HOME': '/unrelated', 'LD_PRELOAD': '/unrelated'}), \
                patch.object(m.subprocess, 'run', return_value=Mock(stdout='fixture')) as run:
            m.execute(['fixture'])
        env = run.call_args.kwargs['env']
        for key in ('PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD'):
            self.assertNotIn(key, env)
        self.assertEqual(env['PIP_CONFIG_FILE'], '/dev/null')
        self.assertTrue(env['HOME'].startswith(str(m.ACME)))
        self.assertTrue(env['XDG_CONFIG_HOME'].startswith(str(m.ACME)))

    def test_setup_auth_precedes_all_writes_and_requires_explicit_approval(self):
        m = self.module()
        remote = MagicMock()
        with self.assertRaises(ValueError):
            m.setup(self.config(), remote, approved=False)
        remote.verify_administrator.assert_not_called()
        remote.verify_administrator.side_effect = ValueError('weak password')
        with patch.object(m, 'install_certbot') as install, patch.object(m, 'save_state') as save:
            with self.assertRaisesRegex(ValueError, 'weak password'):
                m.setup(self.config(), remote, approved=True)
            install.assert_not_called()
            save.assert_not_called()

    def test_setup_checks_port80_before_installing_or_writing(self):
        m = self.module()
        remote = MagicMock()
        remote.check_port.side_effect = ValueError('occupied')
        with patch.object(m, 'install_certbot') as install, patch.object(m, 'save_state') as save:
            with self.assertRaisesRegex(ValueError, 'occupied'):
                m.setup(self.config(), remote, approved=True)
            install.assert_not_called()
            save.assert_not_called()
        remote.check_port.assert_any_call('192.168.1.2', 80)

    def test_setup_enables_only_named_units_after_certificate_activation(self):
        m = self.module()
        remote = MagicMock()
        with patch.object(m, 'install_certbot'), patch.object(m, 'save_state'), \
                patch.object(m, 'install_units'), patch.object(m, 'issue'), \
                patch.object(m, 'deploy') as deploy:
            m.setup(self.config(), remote, approved=True)
        deploy.assert_called_once()
        self.assertIn(call('enable', m.TIMER, '--now'), remote.systemctl.call_args_list)
        for invocation in remote.systemctl.call_args_list:
            self.assertNotIn('nginx.service', invocation.args)

    def test_renew_retries_deployment_and_guards_expiry_on_acme_failure(self):
        m = self.module()
        remote = MagicMock()
        remote.status.return_value = {'remote_url': 'https://8.8.8.8'}
        with patch.object(m, 'issue') as issue, patch.object(m, 'deploy') as deploy:
            m.renew(self.config(), remote)
            issue.assert_called_once_with(self.config(), renew=True)
            deploy.assert_called_once()
        with patch.object(m, 'issue', side_effect=ValueError('ACME failed')), patch.object(m, 'deploy') as deploy:
            with self.assertRaisesRegex(ValueError, 'ACME failed'):
                m.renew(self.config(), remote)
            remote.renew.assert_called_once()
            deploy.assert_not_called()
        remote.public_activation_current.return_value = False
        with patch.object(m, 'issue') as issue:
            m.renew(self.config(), remote)
            issue.assert_not_called()

    def test_units_do_not_enable_global_nginx_or_touch_unrelated_certificates(self):
        m = self.module()
        units = m.unit_files()
        self.assertEqual(set(units), {'mobocloud-remote.service', m.TIMER, 'mobocloud-public-ip-renew.service'})
        text = '\n'.join(units.values())
        self.assertIn('OnCalendar=hourly', text)
        self.assertIn('lab.remote_access cert-guard', text)
        self.assertIn('Requires=mobohub-lab.service', text)
        self.assertNotIn('nginx.service', text)
        self.assertNotIn('certbot.timer', text)

    def test_plan_is_read_only_and_requires_no_remote_module(self):
        m = self.module()
        with patch('builtins.print') as output, patch.object(m, 'setup') as setup:
            m.cli(['plan', '--public-ip', '8.8.8.8', '--bind-ip', '192.168.1.2', '--email', 'admin@example.com'])
        setup.assert_not_called()
        self.assertIn('NOT VERIFIED', str(output.call_args_list))

    def test_failed_setup_disables_its_listener_and_removes_pending_state(self):
        m = self.module()
        remote = MagicMock()
        with patch.object(m, 'install_certbot'), patch.object(m, 'save_state'), \
                patch.object(m, 'install_units'), patch.object(m, 'issue', side_effect=ValueError('ACME failed')), \
                patch.object(m, 'STATE') as state:
            with self.assertRaisesRegex(ValueError, 'ACME failed'):
                m.setup(self.config(), remote, approved=True)
        remote.systemctl.assert_any_call('disable', m.TIMER, '--now')
        remote.systemctl.assert_any_call('disable', remote.PROXY, '--now')
        state.unlink.assert_called_once_with(missing_ok=True)

    def test_address_separates_configured_https_from_loopback_and_health_stays_local(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            settings = path / 'settings'
            settings.write_text('LAB_PORT=9876\n')
            status = path / 'remote-status.json'
            status.write_text('{"mode":"SECURE_REMOTE","remote_url":"https://8.8.8.8","external_verified":false}')
            script = (root / 'deployment/mobohub').read_text().replace('/etc/mobohub-network-lab', str(path))
            result = subprocess.run(['sh', '-c', script, 'fixture', 'address'], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Configured HTTPS: https://8.8.8.8', result.stdout)
            self.assertIn('Local: http://127.0.0.1:9876', result.stdout)
            self.assertIn('NOT VERIFIED', result.stdout)
            self.assertIn('$(local_address)/health', script)

    def test_installer_help_documents_opt_in_without_installing(self):
        root = Path(__file__).resolve().parents[1]
        for file in ('install.sh', 'deployment/install'):
            result = subprocess.run(['sh', str(root / file), '--help'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--public-ip-setup', result.stdout)

    def test_wizard_cancel_does_not_setup_or_import_remote(self):
        m = self.module()
        with patch('builtins.input', side_effect=['8.8.8.8', '192.168.1.2', 'admin@example.com', 'n']), \
                patch.object(m, 'setup') as setup, patch('builtins.print'):
            m.cli(['wizard'])
        setup.assert_not_called()

    def test_unchanged_live_certificate_does_not_make_hourly_proxy_releases(self):
        m = self.module()
        remote = MagicMock()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            live = base / 'config/live/mobocloud-8.8.8.8'
            live.mkdir(parents=True)
            (live / 'fullchain.pem').write_bytes(b'fixture certificate')
            old = base / 'release-old'
            old.mkdir()
            (old / 'fullchain.pem').write_bytes(b'fixture certificate')
            remote.read_release.return_value = (old, self.config())
            remote.service_running.return_value = True
            remote.locked.return_value = MagicMock()
            with patch.object(m, 'ACME', base):
                m.deploy(self.config(), remote)
            remote.prepare.assert_not_called()

    def test_real_certificate_pipeline_writes_verified_proxy_state_offline(self):
        from contextlib import ExitStack
        from datetime import datetime, timedelta, timezone
        import ipaddress
        import json
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from lab import remote_access as remote
        m = self.module()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'offline fixture')])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address('8.8.8.8'))]), False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            base = Path(folder)
            acme = base / 'acme'
            live = acme / 'config/live/mobocloud-8.8.8.8'
            live.mkdir(parents=True)
            chain = live / 'fullchain.pem'
            chain.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            (live / 'privkey.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            config = base / 'configuration'
            config.mkdir()
            for target, attribute, value in ((m, 'ACME', acme), (remote, 'ROOT', config / 'remote'),
                    (remote, 'CONFIG', config), (remote, 'STATUS', config / 'remote-status.json'),
                    (remote, 'SYSTEM_CA', chain)):
                stack.enter_context(patch.object(target, attribute, value))
            for attribute in ('proxy_test', 'local_health', 'proxy_health', 'systemctl'):
                stack.enter_context(patch.object(remote, attribute))
            stack.enter_context(patch.object(remote, 'local_port', return_value=8765))
            stack.enter_context(patch.object(remote, 'service_running', return_value=False))
            stack.enter_context(patch.object(remote.os, 'fchown'))
            (config / 'keys').mkdir()
            (config / 'keys/identity.json').write_text(json.dumps({'salt': '01' * 16, 'password': '02' * 64}))
            granted = self.config()
            with remote.locked():
                stamp = remote.administrator_stamp()
                granted.update(administrator_stamp=stamp, activation_generation=remote.begin_public_activation(stamp))
            m.deploy(granted, remote)
            release, ready = remote.read_release('current')
            self.assertEqual(ready['public_ip'], '8.8.8.8')
            self.assertIn('X-Mobocloud-Remote 1', (release / 'nginx.conf').read_text())
            state = json.loads(remote.STATUS.read_text())
            self.assertEqual(state['remote_url'], 'https://8.8.8.8')
            self.assertFalse(state['external_verified'])
            self.assertEqual((release / 'privkey.pem').stat().st_mode & 0o777, 0o600)

    def test_operation_lock_is_private_and_serializes_mutations(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as folder, patch.object(m, 'CONFIG', Path(folder)):
            with m.operation_lock():
                self.assertEqual((Path(folder) / 'public-ip.lock').stat().st_mode & 0o777, 0o600)

    def test_public_ip_plan_rejects_private_addresses_and_colliding_ports(self):
        m = self.module()
        for ip in ('127.0.0.1', '10.0.0.1', '100.64.0.1', 'example.com', '::1'):
            with self.assertRaises(ValueError):
                m.configuration(ip, '192.168.1.2', 443, 443, 8765, 'admin@example.com')
        for port in (0, 22, 80, 8765, 65536):
            with self.assertRaises(ValueError):
                m.configuration('8.8.8.8', '192.168.1.2', port, 443, 8765, 'admin@example.com')
        self.assertEqual(m.configuration('8.8.8.8', '192.168.1.2', 8443, 443, 8765,
                                         'admin@example.com')['public_ip'], '8.8.8.8')
