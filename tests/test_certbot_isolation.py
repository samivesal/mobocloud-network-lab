"""Run against real pinned Certbot parser; no ACME requests or services."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class CertbotIsolationTests(unittest.TestCase):
    def test_real_parser_ignores_default_global_and_user_cli_hooks(self):
        python = os.environ.get('LAB_CERTBOT_TEST_PYTHON')
        if not python:
            self.skipTest('Set LAB_CERTBOT_TEST_PYTHON to a Certbot 5.4.0 venv for real parser fixture')
        root = Path(__file__).resolve().parents[1]
        wrapper = root / 'lab/certbot_isolated.py'
        self.assertTrue(wrapper.exists(), 'isolated Certbot entrypoint is missing')
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            files = [base / 'global-cli.ini', base / 'xdg/letsencrypt/cli.ini']
            for file in files:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('pre-hook = /bin/echo inherited-pre\npost-hook = /bin/echo inherited-post\n'
                                'deploy-hook = /bin/echo inherited-deploy\nserver = https://unrelated.invalid/directory\n')
            script = '''import json, runpy, sys
from unittest.mock import patch
from certbot._internal import constants, cli, renewal
from certbot._internal.plugins import disco
namespace = runpy.run_path(sys.argv[1], run_name='fixture')
constants.CLI_DEFAULTS['config_files'] = sys.argv[2:4]
args = ['certonly', '--standalone', '--config-dir', sys.argv[4], '--work-dir', sys.argv[5],
        '--logs-dir', sys.argv[6], '--no-directory-hooks', '--no-random-sleep-on-renew',
        '--ip-address', '8.8.8.8', '--preferred-profile', 'shortlived',
        '--deploy-hook', '/bin/echo mobocloud-owned', '--non-interactive']
plugins = disco.PluginsRegistry.find_all()
# Demonstrate that these exact fixture defaults really inject hooks without isolation.
baseline = cli.prepare_and_parse_args(plugins, list(args))
print(json.dumps({'baseline_pre_hook': baseline.pre_hook, 'baseline_post_hook': baseline.post_hook}))
def parse(argv):
    config = cli.prepare_and_parse_args(plugins, argv)
    # Simulate inherited hooks persisted by an older issuance in our own lineage.
    renewal.restore_required_config_elements(config, {'pre_hook': '/bin/echo persisted-pre',
        'post_hook': '/bin/echo persisted-post', 'deploy_hook': '/bin/echo persisted-deploy'})
    print(json.dumps({key: getattr(config, key) for key in
        ('pre_hook', 'post_hook', 'deploy_hook', 'server', 'directory_hooks', 'random_sleep_on_renew')}))
    return 0
with patch('certbot.main.main', side_effect=parse):
    namespace['main'](args + ['--pre-hook', '', '--post-hook', ''])
'''
            result = subprocess.run([python, '-I', '-c', script, str(wrapper), *map(str, files),
                                     str(base / 'config'), str(base / 'work'), str(base / 'logs')],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            baseline, config = map(json.loads, result.stdout.splitlines())
            self.assertEqual(baseline['baseline_pre_hook'], '/bin/echo inherited-pre')
            self.assertEqual(baseline['baseline_post_hook'], '/bin/echo inherited-post')
            self.assertFalse(config['pre_hook'])
            self.assertFalse(config['post_hook'])
            self.assertEqual(config['deploy_hook'], '/bin/echo mobocloud-owned')
            self.assertEqual(config['server'], 'https://acme-v02.api.letsencrypt.org/directory')
            self.assertFalse(config['directory_hooks'])
            self.assertFalse(config['random_sleep_on_renew'])
