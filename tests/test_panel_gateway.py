import importlib.util
from pathlib import Path
import unittest
import subprocess
import sys
import tempfile

MODULE = Path(__file__).resolve().parents[1] / 'deployment/panel-gateway/gateway.py'

class GatewayTests(unittest.TestCase):
    def test_security_contract(self):
        self.assertTrue(MODULE.exists(), 'dedicated gateway generator is missing')
        spec = importlib.util.spec_from_file_location('gateway', MODULE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        config = module.nginx_config('206.245.166.242', 8443, 18876)
        for text in ['listen 0.0.0.0:8443 ssl;', 'proxy_pass http://127.0.0.1:18876;',
                     'if ($http_host != "206.245.166.242:8443") { return 421; }',
                     'proxy_set_header Host 206.245.166.242:8443;',
                     'proxy_set_header X-Mobocloud-Remote 1;',
                     'proxy_set_header X-Real-IP $remote_addr;',
                     'location = /health { return 404; }',
                     'location = /api/v1/openapi.json { return 404; }',
                     'location ^~ /api/v1/agent-batches { return 404; }']:
            self.assertIn(text, config)
        for header in ['Forwarded', 'X-Forwarded-For', 'X-Forwarded-Proto', 'X-Forwarded-Host']:
            self.assertIn(f'proxy_set_header {header} "";', config)
        self.assertNotIn('listen 443', config)
        self.assertNotIn('include ', config)

    def test_rejects_unsafe_targets(self):
        spec = importlib.util.spec_from_file_location('gateway', MODULE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for ip, public, backend in [('x;evil', 8443, 18876), ('127.0.0.1', 8443, 18876),
                                    ('206.245.166.242', 443, 18876),
                                    ('206.245.166.242', 80, 18876),
                                    ('206.245.166.242', 8443, 8443),
                                    ('206.245.166.242', 8443, 65536)]:
            with self.subTest(ip=ip, public=public, backend=backend):
                with self.assertRaises(ValueError):
                    module.nginx_config(ip, public, backend)

    def test_render_isolated_service_and_renewal(self):
        spec = importlib.util.spec_from_file_location('gateway', MODULE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(hasattr(module, 'artifacts'), 'unit artifact renderer is missing')
        files = module.artifacts('206.245.166.242', 8443, 18876)
        unit = files['mobocloud-panel-gateway.service']
        self.assertIn('RuntimeDirectory=mobocloud-panel', unit)
        self.assertIn('ExecReload=/bin/kill -HUP $MAINPID', unit)
        self.assertIn('/opt/mobocloud-panel/nginx/usr/sbin/nginx', unit)
        timer = files['mobocloud-panel-renew.timer']
        self.assertIn('OnUnitActiveSec=6h', timer)
        renew = files['mobocloud-panel-renew.service']
        self.assertIn('/opt/mobocloud-panel/renew.sh', renew)
        hook = files['reload.sh']
        self.assertIn('systemctl reload mobocloud-panel-gateway.service', hook)
        self.assertNotIn('restart nginx', hook)
        self.assertIn('-verify_ip 206.245.166.242', files['cert-guard.sh'])
        self.assertIn('certbot-isolated.py', files, 'isolated Certbot entry point missing')
        self.assertIn('CLI_DEFAULTS["config_files"] = []', files['certbot-isolated.py'])
        self.assertIn('os.environ.clear()', files['certbot-isolated.py'])
        self.assertIn('/venv/bin/python -I /opt/mobocloud-panel/certbot-isolated.py', files['renew.sh'])
        self.assertIn('--no-random-sleep-on-renew', files['renew.sh'])
        self.assertIn('--no-directory-hooks', files['renew.sh'])
        self.assertIn('flock -n', files['renew.sh'])
        self.assertIn('check-port.py 80', files['renew.sh'])

    def test_offline_render_without_root_or_network(self):
        script = MODULE.with_name('provision.py')
        self.assertTrue(script.exists(), 'isolated provisioning entry point is missing')
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([sys.executable, str(script), '--public-ip', '206.245.166.242',
                                     '--https-port', '8443', '--backend-port', '18876',
                                     '--render-dir', folder], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(folder) / 'mobocloud-panel-gateway.service').exists())
            self.assertIn('206.245.166.242:8443', (Path(folder) / 'nginx.conf').read_text())
        rejected = subprocess.run([sys.executable, str(script), '--public-ip', '206.245.166.242',
                                   '--https-port', '8443', '--backend-port', '18876'],
                                  capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('--approve-new-listener', rejected.stderr)

if __name__ == '__main__':
    unittest.main()
