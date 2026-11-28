#!/usr/bin/env python3
"""Exercise pinned real Certbot parser, without ACME/network or running hooks.

Run using the dedicated venv Python -I on the gateway. All hostile fixtures are
created under the dedicated ACME directory, never /etc or another user's HOME.
"""
import argparse
import os
from pathlib import Path
import runpy
import tempfile

from certbot._internal import cli, constants
from certbot._internal.plugins import disco
import certbot.main


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wrapper', type=Path, default=Path('/opt/mobocloud-panel/certbot-isolated.py'))
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='parser-isolation-', dir=options.wrapper.parent / 'acme') as folder:
        root = Path(folder)
        hostile = root / 'hostile-cli.ini'
        hostile.write_text('pre-hook = /bin/false\npost-hook = /bin/false\ndeploy-hook = /bin/false\n')
        constants.CLI_DEFAULTS['config_files'] = [str(hostile)]
        plugins = disco.PluginsRegistry.find_all()
        args = ['renew', '--non-interactive', '--no-directory-hooks',
                '--config-dir', str(root / 'config'), '--work-dir', str(root / 'work'),
                '--logs-dir', str(root / 'logs')]
        # Sensitivity control: the real parser DOES inherit arbitrary hooks from
        # its default file, despite all three state directories being isolated.
        unsafe = cli.prepare_and_parse_args(plugins, args)
        assert unsafe.pre_hook == '/bin/false'
        assert unsafe.post_hook == '/bin/false'
        assert unsafe.deploy_hook == '/bin/false'
        os.environ['HOME'] = str(root)
        os.environ['XDG_CONFIG_HOME'] = str(root)
        os.environ['REQUESTS_CA_BUNDLE'] = str(root / 'hostile-ca.pem')
        os.environ['MOBOTEST_HOSTILE_ENV'] = 'present'
        called = []
        original_main = certbot.main.main
        def check_isolated_main():
            assert constants.CLI_DEFAULTS['config_files'] == []
            safe = cli.prepare_and_parse_args(plugins, args)
            assert safe.pre_hook is None, safe.pre_hook
            assert safe.post_hook is None, safe.post_hook
            assert safe.deploy_hook is None, safe.deploy_hook
            assert safe.directory_hooks is False
            assert set(os.environ) == {'HOME', 'PATH', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'LANG'}
            assert os.environ['HOME'] == str(options.wrapper.parent / 'acme/home')
            called.append(True)
            return 0
        certbot.main.main = check_isolated_main
        try:
            try:
                runpy.run_path(str(options.wrapper), run_name='__main__')
            except SystemExit as error:
                assert error.code == 0, error.code
            assert called == [True]
        finally:
            certbot.main.main = original_main
        print('PASS: real default-file hook inheritance reproduced; isolated wrapper excludes all hostile hooks and environment; no hooks executed')

if __name__ == '__main__':
    main()
