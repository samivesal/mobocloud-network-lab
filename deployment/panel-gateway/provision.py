#!/usr/bin/env python3
"""Provision only a dedicated gateway. Run ON the explicit target over SSH.

No system package installation, global nginx config, firewall edits, SSH key
installation, backend/tunnel creation, or unrelated service restart is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import urllib.request

from gateway import ROOT, RUNTIME, artifacts


def run(*args, cwd=None):
    print('+', ' '.join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), cwd=cwd, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout


def render(folder, files):
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = folder / name
        path.write_text(text)
        path.chmod(0o755 if name.endswith('.sh') else 0o644)


def free_ports(ports):
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('0.0.0.0', port))


def process_identity(pid):
    path = Path('/proc') / str(pid)
    return {'start_ticks': path.joinpath('stat').read_text().split(') ', 1)[1].split()[19],
            'command': path.joinpath('cmdline').read_bytes().replace(b'\0', b' ').decode()}


def install(args, files):
    root = Path(ROOT)
    marker = root / 'deployment.json'
    expected = {'public_ip': args.public_ip, 'https_port': args.https_port,
                'backend_port': args.backend_port}
    if root.exists() and (not marker.exists() or json.loads(marker.read_text()) != expected):
        raise RuntimeError(f'Refusing unowned/different directory {root}')
    for name in files:
        if name.endswith(('.service', '.timer')):
            unit = Path('/etc/systemd/system') / name
            if unit.exists() and not marker.exists():
                raise RuntimeError(f'Refusing pre-existing unit {unit}')
    free_ports([80, args.https_port, args.backend_port])
    listeners = run('ss', '-lntp')
    protected = sorted(set(map(int, re.findall(r'pid=(\d+)', listeners))))
    baseline = {str(pid): process_identity(pid) for pid in protected}
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    marker.write_text(json.dumps(expected, indent=2) + '\n')
    (root / 'baseline-processes.json').write_text(json.dumps(baseline, indent=2) + '\n')
    downloads = root / 'downloads'
    downloads.mkdir(exist_ok=True)
    acme = root / 'acme'
    acme.mkdir(mode=0o700, exist_ok=True)
    try:
        # Download Debian's authenticated apt candidate without dpkg install or maintainer scripts.
        binary = root / 'nginx/usr/sbin/nginx'
        if not binary.exists():
            try:
                print(run('apt-get', 'download', 'nginx', cwd=downloads))
            except subprocess.CalledProcessError as error:
                print(error.stdout, flush=True)
                print(run('apt-get', 'update'))
                print(run('apt-get', 'download', 'nginx', cwd=downloads))
            debs = sorted(downloads.glob('nginx_*.deb'))
            if len(debs) != 1:
                raise RuntimeError('Expected exactly one downloaded nginx package')
            print(run('dpkg-deb', '-x', debs[0], root / 'nginx'))
        deps = run('ldd', binary)
        if 'not found' in deps:
            raise RuntimeError('Missing nginx shared library; no packages were installed: ' + deps)
        print(deps)
        venv = root / 'venv'
        if not (venv / 'bin/python').exists():
            # PyPA bootstrap works even when Debian does not include ensurepip/venv.
            bootstrap = downloads / 'virtualenv.pyz'
            with urllib.request.urlopen('https://bootstrap.pypa.io/virtualenv.pyz', timeout=60) as response:
                bootstrap.write_bytes(response.read())
            print(run(sys.executable, bootstrap, '--no-periodic-update', venv))
        print(run(venv / 'bin/python', '-m', 'pip', 'install', '--disable-pip-version-check', 'certbot==5.4.0'))
        render(root, files)
        certbot = [venv / 'bin/python', '-I', root / 'certbot-isolated.py']
        print(run(*certbot, '--version'))
        live = acme / 'config/live/mobocloud-panel'
        if not (live / 'fullchain.pem').exists():
            # Enrollment binds TCP80 only, never 443 and never stops another process.
            free_ports([80])
            print(run(*certbot, 'certonly', '--non-interactive', '--agree-tos',
                      '--register-unsafely-without-email', '--standalone',
                      '--preferred-profile', 'shortlived', '--ip-address', args.public_ip,
                      '--http-01-address', '0.0.0.0', '--http-01-port', '80',
                      '--cert-name', 'mobocloud-panel',
                      '--server', 'https://acme-v02.api.letsencrypt.org/directory',
                      '--config-dir', acme / 'config', '--work-dir', acme / 'work',
                      '--logs-dir', acme / 'logs', '--no-directory-hooks'))
        print(run(root / 'cert-guard.sh'))
        Path(RUNTIME).mkdir(mode=0o755, exist_ok=True)
        print(run(binary, '-e', 'stderr', '-t', '-p', RUNTIME + '/', '-c', root / 'nginx.conf'))
        units = []
        for name, text in files.items():
            if name.endswith(('.service', '.timer')):
                path = Path('/etc/systemd/system') / name
                path.write_text(text)
                path.chmod(0o644)
                units.append(path)
        print(run('systemd-analyze', 'verify', *units))
        print(run('systemctl', 'daemon-reload'))
        print(run('systemctl', 'enable', '--now', 'mobocloud-panel-gateway.service', 'mobocloud-panel-renew.timer'))
        print(run('systemctl', 'is-active', 'mobocloud-panel-gateway.service', 'mobocloud-panel-renew.timer'))
        print(run('systemctl', 'start', 'mobocloud-panel-renew.service'))
        print(run('openssl', 'x509', '-in', live / 'fullchain.pem', '-noout',
                  '-subject', '-issuer', '-dates', '-ext', 'subjectAltName', '-fingerprint', '-sha256'))
        manifest = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in downloads.iterdir() if p.is_file()}
        (root / 'download-sha256.json').write_text(json.dumps(manifest, indent=2) + '\n')
        print(run(venv / 'bin/python', '-m', 'pip', 'freeze'))
        (root / 'requirements-installed.txt').write_text(run(venv / 'bin/python', '-m', 'pip', 'freeze'))
    finally:
        changed = [pid for pid, identity in baseline.items()
                   if not Path('/proc', pid).exists() or process_identity(pid) != identity]
        result = {'protected_processes': list(baseline), 'changed': changed}
        (root / 'process-preservation.json').write_text(json.dumps(result, indent=2) + '\n')
        print('PROCESS_PRESERVATION', json.dumps(result), flush=True)
        if changed:
            raise RuntimeError('Protected processes changed: ' + ', '.join(changed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-ip', required=True)
    parser.add_argument('--https-port', type=int, required=True)
    parser.add_argument('--backend-port', type=int, required=True)
    parser.add_argument('--render-dir', type=Path)
    parser.add_argument('--approve-new-listener', action='store_true')
    parser.add_argument('--accept-acme-tos', action='store_true')
    args = parser.parse_args()
    files = artifacts(args.public_ip, args.https_port, args.backend_port)
    if args.render_dir:
        render(args.render_dir, files)
        return
    if not args.approve_new_listener or not args.accept_acme_tos:
        parser.error('Provisioning requires --approve-new-listener and --accept-acme-tos')
    if os.geteuid() != 0:
        parser.error('Run on the intended gateway host as root')
    install(args, files)

if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error.stdout or str(error), file=sys.stderr)
        raise SystemExit(error.returncode) from None
