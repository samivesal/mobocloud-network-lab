"""Opt-in public IPv4 HTTPS setup using an isolated Certbot and remote proxy."""
import argparse
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
import subprocess
import re
from pathlib import Path

CONFIG = Path('/etc/mobohub-network-lab')
STATE = CONFIG / 'public-ip.json'
ACME = CONFIG / 'public-ip-acme'
VENV = Path('/opt/mobohub-lab/certbot')
PYTHON = '/opt/mobohub-lab/current/.venv/bin/python'
RELEASE = '/opt/mobohub-lab/current'
TIMER = 'mobocloud-public-ip-renew.timer'


def validate_version(text):
    match = re.search(r'(\d+)\.(\d+)', text)
    if not match or tuple(map(int, match.groups())) < (5, 4):
        raise ValueError('Certbot >=5.4 is required; use the isolated Mobocloud Certbot venv.')


def certbot_entrypoint():
    return [str(VENV / 'bin/python'), '-I', RELEASE + '/lab/certbot_isolated.py']


def certbot_command(config, *, renew=False):
    args = certbot_entrypoint() + ['--config-dir', str(ACME / 'config'),
            '--work-dir', str(ACME / 'work'), '--logs-dir', str(ACME / 'logs'),
            '--non-interactive', '--no-directory-hooks', '--no-random-sleep-on-renew',
            '--cert-name', 'mobocloud-' + config['public_ip'],
            '--server', 'https://acme-v02.api.letsencrypt.org/directory',
            '--pre-hook', '', '--post-hook', '',
            '--deploy-hook', f'{PYTHON} -m lab.public_ip deploy']
    if renew:
        return args + ['renew']
    return args + ['certonly', '--standalone', '--preferred-profile', 'shortlived',
                   '--ip-address', config['public_ip'], '--email', config['email'],
                   '--agree-tos', '--http-01-address', config['lan_ip'], '--http-01-port', '80',
                   '--keep-until-expiring']


def configuration(public_ip, bind_ip, listen_port, external_port, backend_port, email):
    public = ipaddress.IPv4Address(public_ip)
    bind = ipaddress.IPv4Address(bind_ip)
    if not public.is_global or public.is_reserved or public.is_multicast:
        raise ValueError('A globally routable public IPv4 address is required (no domain).')
    if bind.is_unspecified or bind.is_loopback or bind.is_multicast or bind.is_link_local:
        raise ValueError('Use an IPv4 address assigned to this host, not a wildcard or loopback.')
    for number in (listen_port, external_port):
        if not 1 <= number <= 65535 or number in {22, 80, backend_port}:
            raise ValueError('HTTPS ports must be distinct from SSH, HTTP-01 and the backend.')
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email) or email.startswith('-'):
        raise ValueError('Provide a valid ACME account email.')
    return dict(public_ip=str(public), lan_ip=str(bind), listen_port=listen_port,
                external_port=external_port, backend_port=backend_port, email=email,
                certificate_mode='imported_public', challenge_port=80)


def execute(args):
    # Allowlist the process environment: neither Python nor pip/ACME inherit user config.
    env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C.UTF-8', LC_ALL='C.UTF-8',
               HOME=str(ACME / 'home'), XDG_CONFIG_HOME=str(ACME / 'home/.config'),
               PIP_CONFIG_FILE=os.devnull, LAB_KEY_DIR=str(CONFIG / 'keys'))
    try:
        return subprocess.run(args, cwd=RELEASE, check=True, capture_output=True,
                              text=True, timeout=600, env=env).stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Public-IP command failed. Review the dedicated ACME logs and systemd journal.') from None


def install_certbot():
    if not (VENV / 'bin/python').exists():
        execute(['/usr/bin/python3', '-I', '-m', 'venv', str(VENV)])
    execute([str(VENV / 'bin/python'), '-I', '-m', 'pip', '--isolated', '--no-cache-dir',
             'install', '--index-url', 'https://pypi.org/simple', 'certbot==5.4.0', 'acme==5.4.0'])
    validate_version(execute(certbot_entrypoint() + ['--version']))


def save_state(config, remote):
    remote.atomic_write(STATE, json.dumps(config).encode())


def unit_files():
    common = f'WorkingDirectory={RELEASE}\nEnvironment=LAB_KEY_DIR={CONFIG}/keys\nUMask=0077\n'
    return {
        'mobocloud-public-ip-renew.service': '[Unit]\nDescription=Mobocloud public-IP certificate renewal\n'
            'After=network-online.target\n[Service]\nType=oneshot\n' + common +
            f'ExecStart={PYTHON} -m lab.public_ip renew\nTimeoutStartSec=900\n',
        TIMER: '[Unit]\nDescription=Mobocloud short-lived IP certificate renewal\n[Timer]\n'
            'OnCalendar=hourly\nRandomizedDelaySec=300\nPersistent=true\n[Install]\nWantedBy=timers.target\n',
        'mobocloud-remote.service': '[Unit]\nDescription=Mobocloud dedicated HTTPS proxy\n'
            'After=network.target mobohub-lab.service\nRequires=mobohub-lab.service\n[Service]\nType=simple\n' + common +
            'RuntimeDirectory=mobocloud-remote\nRuntimeDirectoryMode=0755\n'
            f'ExecStartPre={PYTHON} -m lab.remote_access cert-guard\n'
            'ExecStart=/usr/sbin/nginx -p /run/mobocloud-remote/ -c '
            '/etc/mobohub-network-lab/remote/current/nginx.conf -g "daemon off;"\n'
            'Restart=on-failure\nRestartSec=5\n[Install]\nWantedBy=multi-user.target\n',
    }


def install_units(remote):
    for name, text in unit_files().items():
        remote.atomic_write(Path('/etc/systemd/system') / name, text.encode(), mode=0o644)
    execute(['/usr/bin/systemctl', 'daemon-reload'])


def issue(config, *, renew=False):
    validate_version(execute(certbot_entrypoint() + ['--version']))
    execute(certbot_command(config, renew=renew))


def deploy(config, remote):
    live = ACME / 'config/live' / ('mobocloud-' + config['public_ip'])
    with remote.locked():
        remote.check_public_activation(config)
        current, previous = remote.read_release('current')
        if current is not None and previous is not None and remote.service_running(remote.PROXY):
            if (all(previous.get(key) == value for key, value in config.items()) and
                    (current / 'fullchain.pem').read_bytes() == (live / 'fullchain.pem').read_bytes()):
                remote.credential_info(current / 'fullchain.pem', current / 'privkey.pem',
                                       config['public_ip'], remote.SYSTEM_CA)
                return
        candidate, ready = remote.prepare(config, live / 'fullchain.pem', live / 'privkey.pem', remote.SYSTEM_CA)
        remote.check_public_activation(config)
        remote.activate(candidate, ready)


def setup(config, remote, *, approved):
    if not approved:
        raise ValueError('Explicit --setup approval is required to obtain a certificate and expose HTTPS.')
    with remote.locked():
        stamp = remote.verify_administrator()
        config = dict(config, administrator_stamp=stamp,
                      activation_generation=remote.begin_public_activation(stamp))
    saved = False
    try:
        remote.local_health()
        remote.bound_address(config['lan_ip'])
        remote.check_port(config['lan_ip'], 80)
        remote.check_port(config['lan_ip'], config['listen_port'])
        remote.require_nginx()
        install_certbot()
        install_units(remote)
        with remote.locked():
            remote.check_public_activation(config)
            save_state(config, remote)
            saved = True
        issue(config)
        deploy(config, remote)
        with remote.locked():
            remote.check_public_activation(config)
            remote.systemctl('enable', TIMER, '--now')
    except BaseException:
        with remote.locked():
            # Do not undo another command's explicit disable/status or newer grant.
            if remote.public_activation_current(config):
                remote.cancel_public_activation()
                if saved:
                    remote.systemctl('disable', TIMER, '--now')
                    remote.systemctl('disable', remote.PROXY, '--now')
                    remote.publish_status(dict(mode='LOCAL', proxy='off', external_verified=False))
            if saved:
                STATE.unlink(missing_ok=True)
        raise
    print(f"Configured HTTPS: https://{remote.origin(config)}")
    print('External reachability: NOT VERIFIED. Test from cellular data; TCP 80 must remain forwarded for renewal.')


def renew(config, remote):
    # Expiry may publish LOCAL but retains its grant; explicit disable revokes it.
    with remote.locked():
        if not remote.public_activation_current(config):
            return
        remote.check_public_activation(config)
    try:
        remote.check_port(config['lan_ip'], 80)
        issue(config, renew=True)
        # Both the hook and retry recheck generation/auth under the proxy lock.
        deploy(config, remote)
    except (OSError, ValueError):
        with remote.locked():
            if remote.public_activation_current(config):
                remote.renew()  # Expiry guard cannot overwrite a concurrent explicit disable.
        raise


@contextmanager
def operation_lock():
    # Separate from the proxy lock: the synchronous Certbot deploy hook needs that lock.
    with os.fdopen(os.open(CONFIG / 'public-ip.lock', os.O_CREAT | os.O_RDWR, 0o600), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def cli(argv=None):
    parser = argparse.ArgumentParser(description='Opt-in public IPv4 HTTPS; no domain, no client tunnel')
    commands = parser.add_subparsers(dest='action', required=True)
    for name in ('plan', 'setup'):
        command = commands.add_parser(name)
        command.add_argument('--public-ip', required=True)
        command.add_argument('--bind-ip', required=True, help='IPv4 assigned to this host (LAN IPv4 behind NAT)')
        command.add_argument('--listen-port', type=int, default=8443)
        command.add_argument('--external-port', type=int, default=443)
        command.add_argument('--email', required=True)
        command.add_argument('--setup', action='store_true', help='Approve certificate issuance, ToS and HTTPS listener')
    for name in ('renew', 'deploy', 'disable', 'wizard'):
        commands.add_parser(name)
    args = parser.parse_args(argv)
    if args.action == 'wizard':
        public = input('Public IPv4 (not a domain): ').strip()
        bind = input('IPv4 assigned to this host (LAN IPv4 behind NAT): ').strip()
        email = input('ACME email: ').strip()
        options = ['--public-ip', public, '--bind-ip', bind, '--email', email]
        cli(['plan', *options])
        print('Requires a strong current administrator password, nginx binary, free local TCP 80, and public TCP 80 forwarding.')
        if input('Accept Let\'s Encrypt terms and enable public HTTPS? [y/N] ').strip().lower() == 'y':
            cli(['setup', '--setup', *options])
        return
    if args.action == 'plan':
        config = configuration(args.public_ip, args.bind_ip, args.listen_port, args.external_port, 8765, args.email)
        print(f"Planned HTTPS: https://{config['public_ip']}:{config['external_port']}")
        print(f"Forward public TCP 80 -> {config['lan_ip']}:80 and TCP {config['external_port']} -> {config['lan_ip']}:{config['listen_port']}.")
        print('External reachability: NOT VERIFIED. CGNAT requires ISP forwarding or a public gateway. No changes made.')
        return
    if os.geteuid() != 0:
        raise ValueError('Run sudo mobocloud public-ip.')
    try:
        from . import remote_access as remote
    except ImportError:
        raise ValueError('This release is missing lab.remote_access; upgrade to the complete release.') from None
    if args.action == 'deploy':
        deploy(json.loads(STATE.read_text()), remote)
        return
    with operation_lock():
        if args.action == 'setup':
            if STATE.exists():
                raise ValueError('A public-IP configuration already exists. Renew it, or disable it before reconfiguration.')
            if remote.status().get('remote_url'):
                raise ValueError('Disable the existing remote listener before public-IP setup.')
            config = configuration(args.public_ip, args.bind_ip, args.listen_port, args.external_port,
                                   remote.local_port(), args.email)
            setup(config, remote, approved=args.setup)
        elif args.action == 'disable':
            with remote.locked():
                remote.cancel_public_activation()
                remote.systemctl('disable', TIMER, '--now')
                remote.systemctl('disable', remote.PROXY, '--now')
                remote.publish_status(dict(mode='LOCAL', proxy='off', external_verified=False))
                STATE.unlink(missing_ok=True)
        else:
            renew(json.loads(STATE.read_text()), remote)


if __name__ == '__main__':
    try:
        cli()
    except (OSError, ValueError, KeyError) as exc:
        raise SystemExit(str(exc)) from None
    except (EOFError, KeyboardInterrupt):
        raise SystemExit('Cancelled.') from None
