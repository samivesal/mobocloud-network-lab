#!/usr/bin/python3
"""Explicit, app-scoped promotion of the connected sami-owned copy."""
import base64
import hashlib
import json
import os
import secrets
import select
import signal
import contextlib
import sqlite3
import stat
from pathlib import Path


class SafetyError(ValueError):
    """A fixed diagnostic string safe to show without exposing settings."""


class RecoveryRequired(RuntimeError):
    """An unresolved process transition must not be declared rolled back."""


def trusted_path(path, root, *, absent=False, writable_log=False):
    path, root = Path(path), Path(root)
    if not path.is_absolute() or '..' in path.parts or not path.is_relative_to(root):
        raise SafetyError('Path is outside the explicitly trusted application workspace')
    for item in [*reversed(path.parents), path]:
        if item.is_symlink():
            raise SafetyError('Symlink in trusted path')
        forbidden = 0o002 if writable_log and item == path and item.is_file() else 0o022
        if item.exists() and item.stat().st_mode & forbidden:
            # Sticky system scratch ancestors are fine; app subtree is not.
            if item.is_relative_to(root):
                raise SafetyError('Application path is writable by another group/user')
    if not absent and not path.exists():
        raise SafetyError('Required application path does not exist')
    return path


def rotated_identity(original):
    key = original['key']
    if len(base64.urlsafe_b64decode(key.encode())) != 32:
        raise SafetyError('Invalid original Fernet key')
    password, salt = secrets.token_urlsafe(32), secrets.token_bytes(16)
    return dict(original, salt=salt.hex(), password=hashlib.scrypt(
        password.encode(), salt=salt, n=16384, r=8, p=1).hex()), password


def process_info(pid):
    proc = Path('/proc') / str(pid)
    fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
    return {'uid': proc.stat().st_uid, 'cwd': os.readlink(proc/'cwd'),
            'argv': [x.decode() for x in (proc/'cmdline').read_bytes().split(b'\0') if x],
            'start': fields[19],
            'env': dict(x.decode().split('=', 1) for x in (proc/'environ').read_bytes().split(b'\0') if b'=' in x)}


def validate_process(info, copy, uid):
    expected = ['/opt/mobohub-lab/current/.venv/bin/python', '-m', 'lab.main', 'serve']
    if info['uid'] != uid or info['cwd'] != str(copy) or info['argv'] != expected:
        raise SafetyError('PID is not the exact authorized sami-owned copy process')
    expected_env = {'LAB_DATA': str(copy/'var/data'), 'LAB_KEY_DIR': str(copy/'var/keys'), 'LAB_PORT': '18765'}
    if any(info['env'].get(k) != v for k, v in expected_env.items()):
        raise SafetyError('PID does not use the connected copy data, keys and port')


class CopyProcess:
    def __init__(self, pid, copy, uid):
        if pid <= 1:
            raise SafetyError('Invalid authorized PID')
        self.pid, self.copy, self.uid = pid, copy, uid
        self.fd = os.pidfd_open(pid, 0)
        self.stopped = False
        self.term_intent = False
        self.term_sent = False
        self.signal_journal = None
        try:
            self.info = process_info(pid)
            validate_process(self.info, copy, uid)
            if select.select([self.fd], [], [], 0)[0]:
                raise SafetyError('Authorized copy process already exited')
        except BaseException:
            self.close()
            raise

    def stop(self):
        current = process_info(self.pid)
        validate_process(current, self.copy, self.uid)
        if current['start'] != self.info['start']:
            raise SafetyError('PID identity changed; no signal sent')
        if self.fd is None:
            raise SafetyError('Authorized process handle is closed; no signal sent')
        self.term_intent = True
        if self.signal_journal:
            self.signal_journal('intent')
        signal.pidfd_send_signal(self.fd, signal.SIGTERM)
        self.term_sent = True
        if self.signal_journal:
            self.signal_journal('sent')
        if not select.select([self.fd], [], [], 120)[0]:
            raise TimeoutError('Copy did not stop gracefully; no SIGKILL used')
        self.stopped = True

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


import argparse
import fcntl
import grp
import pwd
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.error
import uuid


class Paths:
    def __init__(self, base=Path('/opt/mobohub-lab'), conf=Path('/etc/mobohub-network-lab'),
                 state=Path('/var/lib/mobohub-network-lab'),
                 unit=Path('/etc/systemd/system/mobohub-lab.service'),
                 cli=Path('/usr/local/bin/mobocloud'), alias=Path('/usr/local/bin/mobohub')):
        self.base, self.conf, self.state = base, conf, state
        self.unit, self.cli, self.alias = unit, cli, alias
        self.current = base/'current'
        self.connector = unit.with_name('mobocloud-panel-connector.service')


def atomic_write(path, text, mode=0o600, uid=None, gid=None):
    pending = path.with_name('.' + path.name + '-' + uuid.uuid4().hex)
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'w') as out:
            if uid is not None:
                if gid is None:
                    raise SafetyError('Explicit file ownership requires a group')
                os.fchown(out.fileno(), uid, gid)
            os.fchmod(out.fileno(), mode)
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(pending, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        pending.unlink(missing_ok=True)


def sync_tree(root):
    """Flush copied backup contents and their directory entries before journaling."""
    paths = [root, *root.rglob('*')] if root.is_dir() else [root]
    for item in reversed(paths):
        if item.is_symlink():
            continue
        fd = os.open(item, os.O_RDONLY | (os.O_DIRECTORY if item.is_dir() else 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def remove_path(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def reject_links(root):
    for item in [root, *root.rglob('*')] if root.is_dir() else [root]:
        mode = item.lstat().st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise SafetyError('Application tree contains a symlink or special file')


def copy_tree(source, target, *, database=False):
    reject_links(source)
    ignore = (lambda directory, names: [n for n in names if n in {'lab.sqlite', 'lab.sqlite-wal', 'lab.sqlite-shm'}]) if database else None
    shutil.copytree(source, target, ignore=ignore)
    if database and (source/'lab.sqlite').exists():
        sqlite_snapshot(source/'lab.sqlite', target/'lab.sqlite')


def migrated_settings(text):
    lines = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            lines.append(line)
            continue
        match = re.fullmatch(r'\s*(LAB_[A-Z0-9_]+)\s*=.*', line)
        if not match or '\x00' in line:
            raise SafetyError('Copy settings must be single-line LAB_ assignments')
        if match[1] not in {'LAB_PORT', 'LAB_DATA', 'LAB_KEY_DIR'}:
            lines.append(line)
    return '\n'.join(lines) + '\nLAB_PORT="8765"\n'


class Promotion:
    service = 'mobohub-lab.service'
    connector = 'mobocloud-panel-connector.service'

    def __init__(self, source, copy, handle, credentials, *, paths=None, account=None, service_ids=None,
                 gateway_key=None, gateway_known_hosts=None):
        self.source, self.copy, self.handle, self.credentials = source, copy, handle, credentials
        self.gateway_key, self.gateway_known_hosts = gateway_key, gateway_known_hosts
        self.paths = paths or Paths()
        self.account = account or pwd.getpwnam('sami')
        if service_ids is None:
            svc = pwd.getpwnam('mobohub-lab')
            service_ids = (svc.pw_uid, grp.getgrnam('mobohub-lab').gr_gid)
        self.service_ids = service_ids
        self.id = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + str(time.time_ns()) + '-' + uuid.uuid4().hex[:8]
        self.directory = self.paths.base/'promotions'/self.id
        self.release = self.paths.base/'releases'/('promoted-' + self.id)
        self.marker = self.paths.base/'promotions'/('completed-' + hashlib.sha256(str(copy).encode()).hexdigest() + '.json')
        self.manifest = {'version': 1, 'id': self.id, 'source': str(source), 'copy': str(copy),
                         'release': str(self.release), 'credentials': str(credentials), 'status': 'preparing',
                         'copy_pid': handle.pid if handle is not None and isinstance(handle.pid, int) else None,
                         'main_touched': False, 'mutating': False, 'copy_stopped': False,
                         'term_intent': False, 'term_sent': False,
                         'connector_touched': False, 'backups': {}}
        self.password = None

    def command(self, args, *, check=True, **kwargs):
        # No secrets on argv or stdout, including dependency/build diagnostics.
        with (self.directory/'commands.log').open('ab') as log:
            return subprocess.run(args, check=check, stdout=log, stderr=log,
                                  env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
                                       'HOME': str(self.directory), 'TMPDIR': str(self.directory/'tmp')}, **kwargs)

    def save(self, status=None):
        if status:
            self.manifest['status'] = status
        atomic_write(self.directory/'manifest.json', json.dumps(self.manifest, indent=2) + '\n')

    def prepare_release(self):
        before = self.source_hash()
        self.release.mkdir(mode=0o755)
        for name in ['lab', 'frontend', 'deployment']:
            reject_links(self.source/name)
            shutil.copytree(self.source/name, self.release/name,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copy2(self.source/'requirements.txt', self.release/'requirements.txt')
        self.command(['/usr/bin/python3', '-m', 'venv', str(self.release/'.venv')])
        self.command([str(self.release/'.venv/bin/python'), '-m', 'pip', 'install', '--no-cache-dir', '--disable-pip-version-check', '-r', str(self.release/'requirements.txt')])
        for item in [self.release, *self.release.rglob('*')]:
            if not item.is_symlink():
                os.chown(item, 0, 0)
                os.chmod(item, 0o755 if item.is_dir() or item.stat().st_mode & 0o111 else 0o644)
        self.command(['/usr/sbin/runuser', '-u', 'mobohub-lab', '--', str(self.release/'.venv/bin/python'),
                      '-B', '-c', 'import lab.main, lab.runner, lab.manage'], cwd=self.release)
        # Unit and management CLI are exactly the staged release, not the old install.
        unit = (self.release/'deployment/mobohub-lab.service').read_text()
        if 'User=mobohub-lab\n' not in unit or 'Group=mobohub-lab\n' not in unit:
            raise SafetyError('Staged service must run under mobohub-lab')
        if before != self.source_hash() or before != self.source_hash(self.release):
            raise SafetyError('Source changed while staging; take a fresh frozen snapshot')
        self.manifest['source_sha256'] = before
        sync_tree(self.release)

    def source_hash(self, base=None):
        base = base or self.source
        digest = hashlib.sha256()
        for name in ['lab', 'frontend', 'deployment', 'requirements.txt']:
            root = base/name
            for item in sorted(root.rglob('*')) if root.is_dir() else [root]:
                if item.is_file() and '__pycache__' not in item.parts and item.suffix != '.pyc':
                    digest.update(str(item.relative_to(base)).encode() + b'\0' + item.read_bytes())
        return digest.hexdigest()

    def backup(self, name, path, *, database=False):
        entry = {'path': str(path), 'exists': path.exists() or path.is_symlink(), 'metadata': {}}
        dest = self.directory/'backups'/name
        if entry['exists']:
            if path.is_symlink():
                entry['link'] = os.readlink(path)
            else:
                reject_links(path)
                for item in [path, *path.rglob('*')] if path.is_dir() else [path]:
                    info = item.stat()
                    entry['metadata'][str(item.relative_to(path))] = [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]
                if path.is_dir():
                    copy_tree(path, dest, database=database)
                else:
                    shutil.copy2(path, dest)
                sync_tree(dest)
                sync_tree(dest.parent)
        self.manifest['backups'][name] = entry
        self.save()

    def restore(self, name):
        entry = self.manifest['backups'][name]
        path = Path(entry['path'])
        remove_path(path)
        if not entry['exists']:
            return
        if 'link' in entry:
            path.symlink_to(entry['link'])
            return
        src = self.directory/'backups'/name
        if src.is_dir():
            shutil.copytree(src, path)
        else:
            shutil.copy2(src, path)
        for rel, (uid, gid, mode) in entry['metadata'].items():
            item = path if rel == '.' else path/rel
            if item.exists():
                os.chown(item, uid, gid)
                os.chmod(item, mode)
        # Snapshot DB excludes transient WAL/SHM files; inherit directory ownership.
        if name == 'state' and (path/'lab.sqlite').exists():
            info = path.stat()
            os.chown(path/'lab.sqlite', info.st_uid, info.st_gid)
            os.chmod(path/'lab.sqlite', 0o600)

    def install_payload(self):
        # Freeze the connected source only AFTER its exact process exits.
        incoming = self.directory/'incoming'
        incoming.mkdir(mode=0o700)
        copy_tree(self.copy/'var/data', incoming/'data', database=True)
        identity, self.password = rotated_identity(json.loads((self.copy/'var/keys/identity.json').read_text()))
        settings = migrated_settings((self.copy/'settings').read_text())
        self.manifest['mutating'] = True
        self.save('installing')
        remove_path(self.paths.state)
        shutil.copytree(incoming/'data', self.paths.state)
        uid, gid = self.service_ids
        for item in [self.paths.state, *self.paths.state.rglob('*')]:
            os.chown(item, uid, gid)
            os.chmod(item, 0o700 if item.is_dir() else 0o600)
        # Keep app remote-access artifacts in config intact; replace copy settings and identity only.
        self.paths.conf.mkdir(mode=0o750, exist_ok=True)
        (self.paths.conf/'keys').mkdir(mode=0o750, exist_ok=True)
        for directory in [self.paths.conf, self.paths.conf/'keys']:
            os.chown(directory, 0, gid)
            os.chmod(directory, 0o750)
        atomic_write(self.paths.conf/'settings', settings, 0o640, 0, gid)
        atomic_write(self.paths.conf/'keys/identity.json', json.dumps(identity) + '\n', 0o640, 0, gid)
        deployment = self.release/'deployment'
        # Tests can stage their minimal deployment before prepare_release returns.
        atomic_write(self.paths.unit, (deployment/'mobohub-lab.service').read_text(), 0o644)
        atomic_write(self.paths.cli, (deployment/'mobohub').read_text(), 0o755)
        remove_path(self.paths.alias)
        self.paths.alias.symlink_to('mobocloud')
        pending = self.paths.base/('.current-' + self.id)
        pending.symlink_to(self.release)
        os.replace(pending, self.paths.current)

    def verify(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        base = 'http://127.0.0.1:8765'
        for attempt in range(60):
            try:
                if self.command(['systemctl', 'is-active', '--quiet', self.service], check=False).returncode != 0:
                    raise SafetyError('Main service not active')
                with opener.open(base + '/health', timeout=3) as response:
                    if response.status != 200 or json.load(response).get('worker_alive') is not True:
                        raise SafetyError('Worker not healthy')
                break
            except (OSError, ValueError, urllib.error.URLError):
                if attempt == 59:
                    raise RuntimeError('Main service worker health check failed') from None
                time.sleep(1)
        req = urllib.request.Request(base + '/api/v1/login', data=json.dumps({'password': self.password}).encode(),
                headers={'Content-Type': 'application/json', 'X-Lab-Request': '1', 'Origin': base}, method='POST')
        with opener.open(req, timeout=5) as response:
            if response.status != 200 or json.load(response).get('ok') is not True or 'lab_session=' not in response.headers.get('Set-Cookie', ''):
                raise RuntimeError('Rotated password login did not return HTTP 200 with a session')
        if self.command(['systemctl', 'is-enabled', '--quiet', self.service], check=False).returncode != 0:
            raise RuntimeError('Main service is not enabled for boot')

    def install_gateway(self):
        """Expose only the already verified, rotated-password main service."""
        if not self.gateway_key or not self.gateway_known_hosts:
            return
        directory = self.paths.conf/'public-gateway'
        directory.mkdir(mode=0o750, exist_ok=True)
        gid = self.service_ids[1]
        os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)
        atomic_write(directory/'id_ed25519', self.gateway_key.read_text(), 0o640, 0, gid)
        atomic_write(directory/'known_hosts', self.gateway_known_hosts.read_text(), 0o640, 0, gid)
        unit = '''[Unit]
Description=Mobocloud dedicated public-panel reverse connector
After=network-online.target mobohub-lab.service
Wants=network-online.target
Requires=mobohub-lab.service
PartOf=mobohub-lab.service
[Service]
Type=simple
User=mobohub-lab
Group=mobohub-lab
ExecStart=/usr/bin/ssh -F/dev/null -NT -oExitOnForwardFailure=yes -oServerAliveInterval=20 -oServerAliveCountMax=3 -oBatchMode=yes -oIdentitiesOnly=yes -oStrictHostKeyChecking=yes -oUserKnownHostsFile=/etc/mobohub-network-lab/public-gateway/known_hosts -i/etc/mobohub-network-lab/public-gateway/id_ed25519 -R127.0.0.1:18876:127.0.0.1:8765 mobocloud-panel-tunnel@206.245.166.242
Restart=always
RestartSec=8
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
[Install]
WantedBy=multi-user.target
'''
        atomic_write(self.paths.connector, unit, 0o644)
        atomic_write(self.paths.conf/'remote-status.json', json.dumps({
            'mode': 'SECURE_REMOTE', 'remote_url': 'https://206.245.166.242:8443',
            'external_verified': False, 'proxy': 'public-gateway',
            'connector': self.connector, 'backend_port': 8765}) + '\n', 0o640, 0, gid)
        self.command(['systemctl', 'daemon-reload'])
        self.command(['systemctl', 'enable', self.connector])
        self.command(['systemctl', 'start', self.connector])
        if self.command(['systemctl', 'is-active', '--quiet', self.connector], check=False).returncode:
            raise RuntimeError('Dedicated panel connector is not active')
        if self.command(['systemctl', 'is-enabled', '--quiet', self.connector], check=False).returncode:
            raise RuntimeError('Dedicated panel connector is not enabled')
        self.manifest['gateway_configured'] = True
        self.save()

    def write_credentials(self):
        if self.password is None:
            raise SafetyError('No rotated password is available')
        if self.credentials.exists() or self.credentials.is_symlink():
            raise SafetyError('Credentials output already exists; refusing to overwrite')
        missing = []
        directory = self.credentials.parent
        while not directory.exists():
            missing.append(directory)
            directory = directory.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            os.chown(directory, self.account.pw_uid, self.account.pw_gid)
        atomic_write(self.credentials, 'Panel: http://127.0.0.1:8765\nPassword: ' + self.password + '\n',
                     0o600, self.account.pw_uid, self.account.pw_gid)
        self.manifest['credentials_written'] = True
        self.save()

    def restart_copy(self):
        info = json.loads((self.directory/'restart.json').read_text())
        record_path = self.directory/'restarted-copy.json'
        record = json.loads(record_path.read_text()) if record_path.exists() else self.manifest.get('restarted_copy')
        if record:
            try:
                current = process_info(record['pid'])
            except (FileNotFoundError, ProcessLookupError):
                # This recorded child has definitely exited. A new attempt is safe.
                record = None
            else:
                identity = {k: current[k] for k in ('uid', 'start', 'cwd', 'argv')}
                if (identity != record['identity'] or identity['uid'] != self.account.pw_uid
                        or identity['cwd'] != str(self.copy) or identity['argv'] != info['argv']):
                    self.save('recovery-required')
                    raise RecoveryRequired('Restarted copy identity changed; no replacement spawned')
        elif self.manifest.get('copy_restart_intent'):
            self.save('recovery-required')
            raise RecoveryRequired('Restart intent has no durable child identity; operator reconciliation required')
        if record is None:
            # Journal intent BEFORE spawn. If killed before identity is durable, never guess/re-spawn.
            self.manifest['copy_restart_intent'] = True
            self.save()
            logfd = os.open(self.copy/'serve.log', os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            with os.fdopen(logfd, 'ab') as log:
                child = subprocess.Popen(info['argv'], cwd=self.copy, env=info['env'],
                     user=self.account.pw_uid, group=self.account.pw_gid,
                     extra_groups=os.getgrouplist(self.account.pw_name, self.account.pw_gid),
                     umask=0o077, start_new_session=True, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            current = process_info(child.pid)
            record = {'pid': child.pid, 'identity': {k: current[k] for k in ('uid', 'start', 'cwd', 'argv')}}
            # Independent durable identity survives even if the next manifest save fails.
            atomic_write(record_path, json.dumps(record) + '\n')
        self.manifest['restarted_copy'] = record
        self.manifest['restarted_copy_pid'] = record['pid']
        self.save()  # Persist identity BEFORE the first health check, not after health succeeds.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for attempt in range(30):
            try:
                current = process_info(record['pid'])
            except (FileNotFoundError, ProcessLookupError):
                raise RecoveryRequired('Restored copy exited; reconcile recorded identity before retry') from None
            if {k: current[k] for k in ('uid', 'start', 'cwd', 'argv')} != record['identity']:
                raise RecoveryRequired('Restored copy identity changed during health verification')
            try:
                with opener.open('http://127.0.0.1:18765/health', timeout=2) as response:
                    if response.status == 200 and json.load(response).get('worker_alive') is True:
                        self.manifest['copy_restart_verified'] = True
                        self.save()
                        return
            except (OSError, ValueError, urllib.error.URLError):
                pass
            time.sleep(1)
        raise RecoveryRequired('Restored copy health unresolved; retry reuses the recorded child')

    def reconcile_shutdown(self):
        if self.manifest['copy_stopped'] or not (self.manifest.get('term_intent') or self.manifest.get('term_sent')):
            return
        original = json.loads((self.directory/'restart.json').read_text())
        pid = self.manifest.get('copy_pid')
        if not isinstance(pid, int):
            self.save('recovery-required')
            raise RecoveryRequired('Original copy PID missing; operator reconciliation required')
        try:
            current = process_info(pid)
        except (FileNotFoundError, ProcessLookupError):
            current = None
        if current and current['start'] == original['start']:
            self.save('recovery-required')
            raise RecoveryRequired('SIGTERM shutdown unresolved; retry recovery after the original process exits')
        self.manifest['copy_stopped'] = True
        self.save()

    def rollback(self):
        self.reconcile_shutdown()
        self.save('rolling-back')
        if self.manifest.get('connector_touched'):
            has_unit = self.paths.connector.exists()
            self.command(['systemctl', 'stop', self.connector], check=has_unit)
            self.command(['systemctl', 'disable', self.connector], check=has_unit)
        if self.manifest['main_touched']:
            self.command(['systemctl', 'stop', self.service])
        if self.manifest['mutating']:
            for name in ['conf', 'state', 'unit', 'cli', 'alias', 'current']:
                self.restore(name)
            if 'connector' in self.manifest['backups']:
                self.restore('connector')
            self.command(['systemctl', 'daemon-reload'])
        if self.manifest['main_touched']:
            self.command(['systemctl', 'enable' if self.manifest['was_enabled'] else 'disable', self.service])
            if self.manifest['was_active']:
                self.command(['systemctl', 'start', self.service])
                if self.command(['systemctl', 'is-active', '--quiet', self.service], check=False).returncode:
                    raise RuntimeError('Previous main service failed to restart')
        if self.manifest.get('connector_touched'):
            # Do not try to enable an absent previous unit. Restore preexisting state exactly.
            if self.manifest.get('connector_existed'):
                self.command(['systemctl', 'enable' if self.manifest['connector_was_enabled'] else 'disable', self.connector])
                if self.manifest['connector_was_active']:
                    self.command(['systemctl', 'start', self.connector])
                    if self.command(['systemctl', 'is-active', '--quiet', self.connector], check=False).returncode:
                        raise RuntimeError('Previous connector failed to restart')
        if self.manifest.get('credentials_written'):
            self.credentials.unlink(missing_ok=True)
        if self.manifest['copy_stopped']:
            self.restart_copy()
        if self.marker.exists() and json.loads(self.marker.read_text()).get('id') == self.id:
            self.marker.unlink()
        self.save('rolled-back')

    def apply(self):
        if self.marker.exists():
            raise SafetyError('This connected copy has already been promoted; do not replay stale data')
        if self.credentials.exists() or self.credentials.is_symlink():
            raise SafetyError('Credentials output already exists')
        self.directory.mkdir(mode=0o700, parents=True)
        os.chmod(self.directory.parent, 0o700)
        (self.directory/'backups').mkdir(mode=0o700)
        (self.directory/'tmp').mkdir(mode=0o700)
        self.save()
        try:
            self.prepare_release()  # All downloads/venv preparation before downtime.
            self.manifest['was_active'] = self.command(['systemctl', 'is-active', '--quiet', self.service], check=False).returncode == 0
            self.manifest['was_enabled'] = self.command(['systemctl', 'is-enabled', '--quiet', self.service], check=False).returncode == 0
            if self.gateway_key:
                self.manifest['connector_existed'] = self.paths.connector.exists()
                self.manifest['connector_was_active'] = self.command(['systemctl', 'is-active', '--quiet', self.connector], check=False).returncode == 0
                self.manifest['connector_was_enabled'] = self.command(['systemctl', 'is-enabled', '--quiet', self.connector], check=False).returncode == 0
            atomic_write(self.directory/'restart.json', json.dumps(self.handle.info))
            self.save('stopping-copy')
            def signal_journal(phase):
                self.manifest['term_intent'] = True
                self.manifest['term_sent'] = phase == 'sent'
                self.save()
            self.handle.signal_journal = signal_journal
            self.handle.stop()
            self.manifest['copy_stopped'] = True
            self.manifest['main_touched'] = True
            self.save('stopping-main')
            if self.gateway_key:
                self.manifest['connector_touched'] = True
                self.save()
                self.command(['systemctl', 'stop', self.connector], check=False)
            self.command(['systemctl', 'stop', self.service])
            for name in ['conf', 'state', 'unit', 'cli', 'alias', 'current']:
                self.backup(name, getattr(self.paths, name), database=name == 'state')
            if self.gateway_key:
                self.backup('connector', self.paths.connector)
            self.save('backed-up')
            self.install_payload()
            self.command(['systemctl', 'daemon-reload'])
            self.command(['systemctl', 'enable', self.service])
            self.command(['systemctl', 'start', self.service])
            self.save('verifying')
            self.verify()
            self.install_gateway()
            self.write_credentials()
            atomic_write(self.marker, json.dumps({'id': self.id, 'copy': str(self.copy), 'release': str(self.release)}) + '\n')
            self.save('success')
        except BaseException:
            self.manifest['copy_stopped'] = bool(self.handle.stopped)
            self.manifest['term_intent'] = self.manifest.get('term_intent', False) or getattr(self.handle, 'term_intent', False) is True
            self.manifest['term_sent'] = self.manifest.get('term_sent', False) or getattr(self.handle, 'term_sent', False) is True
            try:
                self.rollback()
            except RecoveryRequired:
                self.save('recovery-required')
                raise
            except BaseException as rollback_error:
                self.manifest['rollback_error_type'] = type(rollback_error).__name__
                self.save('rollback-failed')
                raise RuntimeError('Promotion failed AND rollback needs operator recovery; inspect protected manifest') from None
            raise


SQLITE_BACKUP_HELPER = '''import contextlib, pathlib, sqlite3, sys
with contextlib.closing(sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True)) as src:
    with contextlib.closing(sqlite3.connect(':memory:')) as dst:
        src.backup(dst)
        if dst.execute('pragma integrity_check').fetchone()[0] != 'ok':
            raise ValueError('SQLite integrity check failed')
        sys.stdout.buffer.write(dst.serialize())
'''


def sqlite_snapshot(source, destination):
    """SQLite backup includes WAL; root drops to source owner before opening it.

    SQLite may create WAL/SHM files even on a read-only connection. Never do so
    as root in the connected sami-owned tree. Binary backup flows only through
    an inherited stdout FD opened in the protected transaction directory.
    """
    info = Path(source).stat()
    if os.geteuid() == 0 and info.st_uid != 0:
        with Path(destination).open('xb') as out:
            subprocess.run(['/usr/bin/python3', '-c', SQLITE_BACKUP_HELPER, str(source)],
                user=info.st_uid, group=info.st_gid, extra_groups=[], umask=0o077,
                stdout=out, stderr=subprocess.DEVNULL, check=True,
                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
        with contextlib.closing(sqlite3.connect(Path(destination).as_uri() + '?mode=ro', uri=True)) as db:
            if db.execute('pragma integrity_check').fetchone()[0] != 'ok':
                raise SafetyError('SQLite backup integrity check failed')
        return
    with contextlib.closing(sqlite3.connect(Path(source).as_uri() + '?mode=ro', uri=True)) as src:
        with contextlib.closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)
            if dst.execute('pragma integrity_check').fetchone()[0] != 'ok':
                raise SafetyError('SQLite integrity check failed')


WORKSPACE = Path('/home/sami/.hermes/cache/scratch')
DEFAULT_CREDENTIALS = WORKSPACE/'mobocloud-management-deploy/panel-login.txt'


def validate_owned_tree(path, uid):
    reject_links(path)
    for item in [path, *path.rglob('*')] if path.is_dir() else [path]:
        info = item.stat()
        if info.st_uid not in {0, uid} or info.st_mode & 0o022:
            raise SafetyError('Source snapshot must be owned by sami/root and not group/world writable')


def validate_gateway_inputs(key, known_hosts, source, copy):
    uid = pwd.getpwnam('sami').pw_uid
    for path in [key, known_hosts]:
        trusted_path(path, WORKSPACE)
        if path.is_relative_to(source) or path.is_relative_to(copy) or not path.is_file():
            raise SafetyError('Gateway credential inputs must be regular files outside both repositories')
        if path.stat().st_uid not in {0, uid}:
            raise SafetyError('Gateway credentials must be owned by sami or root')
    if key.stat().st_mode & 0o077:
        raise SafetyError('Gateway input private key must be mode 0600 or stricter')
    pins = []
    for line in known_hosts.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        fields = line.split()
        if len(fields) < 3 or fields[0] not in {'206.245.166.242', '[206.245.166.242]:22'}:
            raise SafetyError('Known-hosts must pin only the fixed authorized gateway host')
        if fields[1] not in {'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'}:
            raise SafetyError('Unsupported pinned gateway host-key type')
        if not base64.b64decode(fields[2], validate=True):
            raise SafetyError('Empty pinned gateway host key')
        pins.append(fields)
    if not pins:
        raise SafetyError('Gateway known-hosts file must contain an explicit pinned host key')
    if not Path('/usr/bin/ssh').is_file():
        raise SafetyError('Install the OpenSSH client before promotion')
    # No key material, prompts, or SSH connections: verify the unencrypted input locally.
    subprocess.run(['/usr/bin/ssh-keygen', '-y', '-f', str(key)], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)


def preflight(args):
    account = pwd.getpwnam('sami')
    source = trusted_path(args.source, WORKSPACE)
    copy = trusted_path(args.copy, WORKSPACE)
    credentials = trusted_path(args.credentials_out, WORKSPACE, absent=True)
    if source == copy or source.is_relative_to(copy) or copy.is_relative_to(source):
        raise SafetyError('Clean source snapshot and connected copy must be separate trees')
    if credentials.is_relative_to(source) or credentials.is_relative_to(copy):
        raise SafetyError('Credentials must be outside both source and connected-copy repositories')
    if credentials.exists():
        raise SafetyError('Credentials output already exists; choose a new private output path')
    if args.gateway_key:
        validate_gateway_inputs(args.gateway_key, args.gateway_known_hosts, source, copy)
    if (source/'.git').exists():
        raise SafetyError('Use a frozen source snapshot without .git, not the live editing checkout')
    for name in ['lab', 'frontend', 'deployment', 'requirements.txt']:
        validate_owned_tree(trusted_path(source/name, source), account.pw_uid)
    for name in ['deployment/mobohub-lab.service', 'deployment/mobohub', 'lab/main.py']:
        if not (source/name).is_file():
            raise SafetyError('Source snapshot is missing a required deployment file')
    for name in ['settings', 'var/data', 'var/keys/identity.json', 'serve.log']:
        path = trusted_path(copy/name, copy, writable_log=name == 'serve.log')
        reject_links(path)
        if path.stat().st_uid != account.pw_uid:
            raise SafetyError('Connected-copy state must be sami owned')
    if not (copy/'var/data/lab.sqlite').is_file():
        raise SafetyError('Connected-copy database missing')
    migrated_settings((copy/'settings').read_text())
    rotated_identity(json.loads((copy/'var/keys/identity.json').read_text()))
    paths = Paths()
    for path in [paths.base, paths.base/'releases', paths.unit.parent, paths.cli.parent]:
        # Explicit output directories only, never follow a substituted ancestor.
        for part in [*reversed(path.parents), path]:
            if part.is_symlink():
                raise SafetyError('Installed application output path contains a symlink')
        if not path.is_dir() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
            raise SafetyError('Installed application directory is missing or not root protected')
    if not paths.current.is_symlink() or not paths.current.resolve().is_relative_to(paths.base/'releases'):
        raise SafetyError('Current must point to an existing preserved application release')
    if not paths.current.resolve().is_dir():
        raise SafetyError('Current release target is missing')
    if os.geteuid() == 0:
        for path in [paths.conf, paths.state]:
            trusted_path(path, path)
            reject_links(path)
        for path in [paths.unit, paths.cli]:
            if path.is_symlink():
                raise SafetyError('Installed service/CLI must not be symlinks')
        if args.gateway_key and paths.connector.is_symlink():
            raise SafetyError('Existing connector unit must not be a symlink')
        previous = paths.base/'promotions'
        if previous.exists():
            trusted_path(previous, paths.base)
            for manifest in previous.glob('*/manifest.json'):
                status = json.loads(manifest.read_text()).get('status')
                if status not in {'success', 'rolled-back'}:
                    raise SafetyError('An unfinished promotion needs --rollback before a new apply')
        marker = previous/('completed-' + hashlib.sha256(str(copy).encode()).hexdigest() + '.json')
        if marker.exists():
            raise SafetyError('This connected copy has already been promoted; refusing stale migration')
    return CopyProcess(args.pid, copy, account.pw_uid)


@contextlib.contextmanager
def promotion_lock():
    path = Paths().base/'.promotion.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def recover(directory):
    paths = Paths()
    directory = trusted_path(directory, paths.base/'promotions')
    if directory.parent != paths.base/'promotions' or directory.stat().st_uid != 0:
        raise SafetyError('Rollback must name one root-owned promotion transaction directory')
    manifest = json.loads((directory/'manifest.json').read_text())
    if manifest.get('version') != 1 or manifest.get('id') != directory.name:
        raise SafetyError('Unsupported rollback journal')
    if manifest['status'] == 'rolled-back':
        print('Already rolled back; no changes made.')
        return
    # Never rewind over a later successful deployment.
    for other in directory.parent.glob('*/manifest.json'):
        if other.parent != directory:
            candidate = json.loads(other.read_text())
            if candidate.get('status') == 'success' and candidate['id'] > manifest['id']:
                raise SafetyError('A newer promotion exists; refusing stale rollback')
    if manifest['status'] == 'success' and paths.current.resolve() != Path(manifest['release']):
        raise SafetyError('Main no longer points to this transaction; refusing stale rollback')
    for name, entry in manifest['backups'].items():
        if name not in {'conf', 'state', 'unit', 'cli', 'alias', 'current', 'connector'} or entry['path'] != str(getattr(paths, name)):
            raise SafetyError('Rollback journal contains an unexpected target')
        for rel in entry['metadata']:
            if Path(rel).is_absolute() or '..' in Path(rel).parts:
                raise SafetyError('Unsafe rollback metadata path')
    source = trusted_path(Path(manifest['source']), WORKSPACE, absent=True)
    copy = trusted_path(Path(manifest['copy']), WORKSPACE)
    credentials = trusted_path(Path(manifest['credentials']), WORKSPACE, absent=True)
    account = pwd.getpwnam('sami')
    tx = Promotion(source, copy, None, credentials)
    tx.id, tx.directory, tx.manifest = manifest['id'], directory, manifest
    tx.release = paths.base/'releases'/('promoted-' + tx.id)
    if manifest['release'] != str(tx.release):
        raise SafetyError('Unexpected rollback release')
    if manifest.get('copy_stopped') or manifest.get('term_intent') or manifest.get('term_sent') or manifest['status'] == 'stopping-copy':
        info = json.loads((directory/'restart.json').read_text())
        validate_process(info, copy, account.pw_uid)
        # The original PID is inspected only; recovery never signals a guessed PID.
        pid = manifest.get('copy_pid')
        alive = False
        if pid:
            try:
                current = process_info(pid)
                alive = current['start'] == info['start'] and current['uid'] == account.pw_uid
            except (FileNotFoundError, ProcessLookupError):
                pass
        if alive and manifest.get('copy_stopped'):
            raise SafetyError('Original copy unexpectedly still exists; manual inspection required')
        manifest['copy_stopped'] = not alive
    tx.rollback()
    print('Rollback verified; original release/config/data restored. Journal: ' + str(directory/'manifest.json'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, help='Frozen clean snapshot under the sami scratch workspace')
    parser.add_argument('--copy', type=Path, help='Connected sami-owned copy')
    parser.add_argument('--pid', type=int, help='Exact parent-launched copy PID; never discovered by port/name')
    parser.add_argument('--credentials-out', type=Path, default=DEFAULT_CREDENTIALS)
    parser.add_argument('--gateway-key', type=Path, help='Optional private gateway identity outside repositories (requires --gateway-known-hosts)')
    parser.add_argument('--gateway-known-hosts', type=Path, help='Pinned fixed gateway host key (requires --gateway-key)')
    parser.add_argument('--apply', action='store_true', help='Require root; default is a read-only plan')
    parser.add_argument('--rollback', type=Path, metavar='TRANSACTION', help='Recover a protected transaction journal (requires --apply)')
    args = parser.parse_args(argv)
    if bool(args.gateway_key) != bool(args.gateway_known_hosts):
        parser.error('--gateway-key and --gateway-known-hosts are required together')
    if args.rollback:
        if not args.apply or any([args.source, args.copy, args.pid, args.gateway_key, args.gateway_known_hosts]):
            parser.error('--rollback requires --apply and cannot be combined with --source/--copy/--pid')
        if os.geteuid() != 0:
            raise SafetyError('--apply/--rollback require root; run this fixed script with sudo')
        os.umask(0o077)
        with promotion_lock():
            recover(args.rollback)
        return 0
    if not args.source or not args.copy or args.pid is None:
        parser.error('--source, --copy and --pid are required')
    if args.apply and os.geteuid() != 0:
        raise SafetyError('--apply requires root; run this fixed script with sudo')
    handle = preflight(args)
    try:
        if not args.apply:
            print('READ-ONLY PLAN (no installs, writes, signals, or service changes)\n'
                  '1. Freeze source into /opt/mobohub-lab/releases; install venv requirements before downtime.\n'
                  '2. Validate and SIGTERM only the supplied copy PID through its stable pidfd.\n'
                  '3. Stop only mobohub-lab.service; back up old release link, settings, keys, data, unit and CLI.\n'
                  '4. SQLite-backup connected copy data; preserve its Fernet key and rotate the panel password.\n'
                  '5. Install root:mobohub-lab config, private service-owned data; bind main to localhost:8765.\n'
                  '6. Enable/start main; require worker health and real HTTP 200 password login.\n'
                  '7. Write private sami-owned credentials outside repositories and a durable replay-blocking journal.\n'
                  'Failure: restore the original main state and restart the copy as sami; never touch other services.\n'
                  'Root apply repeats privileged preflight and checks unfinished/success markers.\n'
                  'Credentials output: ' + str(args.credentials_out))
            if args.gateway_key:
                print('OPTIONAL GATEWAY: after verified rotated-password login only, install/enable dedicated '
                      'mobocloud-panel-connector.service to 206.245.166.242:18876; public HTTPS :8443 remains externally unverified.')
            return 0
        os.umask(0o077)
        with promotion_lock():
            # Recheck root-only markers after acquiring the lock; do not signal through a stale lookup.
            check = preflight(args)
            check.close()
            tx = Promotion(args.source, args.copy, handle, args.credentials_out,
                           gateway_key=args.gateway_key, gateway_known_hosts=args.gateway_known_hosts)
            tx.apply()
        print('Promotion verified: main worker healthy; rotated-password login HTTP 200; service enabled.\n'
              'Credentials (not printed): ' + str(args.credentials_out) + '\nJournal: ' + str(tx.directory/'manifest.json'))
        return 0
    finally:
        handle.close()


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        # Only our fixed SafetyError strings can be displayed; never print application payloads.
        reason = (str(error) + '. ') if isinstance(error, SafetyError) else ''
        print('Promotion stopped (' + type(error).__name__ + '). ' + reason + 'No secrets printed. '
              'Inspect the protected /opt/mobohub-lab/promotions journal if apply began.', file=sys.stderr)
        raise SystemExit(1) from None
