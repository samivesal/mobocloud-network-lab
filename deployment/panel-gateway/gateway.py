"""Generate an isolated Mobocloud IP gateway; never include global nginx files."""
import ipaddress

ROOT = '/opt/mobocloud-panel'
RUNTIME = '/run/mobocloud-panel'

def nginx_config(public_ip, https_port, backend_port):
    address = ipaddress.IPv4Address(public_ip)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError('A public IPv4 address is required')
    if any(type(p) is not int or not 1024 <= p <= 65535 for p in (https_port, backend_port)):
        raise ValueError('Dedicated unprivileged ports (1024..65535) are required; never use 443')
    if https_port == backend_port:
        raise ValueError('HTTPS and loopback backend ports must differ')
    host = f'{public_ip}:{https_port}'
    live = f'{ROOT}/acme/config/live/mobocloud-panel'
    return f'''user nobody nogroup;
worker_processes 1;
pid {RUNTIME}/nginx.pid;
error_log stderr warn;
events {{ worker_connections 256; }}
http {{
    server_tokens off;
    access_log off;
    client_max_body_size 128k;
    client_body_timeout 15s;
    client_header_timeout 10s;
    send_timeout 90s;
    client_body_temp_path {RUNTIME}/client;
    proxy_temp_path {RUNTIME}/proxy;
    fastcgi_temp_path {RUNTIME}/fastcgi;
    uwsgi_temp_path {RUNTIME}/uwsgi;
    scgi_temp_path {RUNTIME}/scgi;
    map $http_upgrade $connection_upgrade {{
        default upgrade;
        '' close;
    }}
    server {{
        listen 0.0.0.0:{https_port} ssl;
        server_name {public_ip};
        ssl_certificate {live}/fullchain.pem;
        ssl_certificate_key {live}/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_tickets off;
        if ($http_host != "{host}") {{ return 421; }}
        add_header X-Frame-Options DENY always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        location = /health {{ return 404; }}
        location = /api/v1/openapi.json {{ return 404; }}
        location ^~ /api/v1/agent-batches {{ return 404; }}
        location / {{
            proxy_pass http://127.0.0.1:{backend_port};
            proxy_redirect http://{host}/ https://{host}/;
            proxy_http_version 1.1;
            proxy_set_header Host {host};
            proxy_set_header X-Mobocloud-Remote 1;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-For "";
            proxy_set_header X-Forwarded-Proto "";
            proxy_set_header X-Forwarded-Host "";
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_connect_timeout 3s;
            proxy_read_timeout 120s;
            proxy_send_timeout 90s;
            proxy_buffering off;
        }}
    }}
}}
'''


def artifacts(public_ip, https_port, backend_port):
    config = nginx_config(public_ip, https_port, backend_port)
    nginx = f'{ROOT}/nginx/usr/sbin/nginx'
    command = f'{nginx} -e stderr -p {RUNTIME}/ -c {ROOT}/nginx.conf'
    acme = f'{ROOT}/acme'
    live = f'{acme}/config/live/mobocloud-panel'
    return {
        'nginx.conf': config,
        'mobocloud-panel-gateway.service': f'''[Unit]
Description=Isolated Mobocloud public IP HTTPS gateway
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
RuntimeDirectory=mobocloud-panel
RuntimeDirectoryMode=0755
ExecStartPre={ROOT}/cert-guard.sh
ExecStartPre={command} -t -q
ExecStart={command} -g 'daemon off;'
ExecReload={ROOT}/cert-guard.sh
ExecReload={command} -t -q
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
TimeoutStopSec=15
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths={RUNTIME}
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
''',
        'mobocloud-panel-renew.service': f'''[Unit]
Description=Renew only the Mobocloud public IP certificate
After=network-online.target
[Service]
Type=oneshot
ExecStart={ROOT}/renew.sh
TimeoutStartSec=300
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths={acme} {RUNTIME}
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
''',
        'mobocloud-panel-renew.timer': '''[Unit]
Description=Check short-lived Mobocloud IP certificate every six hours
[Timer]
OnBootSec=15min
OnUnitActiveSec=6h
RandomizedDelaySec=5min
Persistent=true
Unit=mobocloud-panel-renew.service
[Install]
WantedBy=timers.target
''',
        'cert-guard.sh': f'''#!/bin/sh
set -eu
openssl x509 -in {live}/fullchain.pem -checkend 0 -noout
openssl verify -purpose sslserver -verify_ip {public_ip} -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted {live}/fullchain.pem {live}/fullchain.pem
cert_pub=$(openssl x509 -in {live}/fullchain.pem -pubkey -noout)
key_pub=$(openssl pkey -in {live}/privkey.pem -pubout)
[ "$cert_pub" = "$key_pub" ]
''',
        'reload.sh': f'''#!/bin/sh
set -eu
{ROOT}/cert-guard.sh
{command} -t -q
systemctl reload mobocloud-panel-gateway.service
''',
        'check-port.py': '''import socket
import sys
for port in map(int, sys.argv[1:]):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', port))
''',
        'certbot-isolated.py': f'''"""Pinned Certbot entry point with no implicit system/user cli.ini reads."""
import os
from pathlib import Path
from importlib.metadata import version
os.umask(0o077)
home = Path("{acme}/home")
home.mkdir(mode=0o700, parents=True, exist_ok=True)
os.environ.clear()
os.environ.update({{"PATH": "/usr/bin:/bin", "HOME": str(home),
                   "XDG_CONFIG_HOME": str(home / ".config"),
                   "XDG_CACHE_HOME": str(home / ".cache"), "LANG": "C.UTF-8"}})
if version("certbot") != "5.4.0":
    raise RuntimeError("Certbot internal parser isolation is audited only for pinned 5.4.0")
# Audited pinned source: cli.helpful.HelpfulArgumentParser forwards
# flag_default('config_files') to ConfigArgParse's default_config_files.
# --config-dir and --config alone do NOT suppress those default files.
from certbot._internal import constants
constants.CLI_DEFAULTS["config_files"] = []
from certbot.main import main
raise SystemExit(main())
''',
        'renew.sh': f'''#!/bin/sh
set -eu
exec 9>{acme}/renew.lock
flock -n 9 || exit 0
# Never stop somebody else's HTTP service to obtain this port.
python3 {ROOT}/check-port.py 80
{ROOT}/venv/bin/python -I {ROOT}/certbot-isolated.py renew --no-random-sleep-on-renew --non-interactive --cert-name mobocloud-panel --config-dir {acme}/config --work-dir {acme}/work --logs-dir {acme}/logs --no-directory-hooks --deploy-hook {ROOT}/reload.sh
{ROOT}/cert-guard.sh
''',
    }
