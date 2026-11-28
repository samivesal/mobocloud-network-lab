# Isolated public-IP HTTPS gateway

This is an independent gateway, **not** the home panel installer. It installs no
Debian packages, changes no firewall rules, never listens on 443, never edits
other nginx/SSH configuration, and never connects a real backend. A parent
operator must first rotate and verify strong panel authentication before creating
the reverse tunnel. Until then the public root intentionally returns **502**.

## Files and scope

- `gateway.py`: validated IPv4/ports, nginx configuration and exclusive units.
- `provision.py`: run as root **on the intended gateway host**; explicit IP/ports,
  listener approval, and ACME agreement required. Existing listeners are refused,
  not stopped. An owned partial install can be retried, but a running gateway is
  not overwritten (the port check fails safely).
- `/opt/mobocloud-panel`: isolated nginx package extraction, Certbot venv,
  configuration, private ACME state, logs, hooks, and provenance manifests.
- `/root/mobocloud-panel-provision`: copies of the two provisioning sources.
- `/run/mobocloud-panel`: own runtime/cache only.
- `/etc/systemd/system/mobocloud-panel-{gateway.service,renew.service,renew.timer}`:
  only units created/enabled. `daemon-reload` does not restart other services.

Nginx is obtained through apt's authenticated package metadata and `apt-get
download`, then `dpkg-deb -x`, **not installed**. If stale metadata produces 404,
the script refreshes apt indexes, without upgrading/installing packages. Shared
libraries must already exist or installation aborts. PyPA's HTTPS virtualenv
zipapp bootstraps an isolated Python even when Debian lacks `venv`/`ensurepip`.
Certbot is pinned to 5.4.0; resolved dependencies are recorded on the host. Review
and update this pin with its own verification rather than upgrading globally.

## Deploy

From a trusted management machine, supply your **temporary** SSH identity and
verified host-key file through normal SSH arguments (no private key is embedded
in source or copied to the gateway):

```sh
ssh ROOT_SSH_ARGS root@GATEWAY_IP 'install -d -m 700 /root/mobocloud-panel-provision'
scp ROOT_SSH_ARGS deployment/panel-gateway/{gateway,provision}.py \
  root@GATEWAY_IP:/root/mobocloud-panel-provision/
ssh ROOT_SSH_ARGS root@GATEWAY_IP \
  'python3 /root/mobocloud-panel-provision/provision.py \
   --public-ip 206.245.166.242 --https-port 8443 --backend-port 18876 \
   --approve-new-listener --accept-acme-tos'
```

The ACME account is registered without an email; no notification address is
invented. Operational renewal monitoring is therefore essential. No self-signed
fallback exists. HTTP-01 binds port80 only during issuance/renewal. The port must
remain reachable, but no permanent HTTP server or redirect is installed.

Offline render and unit tests (stdlib, no network/root needed):

```sh
python3 deployment/panel-gateway/provision.py --public-ip 206.245.166.242 \
  --https-port 8443 --backend-port 18876 --render-dir /YOUR/SCRATCH/render
python3 -m unittest tests.test_panel_gateway -v
```

## Security contract

The gateway overwrites `Host` with `206.245.166.242:8443`, overwrites
`X-Mobocloud-Remote: 1` and `X-Real-IP` with its IPv4 peer, and clears
`Forwarded` and `X-Forwarded-{For,Proto,Host}`. It preserves websocket upgrades,
sets frame/content/referrer headers, caps bodies at128KiB, and requires the exact
external Host (421 otherwise). `/health`, `/api/v1/openapi.json`, and the entire
`/api/v1/agent-batches` prefix return404 before reaching any backend. Application
authentication/CSRF protection remains mandatory: proxy headers are not login.

Only loopback `127.0.0.1:18876` is proxied. Do not make that forwarding listener
public and do not enable `GatewayPorts` globally. The backend must continue to
validate the configured external origin and remote-proxy security contract.

## Automatic renewal and verification

The exclusive timer checks every six hours with systemd jitter. Certbot's own
random renewal sleep is disabled to avoid exceeding the300s oneshot timeout.
A lock prevents concurrent own renewals. If another service occupies80, the job
fails rather than stopping it. No directory hooks or unrelated lineages run.

**State directories alone do not isolate Certbot.** Every Certbot call uses
`venv/bin/python -I /opt/mobocloud-panel/certbot-isolated.py`. That wrapper clears
the inherited environment, sets an exclusive HOME/XDG tree, pins Certbot5.4.0,
and sets `certbot._internal.constants.CLI_DEFAULTS["config_files"] = []` before
calling Certbot's main entry point. The installed pinned primary source
`certbot/_internal/cli/helpful.py` passes this value to ConfigArgParse's
`default_config_files`. Neither `--config-dir` nor `--config` alone disables
`/etc/letsencrypt/cli.ini` or the user default file. Do not bypass the wrapper.
`verify_certbot_isolation.py` tests the actual parser: it first reproduces hostile
default-file pre/post/deploy-hook inheritance, then verifies the wrapper removes
all three hooks and the hostile environment without executing any hook.

Only the dedicated gateway is reloaded after successful issuance, with validity,
trusted IP chain, private-key match, and nginx configuration checks first.

```sh
systemctl status mobocloud-panel-gateway.service mobocloud-panel-renew.timer
systemctl show mobocloud-panel-renew.service -p Result -p ExecMainStatus
systemctl list-timers --all mobocloud-panel-renew.timer
journalctl -u mobocloud-panel-gateway -u mobocloud-panel-renew --no-pager -n80
/opt/mobocloud-panel/cert-guard.sh
systemctl start mobocloud-panel-renew.service
```

Test real ACME revalidation with a staging dry-run; it does not replace the
production certificate. It intentionally invokes only the current production
certificate reload hook:

```sh
python3 /opt/mobocloud-panel/check-port.py 80
/opt/mobocloud-panel/venv/bin/python -I /opt/mobocloud-panel/certbot-isolated.py renew --dry-run --run-deploy-hooks \
 --no-random-sleep-on-renew --non-interactive --cert-name mobocloud-panel \
 --config-dir /opt/mobocloud-panel/acme/config \
 --work-dir /opt/mobocloud-panel/acme/work \
 --logs-dir /opt/mobocloud-panel/acme/logs --no-directory-hooks \
 --deploy-hook /opt/mobocloud-panel/reload.sh
```

External HTTPS verification must not use `-k`. Before the tunnel, expect502:

```sh
curl --noproxy '*' -i https://206.245.166.242:8443/
curl --noproxy '*' -i https://206.245.166.242:8443/health  #404
curl --noproxy '*' -i -H 'Host: invalid.example' https://206.245.166.242:8443/ #421
```

Certificate paths:
`/opt/mobocloud-panel/acme/config/live/mobocloud-panel/{fullchain,privkey}.pem`.
Never copy these private keys or ACME account material into the repository.
Download hashes and resolved Python versions are under the isolated root.
`baseline-processes.json` and `process-preservation.json` show listener PID/start
identity preservation; they contain no credential material.

## Connect later: separate least-privilege SSH identity

**Not performed by this provisioner.** After verified strong authentication,
create an exclusive unprivileged `mobocloud-panel-tunnel` account and a new dedicated
keypair on the home machine. Never reuse the temporary root management key.
Install only its public key with this authorized-keys restriction (replace the
key placeholder; keep the prefix on the same line):

```text
restrict,port-forwarding,permitlisten="127.0.0.1:18876",permitopen="192.0.2.1:1",command="/bin/false" ssh-ed25519 PUBLIC_KEY
```

`restrict` disables PTY/agent/X11/user-rc; `port-forwarding` re-enables forwarding,
`permitlisten` permits only the required loopback reverse listener, and the
TEST-NET `permitopen` destination blocks useful client-side local forwarding.
Do not use port0: OpenSSH rejects it as an invalid permission option. Forced
`/bin/false` blocks command sessions; `ssh -N` requests no session. Verify effective
sshd policy and test the restricted account before relying on it. No global sshd
change or reload should be necessary with ordinary existing forwarding policy.

From the home host (the backend's own loopback namespace):

```sh
ssh -NT -T -i /PRIVATE/PATH/mobocloud-panel-tunnel \
 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
 -o UserKnownHostsFile=/PRIVATE/PATH/verified_known_hosts \
 -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
 -R 127.0.0.1:18876:127.0.0.1:8765 mobocloud-panel-tunnel@206.245.166.242
```

Then verify on the gateway that18876 binds **only127.0.0.1**, and externally verify
real login success/failure and CSRF protections. Public `/health` must still404.
A durable home tunnel unit is the connecting operator's responsibility.

To turn off only this deployment:

```sh
systemctl disable --now mobocloud-panel-renew.timer mobocloud-panel-gateway.service
```

Do not stop the global nginx service, Xray, or other panels.

## Primary references retrieved during implementation

- Let's Encrypt, January15,2026: `https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/`
- Let's Encrypt, March11,2026: `https://letsencrypt.org/2026/03/11/shorter-certs-certbot/`

The IP profile is `shortlived` (160hours). Certbot5.3 introduced `--ip-address`;
5.4 added IP webroot support. Standalone is supported and used here.
