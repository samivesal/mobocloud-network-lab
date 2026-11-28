# Public-IP HTTPS (no domain and no browser-side tunnel)

The normal installation remains loopback-only. Public HTTPS is a separate **opt-in**
operation. It requires the complete release containing `lab.remote_access`, a working
local dashboard, a strong current administrator password (checked interactively),
OpenSSL, Python venv support, and the Debian Nginx **binary** at `/usr/sbin/nginx`.
The setup command does not install/start/enable the distribution `nginx.service`.
Have the administrator provision that binary with package-service auto-start
suppressed by the host's package policy if it is not already installed. Do not start
a global web server just to run this listener. An existing web server may continue
running; this command will refuse an occupied challenge port instead of stopping it.

## Network requirements

- A stable, globally routable IPv4 assigned to you. A domain is neither required nor
  accepted. The command does not discover or guess your public IP.
- An IPv4 currently assigned to this host (`--bind-ip`). On a directly connected
  server it can equal the public IP; behind a router use the host's LAN IPv4.
- Public inbound TCP **80** forwarded to that bind IP's TCP **80**, including future
  automatic renewals. This standalone implementation requires local TCP 80 free.
  It does not stop unrelated listeners or change router/firewall configuration.
- Public inbound TCP **443** forwarded to that bind IP's TCP **8443** by default.
  A directly connected host can instead select `--listen-port 443`.
  Nondefault public TLS ports are supported using `--external-port` and appear in
  the configured URL. Keep backend/SSH ports private.
- Outbound HTTPS to the package index and Let's Encrypt, correct system time,
  systemd, and a persistent host. Reserve the LAN address in DHCP.

CGNAT, ISP port filtering, double NAT, an unconfigured upstream router, or changing
public IPv4 can prevent issuance/reachability. A script cannot create inbound
reachability through CGNAT. Request a public IP/forwarding from the ISP or explicitly
operate a public gateway instead. Merely knowing your egress IP is insufficient.

## Commands

First install the loopback application normally. To request an interactive
postinstall wizard, run the reviewed downloaded installer from a terminal:

```sh
sh ./install.sh --public-ip-setup
# From an extracted repository instead:
sudo ./deployment/install --start --public-ip-setup
```

The flag only opens the wizard; confirmation and the current strong administrator
password are still required before issuance/listener activation. Without the flag,
installation does not expose the dashboard. You can run the wizard later:

```sh
sudo mobocloud public-ip wizard
```

For explicit configuration, substitute your actual addresses; the following variables
are deliberately placeholders, not a live target:

```sh
PUBLIC_IP='YOUR_ASSIGNED_PUBLIC_IPV4'
BIND_IP='YOUR_HOST_ASSIGNED_IPV4'
ACME_EMAIL='YOUR_ACCOUNT_EMAIL'
# Read-only plan (no HTTP request, certificate issuance, listener or firewall changes):
sudo mobocloud public-ip plan --public-ip "$PUBLIC_IP" --bind-ip "$BIND_IP" --email "$ACME_EMAIL"
# After reviewing and arranging the forwarding, explicitly approve issuance and TLS:
sudo mobocloud public-ip setup --setup --public-ip "$PUBLIC_IP" --bind-ip "$BIND_IP" --email "$ACME_EMAIL"
sudo mobocloud address
```

`--setup` accepts the Let's Encrypt subscriber terms and permits public TLS.
Authentication is checked before writing configuration, installing Certbot or
requesting certificates. Failed initial issuance/activation disables this setup's
proxy/timer and removes its pending state; application service/settings are retained.
An existing public listener must be disabled before a new setup is accepted.

`address` prints `Configured HTTPS: https://PUBLIC_IP` (with a port when needed)
separately from `Local: http://127.0.0.1:PORT`. A configured link is **not** proof of
external reachability. Status retains `external_verified: false`. Open the link
from cellular data, check that the browser trusts the certificate, sign in and test
an authenticated page. Testing from the host/LAN alone may be misleading due to
NAT hairpinning. Certificate issuance proves the ACME challenge worked, not that
the public dashboard TLS port is reachable.

## Certificate lifecycle and isolation

Setup creates `/opt/mobohub-lab/certbot`, an isolated venv pinned to
`certbot==5.4.0` and `acme==5.4.0`. A version-checked entrypoint
(`lab/certbot_isolated.py`) clears Certbot 5.4.0's actual
`certbot._internal.constants.CLI_DEFAULTS['config_files']` before its ConfigArgParse
parser is constructed. `--config-dir` alone is **not** configuration isolation:
Certbot otherwise reads `/etc/letsencrypt/cli.ini` and the user's XDG `cli.ini`.
The venv interpreter runs with `-I` and an allowlisted environment, private
HOME/XDG paths, no inherited Python/loader/proxy overrides, and disabled pip config.
Directory hooks are explicitly disabled; pre/post hooks are explicitly empty,
including when restoring an older lineage's renewal parameters. Only the owned
deploy hook is supplied. Package installation uses isolated pip and an explicit
HTTPS package index. Upgrading the Certbot pin requires rechecking the internal
parser API and rerunning the real-parser injection fixture.
It uses `certonly --standalone --ip-address ... --preferred-profile shortlived`,
not the Nginx/Apache plugin, a self-signed certificate or a private browser CA.
Only a matching, currently valid IP SAN certificate whose chain validates against
the system trust store can activate. Certificate keys and ACME state remain private.

State is scoped to `/etc/mobohub-network-lab/public-ip-acme` and
`public-ip.json`, with a single named lineage `mobocloud-PUBLIC_IP`. No global
Certbot configuration/timer or unrelated lineage/hooks are changed. The dedicated
`mobocloud-public-ip-renew.timer` runs hourly with jitter; Certbot's internal
random sleep is disabled so it cannot outlast the oneshot timeout. Its service renews only
this lineage; a deploy hook loads the new certificate using the existing dedicated
proxy's validation, atomic release and rollback path. A failed deployment is retried
on the next run even when issuance already succeeded. An unchanged live certificate
does not create a new proxy release every hour. An expired certificate cannot pass
the startup guard; a failed renewal invokes the existing expiry guard to stop only
the dedicated proxy when its certificate expires.

The proxy is `mobocloud-remote.service`, with a separate Nginx configuration and
runtime directory. The app remains bound to loopback. It reuses the existing proxy's
Host/header, blocked private paths and remote authentication boundary. It neither
modifies `/etc/nginx` nor enables the global Nginx service.

```sh
sudo systemctl status mobocloud-public-ip-renew.timer
sudo journalctl -u mobocloud-public-ip-renew.service -u mobocloud-remote.service
sudo mobocloud public-ip renew
# Disable public HTTPS, preserve ACME material/data, return to loopback-only:
sudo mobocloud public-ip disable
```

Disable public HTTPS before uninstalling the app or rolling back to a release that
lacks this module. Use the public-IP disable command before reconfiguration; do
not manually remove only the status file or timer. Both public-IP disable and
generic remote disable revoke the private shared activation generation **before**
attempting to stop services, even if that stop fails. Every deploy hook, post-renewal
retry and initial activation checks that generation and the administrator credential
fingerprint under the same remote-manager lock. Initial setup creates its grant
before slow package/ACME work, so a concurrent disable cancels initial setup too.
Expiry failure retains its grant for recovery; explicit disable does not. The
startup guard rejects revoked grants or changed credentials as well.

The fingerprint attests to the identity whose plaintext password was checked for
strength interactively; no plaintext password, salt or reusable password hash is
persisted in the grant. Any administrator password change invalidates that proof.
Disable public HTTPS and rerun explicit setup to authenticate the new password
before future renewals/reactivation. Older installations without a generation/
auth attestation must likewise disable and rerun setup; renewal fails closed.

For a promoted gateway identified by `proxy='public-gateway'` and
`connector='mobocloud-panel-connector.service'`, generic remote disable instead
stops/disables **only that named station-side connector**, revokes direct activation,
and returns to local status. It makes no changes on the gateway. The older explicit
`proxy='gateway_https'` or `certificate_mode='gateway'` markers are also recognized.
Direct renewal does not replace a gateway-mode deployment.

After changing the public IP, reconfigure; the old IP certificate is not valid for
the new address. Backups must protect the configuration directory and private keys.

## Optional public gateway

If the station cannot receive inbound traffic, terminate the public-IP certificate
on a separately authorized public gateway with its own reachable TCP 80/TLS port.
Use a private, station-initiated authenticated transport from the gateway to the
station's loopback dashboard. Restrict the gateway path to this application and
preserve its remote security header/Host boundary. The browser uses the gateway's
public IP HTTPS URL; no SSH tunnel runs on the browser/client. This is a separate
operator-reviewed deployment, not something this direct-IP setup silently provisions.
See the repository's `deployment/panel-gateway` material when using that strategy.

## Official protocol reference

The implementation follows Let's Encrypt's March 11, 2026 guidance,
“Six-Day and IP Address Certificates Available in Certbot”:
`https://letsencrypt.org/2026/03/11/shorter-certs-certbot/`.
That guidance requires the short-lived profile for IP certificates, describes
Certbot 5.4+ and supported standalone/webroot modes, and calls for a deploy hook
because obtaining a certificate does not automatically install it into a server.
No real ACME issuance or external reachability is exercised by the offline tests.
