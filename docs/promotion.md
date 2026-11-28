# Promote the connected copy into the installed service

`deployment/promote-copy.py` is an explicit root-assisted cutover, **not** the general installer. By default it only manages Mobocloud's application release/config/data, its own `mobohub-lab.service`, the two management CLI names, and the requested private credential output. With the paired optional gateway flags it additionally installs the dedicated `mobocloud-panel-connector.service` described below. It does not configure the foreign host, public listener, firewalls, SSH server, or other applications. Keep public access closed until the strong-password cutover is verified.

## Prepare a frozen snapshot

Finish merging/testing the release checkout first. Export a **separate, frozen snapshot without `.git`, virtual environments, runtime data, keys, or credentials** below `/home/sami/.hermes/cache/scratch`. It must contain `lab/`, `frontend/`, `deployment/`, and `requirements.txt`; the staged service and CLI come from this snapshot. Snapshot contents must be regular files/directories owned by sami or root, not group/world writable. Remove group/other write permissions on the snapshot only; do not change the running copy or live editing checkout. Symlinks/special files in these source trees are rejected. The copied release is hashed against the snapshot before downtime.

The connected copy remains:

```
/home/sami/.hermes/cache/scratch/mobohub-speedtest-prototype
```

The authorized parent-launched PID at preparation time was `143243`. Reconfirm its identity if it has restarted; **never select a replacement by port or process name**. The script pins the supplied process with `pidfd_open`, verifies sami ownership, exact cwd, argv (`/opt/mobohub-lab/current/.venv/bin/python -m lab.main serve`), start time, and the expected copy data/key paths and port 18765. It rechecks before sending SIGTERM through the stable pidfd. It waits up to 120 seconds, never SIGKILLs, and never signals a process found by a port/name search.

## Read-only plan and authorized apply

Use the final absolute snapshot path in place of `SNAPSHOT`. The first command performs no installs, writes, signals, or systemd changes. Root-only destination and journal checks are repeated during apply.

```sh
/usr/bin/python3 /home/sami/.hermes/cache/scratch/mobocloud-release-work/deployment/promote-copy.py \
  --source SNAPSHOT \
  --copy /home/sami/.hermes/cache/scratch/mobohub-speedtest-prototype \
  --pid 143243

sudo /usr/bin/python3 /home/sami/.hermes/cache/scratch/mobocloud-release-work/deployment/promote-copy.py \
  --source SNAPSHOT \
  --copy /home/sami/.hermes/cache/scratch/mobohub-speedtest-prototype \
  --pid 143243 --apply
```

No sudo password, panel password, Fernet key, or token belongs in command-line arguments, terminal transcripts, Git, or chat. Applying requires an existing root-protected installation and the existing `mobohub-lab` service account. It deliberately does not install system packages; Python venv support and build dependencies must already be available. Requirement/venv preparation happens before stopping either application. Build temporaries and protected command diagnostics stay inside the transaction directory; pip caching is disabled.

## Cutover guarantees

* A root-protected lock prevents concurrent promotions. An unfinished journal blocks another apply. A successful per-copy marker refuses replaying the old connected database after promotion.
* New code and its `.venv` are prepared under `/opt/mobohub-lab/releases/promoted-…`. Imports run as the service account before downtime. The old release is never edited or removed.
* Only the exact pinned connected process is gracefully stopped, then only `mobohub-lab.service` is stopped through systemd. The original active/enabled state is recorded.
* Root-protected backups preserve the old config (including identity), consistent main database/state, unit, CLI and symlink targets. File ownership/modes are recorded. Backup files and directories are flushed before the journal records them.
* The **connected copy**, not stale main state, supplies `var/data`, `var/keys/identity.json`, and `settings`. SQLite's backup API includes committed WAL pages. A root invocation drops to the database owner's UID/GID before opening a user/service-owned SQLite source, so SQLite cannot leave root-owned WAL/SHM files in the connected copy.
* The original connected Fernet key and other identity fields are retained. Only password salt/hash change. A fresh `secrets.token_urlsafe(32)` password is generated internally, never printed or passed to a subprocess. Settings preserve connected LAB assignments, replace the panel port with 8765, and remove copy-specific data/key-directory overrides. Main remains loopback-only via the staged application's server.
* Installed config/key directories are root:mobohub-lab 0750; settings and identity are root:mobohub-lab 0640. State is mobohub-lab-owned 0700 with private files. No temporary root login/key is placed in the service.
* The staged systemd unit and CLI are installed, the current-release symlink is switched, and only the main service is enabled and started. Success requires an active/enabled service, real local `/health` HTTP 200 with `worker_alive: true`, and a real HTTP 200 password login returning a session cookie.

## Optional persistent gateway connector (same sudo command)

Pass **both** `--gateway-key ABSOLUTE_KEY_PATH` and `--gateway-known-hosts ABSOLUTE_PIN_PATH`, or neither. Inputs must be regular, non-symlink files under the trusted sami scratch workspace and outside both repositories; the unencrypted input identity must be sami/root-owned mode 0600 or stricter. Known-hosts must explicitly pin `206.245.166.242` (or `[206.245.166.242]:22`), not a wildcard or hashed/unrelated host. The private key is checked locally with ssh-keygen, without printing it or making a network connection. The foreign tunnel account/key authorization and HTTPS listener must already exist; this script never changes the foreign host.

```sh
sudo /usr/bin/python3 /home/sami/.hermes/cache/scratch/mobocloud-release-work/deployment/promote-copy.py \
  --source SNAPSHOT \
  --copy /home/sami/.hermes/cache/scratch/mobohub-speedtest-prototype \
  --pid 143243 \
  --gateway-key ABSOLUTE_KEY_PATH \
  --gateway-known-hosts ABSOLUTE_PIN_PATH --apply
```

Only after main's rotated-password login has returned real HTTP 200 does the script install/start the dedicated connector. It copies the authorized identity and pinned known-hosts to `/etc/mobohub-network-lab/public-gateway/` as root:mobohub-lab 0640 in a 0750 directory. The persistent connector runs **as mobohub-lab**, uses no root SSH identity or user SSH configuration, requires the main service, and uses the fixed command:

```text
/usr/bin/ssh -F/dev/null -NT -oExitOnForwardFailure=yes -oServerAliveInterval=20 -oServerAliveCountMax=3 -oBatchMode=yes -oIdentitiesOnly=yes -oStrictHostKeyChecking=yes -oUserKnownHostsFile=/etc/mobohub-network-lab/public-gateway/known_hosts -i/etc/mobohub-network-lab/public-gateway/id_ed25519 -R127.0.0.1:18876:127.0.0.1:8765 mobocloud-panel-tunnel@206.245.166.242
```

The unit has `Restart=always`, `RestartSec=8`, `After=` and `Requires=mobohub-lab.service`, and is enabled for boot. No alternate remote port (including 18877) or foreign destination is accepted. The script records `/etc/mobohub-network-lab/remote-status.json` as root:mobohub-lab 0640 with `mode=SECURE_REMOTE`, `remote_url=https://206.245.166.242:8443`, and **`external_verified=false`**. The remote URL also makes subsequent password resets require a strong password. Local connector process checks are not an external HTTPS claim: the parent must perform a real external verification before marking it verified.

Rollback first stops/disables the new connector, restores previous connector unit/config/status and its recorded enabled/active state if it existed, then restores normal copy operation. Omitting both flags performs **no connector operations**. Existing SSH services and other tunnels are not touched.

## Credentials and journal

After verification, the new password is written to:

```
/home/sami/.hermes/cache/scratch/mobocloud-management-deploy/panel-login.txt
```

The file is sami-owned mode 0600. Missing output directories are created sami-owned 0700. `--credentials-out ABSOLUTE_PATH` can choose another unused path under the same trusted scratch workspace, outside **both** source and connected-copy trees. Existing files/symlinks are never overwritten. Do not read this file into tool output, logs, or chat. Open it privately as sami. Public gateway credentials/status are a separate step.

Each transaction keeps a root-only manifest, backups, restart context, and diagnostic log under:

```
/opt/mobohub-lab/promotions/TRANSACTION_ID/
```

The restart context contains the original process environment and must remain private. Keep the journal/backups and old release until the deployment has been accepted. Do not publish them.

## Failure and rollback

An ordinary exception, failed install, failed worker health, or failed password login triggers automatic rollback. SIGTERM intent and successful signal delivery are journaled separately from confirmed process exit. If shutdown times out while the original process still exists, the journal remains **`recovery-required`**, never `rolled-back`: main is untouched, no duplicate copy is spawned, and the explicit `--rollback … --apply` command reconciles the recorded PID/start time after it exits before restarting the copy. If cutover began, rollback stops only main, restores backed-up config/data/key/unit/CLI/current link and the former boot/active state, then restarts the connected copy **as sami**, using the original argv/environment and its existing log. Restart intent is durable before spawn; PID/start-time/UID/cwd/argv identity is saved independently before health checking. A retry validates and reuses that child rather than spawning another, including after terminal journal-write failure. An interrupted spawn with intent but no durable identity requires operator inspection rather than guessing. It verifies copy worker health. It never creates a root-owned log, PID, key, or database file in the copy. Failed pre-downtime preparation leaves both applications untouched. Rollback failure is reported as a blocker, not success; inspect the protected journal.

After interruption (for example terminal loss/SIGKILL), explicitly recover the named protected journal:

```sh
sudo /usr/bin/python3 /home/sami/.hermes/cache/scratch/mobocloud-release-work/deployment/promote-copy.py \
  --rollback /opt/mobohub-lab/promotions/TRANSACTION_ID --apply
```

Recovery refuses unexpected targets, unsafe paths, a newer successful promotion, or a changed current target after success. Repeating an already completed rollback is a no-op. It never signals an inferred PID. Inspect any interrupted copy-restart state before retrying; abrupt death during process creation or an unresponsive process can require operator inspection. This is a journaled single-host cutover with automatic exception rollback, not a distributed transaction or a promise of unattended recovery after arbitrary power/storage failure. Restoring a successful deployment intentionally discards subsequent main writes; take a fresh backup first if those writes matter.

## Tests (no privileged changes)

```sh
/opt/mobohub-lab/current/.venv/bin/python -W error::ResourceWarning \
  -m unittest discover -s tests -p test_promote_copy.py -v
```

Tests use isolated temporary paths and mocked privilege/systemd/process boundaries. They exercise SQLite committed WAL backup, retained Fernet decryption, password rotation, safe PID rejection, path rejection, dry-run behavior, local health/login contract, success/replay protection, pre-downtime failure, and rollback of main state. No real promotion, signal, or privileged write is performed by these tests.
