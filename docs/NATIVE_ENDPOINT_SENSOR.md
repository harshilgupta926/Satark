# FIRSTLIGHT native Linux sensor

FIRSTLIGHT now uses a SATARK-owned Linux sensor, enrollment registry, signed ingestion API and narrowly scoped response agent. The endpoint path is independently implemented and has no external endpoint-platform runtime dependency.

**Product boundary:** FIRSTLIGHT is an evidence-first investigation workspace with limited Linux telemetry. It is not a full EDR/SIEM replacement and must not be marketed as kernel-level monitoring or universal endpoint visibility.

## Architecture

1. **Collection:** `satark_native_sensor.py` reads a configured Linux authentication log, captures bounded `/proc` process snapshots, records active TCP/UDP socket metadata from `/proc/net`, and scans explicitly selected file paths. File-integrity collection stores metadata and SHA-256 hashes, not file contents.
2. **Local journal:** observations are appended to a private JSONL journal with a SHA-256 hash chain. The journal buffers events while offline.
3. **Enrollment and keys:** an authenticated workspace owner or analyst enrolls a sensor against one tenant and case. FIRSTLIGHT generates a UUID and a random 256-bit key, returns the key once, and stores only a Fernet-encrypted key plus its fingerprint. `FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS` is a comma-separated Fernet keyring shared by all API replicas: active key first, previous keys retained for decryption. The legacy singular `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` remains supported for single-key deployments.
4. **Authentication:** `firstlight_native_agent.py` signs exact request bytes with HMAC-SHA256, a timestamp and a random nonce. The API rejects HTTP, redirects, stale timestamps, reused nonces, malformed batches and oversized bodies.
5. **Authorization and persistence:** the API maps the sensor ID to its server-side tenant, case and actor. Clients cannot choose their persistence scope. Membership and case access are rechecked; source events are stored as private evidence objects and audited.
6. **Investigation:** FIRSTLIGHT's deterministic investigation engine evaluates persisted events. Sensor observations are evidence, not an automatic verdict.
7. **Response:** a separately approved operator may queue one fixed five-minute nftables IP block for a specific enrolled Linux sensor. The unprivileged agent validates the signed command and sends fixed-schema JSON over a local UNIX socket. A separate root-owned helper daemon authenticates the peer UID, checks a local enable switch and protected-network policy, records a durable at-most-once receipt, validates the dedicated nftables table/chain/set state, applies the fixed action and independently verifies the expiring set element. The collector/uploader/command agent receives no `CAP_NET_ADMIN`.

## Enroll a sensor

Set `FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS` on every API instance. Generate each Fernet key with:

```bash
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep every active and retained key in a secret manager and preserve the keyring separately from database backups. Losing all keys capable of decrypting stored sensor credentials makes enrolled sensors unusable. During rotation, put the new active key first and the previous key(s) after it, run `python scripts/rotate_firstlight_sensor_keys.py` to review a dry-run, then rerun with `--apply`. Keep old keys until rotation is verified and a protected backup of the new keyring exists. Only then may retired keys be removed.

An authenticated owner or analyst enrolls the endpoint against a case:

```bash
curl --fail-with-body --request POST \
  --header "Authorization: Bearer $SATARK_SESSION_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"tenant_id":"TENANT_UUID","case_id":"CASE_UUID","name":"Linux lab endpoint"}' \
  https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/enrollments
```

The API returns a sensor UUID and a 64-character hex key once. Store the key in `/etc/satark-firstlight/sensor.key` with owner `root:root` and mode `0600`. Never place it in shell history, logs, tickets or source control. List, rotate and revoke sensors through the authenticated `/api/firstlight/native-sensors/enrollments` endpoints.

## Install on Linux

Use an authorized disposable Linux host first. From a checked-out release commit:

```bash
sudo scripts/install_firstlight_native_sensor.sh "$PWD"
```

The installer creates the unprivileged `satark-sensor` account, private state directory, systemd collection/upload/response units, a Python virtual environment, and a separate root-owned firewall executor. Only `satark-firstlight-firewall.service` receives `CAP_NET_ADMIN`; it accepts a fixed-schema request over a root-created UNIX socket from the `satark-sensor` UID. The collector, uploader and command-polling agent have an empty capability bounding set and `NoNewPrivileges=true`. No sudoers wildcard or arbitrary command interface is installed.

Configure `/etc/satark-firstlight/agent.env` with the HTTPS events URL and enrolled sensor UUID. Install the one-time key at `/etc/satark-firstlight/sensor.key` (root-owned, mode `0600`).

Configure endpoint-side exclusions in `/etc/satark-firstlight/protected-networks.txt`. It must be a root-owned regular file with mode `0600`, containing every management, API, VPN, bastion and critical infrastructure CIDR, one per line. Empty, missing, invalid, symlinked or broadly readable files make the response helper fail closed. The endpoint exclusions must be at least as broad as `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` on the API. The installer creates `/etc/satark-firstlight/response-enabled` with `disabled`; the local helper will reject all actions until an operator explicitly changes it to `enabled` after acceptance.

```text
10.20.0.0/16
198.51.100.16/28
2001:db8:1234::/48
```

Replace the documentation-only example ranges above with the actual protected ranges for the environment. Do not enable response until the exclusions have been reviewed.

After configuration:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now satark-firstlight-collect.timer satark-firstlight-upload.timer
# Only after reviewing the isolated helper and protected-network policy:
sudo systemctl enable --now satark-firstlight-firewall.service
systemctl list-timers 'satark-firstlight-*'
journalctl -u satark-firstlight-collect.service -u satark-firstlight-upload.service
```

On a disposable Linux host only, temporarily write exactly `enabled` to `/etc/satark-firstlight/response-enabled` as root with mode `0600`, then run `sudo bash scripts/accept_native_response_host.sh`. The script refuses to touch a pre-existing FIRSTLIGHT nftables table and cleans up its test table. Immediately restore the local switch to `disabled` after the test unless a separate operator has approved ongoing response. Enable `satark-firstlight-response.timer` only after the external acceptance run passes; it polls every 30 seconds. Ongoing response requires both the API-side feature flag and the independent local switch.

## Collection scope and limitations

- Authentication: incremental reads from one explicitly configured auth log. Some distributions use `/var/log/secure` rather than `/var/log/auth.log`.
- Processes: periodic `/proc` snapshots containing PID, PPID, process name, executable path, real and effective UID, start ticks, up to six ancestor process names (`lineage`) and a bounded (512 character) command line in which secret-looking arguments (`--password x`, `token=...`, `user:pass@` URL credentials) are replaced by `[REDACTED]`. Environment variables are never read. A process running with effective UID 0 while owned by a non-root user gets `details.privilege_indicator` and a raised severity; that is the normal shape of sudo/su/setuid helpers, so it prioritises review and is not proof of abuse. Short-lived processes between polls can be missed, and redaction is pattern-based, so an unusual secret format can still appear in a command line.
- Persistence and access changes: the default `collect` watch list covers existing SSH configuration and `authorized_keys` files, sudoers drop-ins, cron directories and `/etc/crontab`, `/etc/systemd/system`, `/etc/init.d`, `/etc/rc.local`, `/etc/ld.so.preload`, shell startup files and `/etc/profile.d`. Changes to those paths carry `persistence_kind` (`ssh_authorized_keys`, `scheduled_task`, `service_definition`, `privilege_policy`, `dynamic_loader_preload`, `shell_startup`) and high severity. Only paths that exist at collection time are watched. No rule consumes these fields yet; they are collected and stored for analyst review.
- Privilege use: `sudo`, `su` and root session-open lines in the authentication log are collected as `privilege_use`.
- Network: active TCP/UDP socket metadata from `/proc/net`, not packet capture, DNS monitoring, payload inspection or complete network-flow telemetry.
- File integrity: metadata and hashes for explicitly selected paths. It does not upload file contents. Incomplete scans suppress deletion inference.
- Platform: Linux only. No Windows/macOS agent, kernel/eBPF telemetry, kernel audit stream, tamper-resistant self-protection, remote configuration management or vulnerability management.

## Native detection rules

The deterministic engine is version 1.1.0. Four first-party native-sensor rules are registered with stable IDs, individual review dates, limitations, false-positive notes and evidence references (reviewed 8 December 2026):

- `FL-NATIVE-AUTH-001` — at least five failed authentication events from one source IP within five minutes (ATT&CK T1110).
- `FL-NATIVE-AUTH-002` — a successful authentication from that source within 30 minutes after the failure burst (ATT&CK T1110 and T1078).
- `FL-NATIVE-NET-001` — outbound connection to a public address on a small fixed set of commonly abused ports. This is a low-confidence port heuristic with no ATT&CK mapping; it does not establish C2 or malicious payload.
- `FL-NATIVE-PROC-001` — a script-capable process launched from `/tmp`, `/var/tmp` or `/dev/shm` (ATT&CK T1059).

Findings cite the supporting event IDs and carry severity, confidence, rule version, provenance and limitations. These are investigation leads, not verdicts. The test corpus verifies rule behavior and benign thresholds; it is not an independently labelled holdout evaluation. Precision, recall, false-positive rate and detection latency have not been established.

## Response scope and safety

Four native response actions exist. Each is off by default and must be enabled on both the server and the endpoint.

| Action | What it does | Target identified by | Undo |
|---|---|---|---|
| `native.block_ip` | Five-minute nftables block of one globally routable IPv4/IPv6 address | IP address | Expires by itself |
| `native.kill_process` | `SIGTERM`, then `SIGKILL` after 5 seconds, for one process | PID **and** kernel start time, so a reused PID is never hit | Not reversible; restart the program |
| `native.quarantine_file` | Moves one regular file into `/var/lib/satark-firstlight-actions/quarantine/<command-id>/` (root only, mode 0400) with a manifest | Path **and** SHA-256; nothing moves if the hash differs | `daemon.py --restore <command-id>` restores owner, mode (without setuid/setgid/sticky) and timestamps; see below |
| `native.stop_service` | `systemctl stop` for one `.service` unit; it is not disabled or masked | Unit name | `systemctl start <unit>` |

Account disabling, host isolation and arbitrary command execution are not supported.

Process kill, quarantine and service stop run in a separate root daemon (`satark-firstlight-actions.service`) with only `CAP_KILL`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` and `CAP_FOWNER`. It has no `CAP_CHOWN`: ownership is only restored by `--restore`, which an operator runs as root outside the unit. The unit uses `ProtectSystem=strict`, so the whole file system is read-only to it except its state and runtime directories and the configured quarantine roots (see below). The firewall daemon keeps only `CAP_NET_ADMIN`. The actions daemon accepts connections only from the `satark-sensor` account, accepts only fixed-schema JSON, runs each command at most once and checks the result on the host before reporting it as applied:

- **Kill:** protection is decided from kernel-maintained facts, never from the process name (`comm`), which any process can set for itself. The daemon reads the process's systemd unit from `/proc/PID/cgroup` and its executable from `/proc/PID/exe`; for interpreters (`python*`, `perl*`, `sh`, `bash`, `dash`) run by root or the sensor account it also reads the script path from `/proc/PID/cmdline` (for other users that path is ignored, because a process can rewrite its own argv). A process whose unit cannot be determined is refused. The process is pinned with a pidfd before it is inspected and signalled; on a host without `pidfd_open` every kill is refused (there is no `os.kill` fallback). It is reported applied only once it is gone.
- **Quarantine:** the file's parent directory is opened one component at a time from `/` with `O_NOFOLLOW|O_DIRECTORY`, so any symbolic link anywhere in the path is refused. Containment in a `quarantine_root` is checked by directory identity (device and inode) along that walk, not by comparing strings. Every later step (stat, rename, unlink) is relative to the pinned directory descriptor, and the file's device and inode are checked again immediately before the rename, so swapping a parent directory for a link cannot redirect the move. Files with more than one hard link are refused. The stored copy is re-hashed, and the original name is confirmed gone.
- **Stop:** the daemon first runs `systemctl show --property=Id,Names,LoadState,ActiveState -- UNIT` and refuses if the canonical `Id` or any alias in `Names` is protected (so `dbus-org.freedesktop.*` aliases and aliases of `sshd.service` are refused). It then stops the canonical unit. `--` precedes the unit in every `systemctl` call. `systemctl is-active` must report `inactive` or `failed`.

A refusal before anything changed is reported as `failed`. From the first host-changing call on (a signal sent, a rename started, `systemctl stop` invoked), any error, including a `systemctl` timeout, is reported as `unknown` and the command is never retried automatically.

**Timing.** The daemon's slowest action is a service stop: `systemctl show` (15 s) + `systemctl stop` (90 s) + `systemctl is-active` (15 s) = 120 s. A kill takes at most about 10 s (5 s after `SIGTERM`, 3 s after `SIGKILL`, polling), and a quarantine is bounded by a 60 s I/O budget. With 10 s for ledger writes the daemon's worst case is 130 s (`DAEMON_WORST_CASE_SECONDS` in `firstlight_endpoint_policy.py`). The agent waits 300 s (`AGENT_SOCKET_TIMEOUT_SECONDS`), more than twice that, so it never gives up on an action that is still running.

**Receipts.** Every command ID the daemon has seen is kept. Beyond 2,000 full receipts, finished ones are compacted to their bare ID; a replayed compacted ID is answered `unknown` and never run. If 50,000 compacted IDs are also held, new commands are refused with a clear message until an operator reconciles and archives the ledger (`/var/lib/satark-firstlight-actions/receipts.json`).

**Restore.** `daemon.py --restore <command-id>` (as root) puts the file back only if its original directory is reached without any symbolic link, is owned by root and is not writable by group or other. It never overwrites an existing file and never restores setuid, setgid or sticky bits; ownership, mode and timestamps are set on the open file, not by path. Files quarantined from a user's directory (for example under `/home/alice`) are therefore refused with a message; restore them with `daemon.py --restore <command-id> --restore-to /root/restored` (a root-owned directory with mode 0700) and hand the file back by hand after review.

Targets that are always refused:

- PIDs 1 and 2, kernel threads, the daemon itself, processes in protected systemd units (`satark-*`, `ssh*`, `systemd-*`, `dbus*`, `init.scope`, `getty*`, `user@*` for the user manager itself, plus the protected service list), processes whose executable is a core binary such as `systemd*`, `sshd`, `sshd-session`, `dbus-daemon`, `NetworkManager`, `auditd`, `dockerd` or `kubelet`, and executables or root/sensor-owned interpreter scripts under `/opt/satark-firstlight/`, `/usr/local/libexec/satark-firstlight*` or `/usr/lib/systemd/`. Units below `user@UID.service` (other than the user manager's own `init.scope`) are named by that user, so they do not grant protection.
- Services such as `ssh*`, `dbus*`, `systemd-*`, `satark-*`, `getty*`, `user@*`, networking, `cron` and `rsyslog`, by canonical name or any alias.
- Files under `/etc`, `/usr`, `/bin`, `/sbin`, `/lib*`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` or FIRSTLIGHT's own directories, symbolic links (including any symbolic link in a parent directory), hard-linked files, non-regular files, files over 512 MiB, and anything outside the host's configured `quarantine_root` directories. A `quarantine_root` must itself be a path without symbolic links.
To enable them:

1. **Server:** set `SATARK_LIVE_RESPONSE_ACTIONS=native.block_ip,native.kill_process,native.quarantine_file,native.stop_service`. List only the actions you want; the default is `native.block_ip`.
2. **Endpoint:** edit `/etc/satark-firstlight/endpoint-actions.conf` (root:root, mode 0600). Add `enable kill_process`, `enable quarantine_file` and/or `enable stop_service`; at least one `quarantine_root` directory for quarantine; and optional `protect_process` and `protect_service` lines for anything else that must never be touched.
3. **Endpoint:** regenerate the quarantine-roots drop-in, which makes exactly the configured roots writable under `ProtectSystem=strict`: `python3 /usr/local/libexec/satark-firstlight-actions/daemon.py --systemd-dropin > /etc/systemd/system/satark-firstlight-actions.service.d/50-quarantine-roots.conf`, then `systemctl daemon-reload`. Repeat this after every change to a `quarantine_root` line; `--check-config` (also run by the unit before it starts) fails while the drop-in is out of date.
4. **Endpoint:** run `python3 /usr/local/libexec/satark-firstlight-actions/daemon.py --check-config`, then `systemctl enable --now satark-firstlight-actions.service`.

The PID and start time for a kill come from the sensor's `process_start` events (`details.pid` and `details.start_ticks`). The SHA-256 for a quarantine comes from file-integrity events or an independent hash.

For every action, after the agent reports an applied result, a separate operator must confirm the endpoint state from an independent shell (for the IP block, `sudo bash scripts/verify_native_response_host.sh <public-ip>`) and preserve the output as acceptance evidence. The helper's own verification and an agent acknowledgement do not replace this separate operator check.

Response is disabled by default at two independent boundaries. To make the action available, an administrator must explicitly set `SATARK_ENABLE_LIVE_RESPONSE=true`, configure `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` on the API, provision the root-owned endpoint exclusions file, and change the local `/etc/satark-firstlight/response-enabled` switch from `disabled` to `enabled` only after endpoint acceptance. The API and privileged endpoint helper independently reject protected or non-global targets. The action also requires a different requester, approver and executor, exact confirmation, signed delivery and a separate human verifier.

A sensor acknowledgement is not proof that the firewall rule is active. The verifier must inspect endpoint state independently. If a command is delivered but the endpoint does not acknowledge it, the agent records an unknown result and never automatically executes it again.

The response approval/audit ledger currently uses a local SQLite database. A single durable API host and protected persistent volume are required; this design is not horizontally replicated or HA. Back up the ledger and validate its audit chain. Do not run multiple API replicas against separate local ledger files and assume they share approvals or command state.

## Acceptance requirements

CI tests cover protocol schema, signatures, timestamp checks, journal integrity, bounded collection, enrollment, nonce replay protection, approval lifecycle and endpoint-side protected-network policy. They do not prove live endpoint operation.

Before a production trial, use a disposable Linux endpoint and non-production tenant/case to verify:

1. Enrollment, one-time key delivery, key rotation, revocation and stable encryption-key recovery.
2. Authentication-log rotation/truncation, process/socket/FIM events, bounded resource use and reboot recovery.
3. Signed upload, duplicate delivery, nonce replay rejection, interrupted uploads and checkpoint recovery.
4. Cross-tenant rejection and case membership changes.
5. Endpoint-side protected-network file ownership/mode checks, protected IPv4/IPv6 rejection, nftables rule installation, automatic five-minute expiry and manual recovery.
6. With the actions daemon enabled on a disposable host: a kill of a test process (and refusal after the PID is reused), quarantine and `--restore` / `--restore-to` of a test file, a hash-mismatch refusal, refusal of a hard-linked file and of a path through a symbolic link, a stop of a test service, refusal of an alias of a protected service, and refusal of protected processes, services and paths.
7. Lost-command-acknowledgement behavior, at-most-once execution and independent endpoint verification.

Record the exact commit SHA, OS/kernel, sensor ID (never the key), timestamps, event/evidence IDs, command receipt and reviewer sign-off. Keep File Guard acceptance separate: FIRSTLIGHT tests do not certify Android scanning, and Android tests do not certify FIRSTLIGHT.