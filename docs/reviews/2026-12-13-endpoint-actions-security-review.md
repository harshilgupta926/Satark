# Security review: FIRSTLIGHT endpoint actions (commit 0511c498)

Read-only review of the kill-process, quarantine-file and stop-service response actions (PR #290), 2026-12-13. Status: **fixes required before merge**.

| # | Finding | Severity | Where |
|---|---|---|---|
| 1 | `--restore` runs as full root and uses path-based `rename`, `chmod`, `chown`, `utime` and `copy2`. A user who owns the parent directory can swap in a symlink to take ownership of `/etc/shadow` or drop a root-sourced file. | High (close to critical) | `scripts/satark_firstlight_endpoint_actions.py` (`restore_quarantined`) |
| 2 | The quarantine checks use paths (`realpath`, `O_NOFOLLOW` on the last component, `lstat`), while `rename` and `unlink` re-resolve the path. Swapping a parent directory for a symlink between the check and the move moves any daemon-writable file (e.g. `/root/.ssh/authorized_keys`, `/var/spool/cron`, `/opt/satark-firstlight`). | High | `quarantine_file` |
| 3 | Kill protection uses `comm`, which a process can set itself with `PR_SET_NAME`. Names over 15 characters (`systemd-journald`, etc.) never match because `comm` is truncated. FIRSTLIGHT's python-based units are not protected because their executable is `/usr/bin/python3`. | Medium | `kill_process`, `firstlight_endpoint_policy.py` |
| 4 | Service protection checks the literal name only, so `dbus-org.freedesktop.*` aliases and `sshd@….service` instances bypass it. | Medium | `stop_service`, policy |
| 5 | A `systemctl stop` timeout after the change is recorded as `failed` instead of `unknown`. The agent's 120 s socket timeout is about the same as the daemon's worst case. | Medium-low | `stop_service`, `handle_request`, agent |
| 6a | A file with more than one hard link keeps a link outside quarantine but is reported as removed. | Low | `quarantine_file` |
| 6b | Without `pidfd_open` the code falls back to `os.kill`, reopening the PID-reuse race. | Low | `kill_process` |
| 6c | At the receipt-ledger cap, evicting old receipts lets a replayed old command ID run again. Only the sensor account can do this. | Low | `handle_request` |
| 6d | `CAP_CHOWN` is not needed by the daemon. `ProtectSystem=full` leaves `/var`, `/opt` and `/root` writable; it should be `strict` with `ReadWritePaths` set to the quarantine roots and the state directory. | Low | `deploy/firstlight/satark-firstlight-actions.service` |

**Recommended fixes**
- **Findings 1 and 2:** do all file operations relative to pinned directory file descriptors, walking the path with `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)` or component by component with `O_NOFOLLOW|O_DIRECTORY`. Use `renameat`/`unlinkat` and `fchmod`/`fchown`/`futimens`. For restore, refuse parent directories that are not root-owned and non-writable by others, or restore into a root-only staging directory; drop setuid/setgid bits.
- **Finding 3:** decide protection from the systemd unit in `/proc/PID/cgroup` and the executable or script path, not from `comm`.
- **Finding 4:** resolve `Id` and `Names` with `systemctl show` and refuse if any name is protected; pass `--`.
- **Finding 5:** map exceptions after the first change to `unknown`, and give the agent's timeout clear headroom over the daemon's worst case.
- **Findings 6a-6d:** refuse files with `st_nlink > 1`; refuse kills when pidfd is unavailable; never evict receipts in a way that re-enables a command ID; tighten the unit file as above.

**Checked and found sound**
- **Socket:** permissions and peer-UID check.
- **Config:** file trust and parsing.
- **Requests:** exact-schema validation and the same policy re-checked in server, agent and daemon.
- **Kill identity:** checked again after `pidfd_open`.
- **At-most-once:** `started` receipts are never re-run.
- **Quarantine store:** root-only permissions and re-hashing.
- **`systemctl`:** list arguments, no shell.
- **Server:** tenant, case and sensor binding; separate requester, approver and executor; action allowlist; exact confirmation; shared rate limits.
- **Agent:** checks that the result matches the approved target.
- **Web panel:** no HTML injection.
