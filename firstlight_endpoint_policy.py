"""Shared validation for FIRSTLIGHT endpoint response actions.

The server, the unprivileged sensor agent and the root endpoint-actions daemon all
validate the same payloads with these functions, so a request that one layer rejects
can never be accepted by another. Everything here is pure: no file, process or
network access.

Supported actions besides the firewall block:

* ``native.kill_process``: terminate one process, identified by PID *and* its kernel
  start time so a reused PID can never be hit by mistake.
* ``native.quarantine_file``: move one regular file, identified by path *and* SHA-256,
  into a root-only quarantine directory. Reversible with the daemon's ``--restore``.
* ``native.stop_service``: ``systemctl stop`` one systemd service. The unit is not
  disabled or masked, so ``systemctl start`` undoes it.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

KILL_PROCESS = "native.kill_process"
QUARANTINE_FILE = "native.quarantine_file"
STOP_SERVICE = "native.stop_service"
ENDPOINT_ACTIONS = (KILL_PROCESS, QUARANTINE_FILE, STOP_SERVICE)

MAX_PID = 4194304
MAX_PATH_CHARS = 4096
MAX_QUARANTINE_BYTES = 512 * 1024 * 1024

# Executable basenames whose loss would take the host, its remote access or FIRSTLIGHT
# itself down. The root daemon matches these against the kernel's /proc/PID/exe link,
# never against the process name (comm), which any process can set for itself.
PROTECTED_PROCESS_NAMES = frozenset({
    "systemd", "init", "kthreadd", "sshd", "sshd-session", "dbus-daemon", "dbus-broker",
    "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd",
    "systemd-resolved", "systemd-timesyncd", "NetworkManager", "wpa_supplicant",
    "agetty", "login", "polkitd", "auditd", "rsyslogd", "containerd", "dockerd", "kubelet",
})
# Executables (or interpreter scripts) under these directories are never killed.
PROTECTED_EXECUTABLE_PREFIXES = (
    "/opt/satark-firstlight/", "/usr/local/libexec/satark-firstlight", "/usr/lib/systemd/", "/lib/systemd/",
)

# systemd units (services, and for kill decisions also the scope a process runs in).
PROTECTED_SERVICES = frozenset({
    "ssh.service", "sshd.service", "dbus.service", "dbus-broker.service",
    "NetworkManager.service", "networking.service", "network.service", "wpa_supplicant.service",
    "auditd.service", "rsyslog.service", "cron.service", "crond.service", "polkit.service",
    "getty.target", "init.scope",
})
PROTECTED_SERVICE_PREFIXES = (
    "systemd-", "satark-", "ssh", "dbus", "getty", "serial-getty@", "user@", "user-runtime-dir@",
)

# --- timing budget shared by the root daemon and the sensor agent ---------------------
# The agent must wait clearly longer than the daemon's slowest possible action, or it
# reports "unknown" for an action that is still running (finding 5 of the 2026-12-13 review).
TERM_GRACE_SECONDS = 5.0
KILL_GRACE_SECONDS = 3.0
SYSTEMCTL_QUERY_TIMEOUT_SECONDS = 15
SYSTEMCTL_STOP_TIMEOUT_SECONDS = 90
QUARANTINE_IO_BUDGET_SECONDS = 60
LEDGER_IO_SLACK_SECONDS = 10
KILL_WORST_CASE_SECONDS = TERM_GRACE_SECONDS + KILL_GRACE_SECONDS + 2  # polling and /proc reads
STOP_WORST_CASE_SECONDS = 2 * SYSTEMCTL_QUERY_TIMEOUT_SECONDS + SYSTEMCTL_STOP_TIMEOUT_SECONDS  # show, stop, is-active
DAEMON_WORST_CASE_SECONDS = LEDGER_IO_SLACK_SECONDS + max(
    KILL_WORST_CASE_SECONDS, STOP_WORST_CASE_SECONDS, QUARANTINE_IO_BUDGET_SECONDS)  # 130 s
AGENT_SOCKET_TIMEOUT_SECONDS = 300  # > 2x the daemon's worst case

# Never quarantined from, whatever the configured roots say.
FORBIDDEN_PATH_PREFIXES = (
    "/proc/", "/sys/", "/dev/", "/run/", "/boot/", "/etc/", "/usr/", "/bin/", "/sbin/",
    "/lib/", "/lib32/", "/lib64/", "/libx32/", "/var/lib/satark-firstlight", "/opt/satark-firstlight/",
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,240}\.service")
_PROCESS_NAME = re.compile(r"[^\x00-\x1f/]{1,64}")


class EndpointPolicyError(ValueError):
    """A safe, user-displayable reason an endpoint action is refused."""


def _int(value: Any, label: str, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise EndpointPolicyError(f"{label} must be a whole number between {low} and {high}.")
    return value


def executable_is_protected(executable: str, extra: frozenset[str] = frozenset()) -> bool:
    """True for a protected executable or script path (as reported by the kernel)."""
    path = posixpath.normpath(executable) if executable.startswith("/") else executable
    base = posixpath.basename(path)
    return (any(path.startswith(prefix) for prefix in PROTECTED_EXECUTABLE_PREFIXES)
            or base in PROTECTED_PROCESS_NAMES or base in extra or base.startswith("systemd"))


def service_is_protected(unit: str, extra: frozenset[str] = frozenset()) -> bool:
    return unit in PROTECTED_SERVICES or unit in extra or unit.startswith(PROTECTED_SERVICE_PREFIXES)


def normalize_quarantine_path(value: Any) -> str:
    """Return the path if it is absolute, already normalised and outside forbidden areas."""
    if not isinstance(value, str) or not value or len(value) > MAX_PATH_CHARS:
        raise EndpointPolicyError("File path must be an absolute path of at most 4096 characters.")
    if any(ord(char) < 32 for char in value):
        raise EndpointPolicyError("File path must not contain control characters.")
    if not value.startswith("/") or posixpath.normpath(value) != value or value.startswith("//"):
        raise EndpointPolicyError("File path must be absolute and already normalised (no '.', '..' or repeated '/').")
    if value == "/" or any(value.startswith(prefix) or value + "/" == prefix for prefix in FORBIDDEN_PATH_PREFIXES):
        raise EndpointPolicyError("Files in system, boot or FIRSTLIGHT directories cannot be quarantined.")
    return value


def path_is_under(path: str, roots: tuple[str, ...]) -> bool:
    return any(path.startswith(root.rstrip("/") + "/") for root in roots)


def validate_kill_fields(value: dict[str, Any]) -> dict[str, Any]:
    pid = _int(value.get("pid"), "Process ID", 3, MAX_PID)
    start_ticks = _int(value.get("start_ticks"), "Process start time", 0, 2**63 - 1)
    name = value.get("process_name")
    if not isinstance(name, str) or not _PROCESS_NAME.fullmatch(name):
        raise EndpointPolicyError("Process name must be 1-64 printable characters without '/'.")
    # No protection decision here: the name is the process's self-chosen comm. The root
    # daemon decides protection from the process's systemd unit and executable instead.
    return {"pid": pid, "process_name": name, "start_ticks": start_ticks}


def validate_quarantine_fields(value: dict[str, Any]) -> dict[str, Any]:
    path = normalize_quarantine_path(value.get("path"))
    digest = value.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise EndpointPolicyError("File SHA-256 must be 64 lowercase hexadecimal characters.")
    return {"path": path, "sha256": digest}


def validate_service_fields(value: dict[str, Any]) -> dict[str, Any]:
    unit = value.get("unit")
    if not isinstance(unit, str) or not _UNIT.fullmatch(unit):
        raise EndpointPolicyError("Service must be a systemd unit name ending in '.service'.")
    if service_is_protected(unit):
        raise EndpointPolicyError(f"'{unit}' is a protected system or FIRSTLIGHT service.")
    return {"unit": unit}


FIELD_VALIDATORS = {
    KILL_PROCESS: (frozenset({"pid", "process_name", "start_ticks"}), validate_kill_fields),
    QUARANTINE_FILE: (frozenset({"path", "sha256"}), validate_quarantine_fields),
    STOP_SERVICE: (frozenset({"unit"}), validate_service_fields),
}


def validate_endpoint_payload(action: str, payload: Any) -> dict[str, Any]:
    """Validate a server-side approval payload: ``sensor_id`` plus the action's fields."""
    if action not in FIELD_VALIDATORS:
        raise EndpointPolicyError("Action is not a supported endpoint action.")
    if not isinstance(payload, dict):
        raise EndpointPolicyError("Action payload must be an object.")
    fields, validator = FIELD_VALIDATORS[action]
    if set(payload) != fields | {"sensor_id"}:
        raise EndpointPolicyError("Action payload must contain exactly: " + ", ".join(sorted(fields | {"sensor_id"})) + ".")
    sensor_id = payload.get("sensor_id")
    if not isinstance(sensor_id, str) or not _UUID.fullmatch(sensor_id.lower()):
        raise EndpointPolicyError("Endpoint action requires a valid enrolled sensor ID.")
    return {"sensor_id": sensor_id, **validator(payload)}


def identity_key(action: str, payload: dict[str, Any]) -> str:
    """What makes two requests 'the same action on the same thing' for duplicate checks."""
    if action == KILL_PROCESS:
        return f"{payload['pid']}:{payload['start_ticks']}"
    if action == QUARANTINE_FILE:
        return payload["path"]
    if action == STOP_SERVICE:
        return payload["unit"]
    return str(payload.get("ip_address", ""))


def confirmation_phrase(action: str, sensor_id: str, payload: dict[str, Any]) -> str:
    """The exact text an executor must type before the command is queued."""
    if action == KILL_PROCESS:
        return f"CONFIRM KILL_PROCESS {sensor_id} {payload['pid']}:{payload['start_ticks']}"
    if action == QUARANTINE_FILE:
        return f"CONFIRM QUARANTINE_FILE {sensor_id} {payload['sha256'][:16]}"
    if action == STOP_SERVICE:
        return f"CONFIRM STOP_SERVICE {sensor_id} {payload['unit']}"
    raise EndpointPolicyError("Action is not a supported endpoint action.")


def daemon_request(action: str, payload: dict[str, Any], command_id: str) -> dict[str, Any]:
    """The fixed-schema request the agent sends to the root daemon for an approved command."""
    fields, _ = FIELD_VALIDATORS[action]
    return {"action": action, "command_id": command_id, **{key: payload[key] for key in sorted(fields)}}
