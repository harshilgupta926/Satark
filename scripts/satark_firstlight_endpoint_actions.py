#!/usr/bin/env python3
"""Root-owned FIRSTLIGHT endpoint-actions daemon: kill one process, quarantine one file,
stop one service.

Only the unprivileged sensor agent may connect, through a root-created UNIX socket.
Requests are fixed-schema JSON. Each action must be switched on in the local
root-owned config, which ships with every action off, so a server-side approval alone
never changes this host. Every command runs at most once, and each result is checked
on the host before it is reported as applied.

    enable kill_process
    enable quarantine_file
    enable stop_service
    quarantine_root /home
    quarantine_root /tmp
    protect_process postgres
    protect_service postgresql.service

Quarantined files can be put back with ``--restore COMMAND_ID`` (run as root). If the
original directory is not root-owned, or is writable by group or other, the restore is
refused; use ``--restore COMMAND_ID --restore-to DIR`` with a root-owned 0700 directory
and hand the file back by hand.

All file work is done relative to directory file descriptors opened one component at a
time from "/" with O_NOFOLLOW|O_DIRECTORY, so no path is ever re-resolved between a check
and the change it guards.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import posixpath
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

try:
    import firstlight_endpoint_policy as policy
except ImportError:  # running from a source checkout: the module lives one directory up
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import firstlight_endpoint_policy as policy

SOCKET_PATH = "/run/satark-firstlight-actions/control.sock"
CONFIG_PATH = "/etc/satark-firstlight/endpoint-actions.conf"
DROPIN_PATH = "/etc/systemd/system/satark-firstlight-actions.service.d/50-quarantine-roots.conf"
STATE_DIR = Path("/var/lib/satark-firstlight-actions")
MAX_REQUEST_BYTES = 8192
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
# Full receipts kept; finished ones beyond this are compacted to their bare command ID.
MAX_RECEIPTS = 2000
# Compacted IDs kept. When this is full, new commands are refused rather than letting an
# old command ID become runnable again.
MAX_SEEN_IDS = 50000
TERM_GRACE_SECONDS = policy.TERM_GRACE_SECONDS
KILL_GRACE_SECONDS = policy.KILL_GRACE_SECONDS

ACTION_NAMES = {
    policy.KILL_PROCESS: "kill_process",
    policy.QUARANTINE_FILE: "quarantine_file",
    policy.STOP_SERVICE: "stop_service",
}

O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
DIR_FLAGS = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
NEW_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC


class ActionError(RuntimeError):
    """A safe, displayable reason the daemon refused an action before changing anything."""


class UnverifiedChange(ActionError):
    """The host may have changed but the result could not be confirmed."""


@dataclass
class Config:
    enabled: set[str] = field(default_factory=set)
    quarantine_roots: tuple[str, ...] = ()
    protected_processes: frozenset[str] = frozenset()
    protected_services: frozenset[str] = frozenset()
    # UID of the sensor account; set by serve(). Interpreter script paths are only trusted
    # for protection when the process runs as root or as this account.
    sensor_uid: int | None = None


def read_root_private(path: str, maximum: int) -> str:
    """Read a config or state file only if it is a root-owned, private regular file."""
    flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ActionError(f"{path} is missing or unsafe") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise ActionError(f"{path} must be a root-owned regular file with mode 0600")
        if info.st_size > maximum:
            raise ActionError(f"{path} is too large")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            return handle.read(maximum + 1)[:maximum]
    except OSError as exc:
        raise ActionError(f"{path} cannot be read safely") from exc


def parse_config(text: str) -> Config:
    config = Config()
    roots: list[str] = []
    processes: set[str] = set()
    services: set[str] = set()
    for number, line in enumerate(text.splitlines(), 1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        keyword, _, value = content.partition(" ")
        value = value.strip()
        if keyword == "enable" and value in ACTION_NAMES.values():
            config.enabled.add(value)
        elif keyword == "quarantine_root":
            try:
                root = policy.normalize_quarantine_path(value)
            except policy.EndpointPolicyError as exc:
                raise ActionError(f"line {number}: quarantine_root {value!r} is not allowed: {exc}") from None
            roots.append(root)
        elif keyword == "protect_process" and value:
            processes.add(value)
        elif keyword == "protect_service" and value:
            services.add(value)
        else:
            raise ActionError(f"line {number}: unknown setting {content!r}")
    config.quarantine_roots = tuple(roots)
    config.protected_processes = frozenset(processes)
    config.protected_services = frozenset(services)
    return config


def load_config() -> Config:
    return parse_config(read_root_private(CONFIG_PATH, 16 * 1024))


def systemd_dropin(config: Config) -> str:
    """The drop-in that makes the configured quarantine roots writable under ProtectSystem=strict."""
    lines = ["# Generated by daemon.py --systemd-dropin from endpoint-actions.conf.",
             "# Regenerate it after changing any quarantine_root line, then run",
             "# systemctl daemon-reload && systemctl restart satark-firstlight-actions.service",
             "[Service]"]
    for root in config.quarantine_roots:
        if any(char.isspace() or char in '"\'\\%;' for char in root):
            raise ActionError(f"quarantine_root {root!r} contains characters systemd would interpret; rename it")
        lines.append(f"ReadWritePaths=-{root}")
    return "\n".join(lines) + "\n"


def validate_request(value: Any, config: Config) -> tuple[str, dict[str, Any], str]:
    """Return (action, fields, command_id) for a well-formed request this host allows."""
    if not isinstance(value, dict):
        raise ActionError("request must be a JSON object")
    action = value.get("action")
    if action not in policy.FIELD_VALIDATORS:
        raise ActionError("action is not supported by this daemon")
    fields, validator = policy.FIELD_VALIDATORS[action]
    if set(value) != fields | {"action", "command_id"}:
        raise ActionError("request schema is invalid")
    if ACTION_NAMES[action] not in config.enabled:
        raise ActionError(f"{ACTION_NAMES[action]} is not enabled in {CONFIG_PATH}")
    command_id = value.get("command_id")
    try:
        if not isinstance(command_id, str) or str(uuid.UUID(command_id)) != command_id.lower():
            raise ValueError
    except (ValueError, AttributeError):
        raise ActionError("command ID is invalid") from None
    try:
        params = validator(value)
    except policy.EndpointPolicyError as exc:
        raise ActionError(str(exc)) from None
    # Process protection is decided at kill time from the unit and executable, not here
    # from the self-chosen process name.
    if action == policy.STOP_SERVICE and policy.service_is_protected(params["unit"], config.protected_services):
        raise ActionError(f"'{params['unit']}' is protected on this host")
    if action == policy.QUARANTINE_FILE:
        if not config.quarantine_roots:
            raise ActionError("no quarantine_root is configured, so no file can be quarantined")
        if not policy.path_is_under(params["path"], config.quarantine_roots):
            raise ActionError("file is outside every configured quarantine_root")
    return action, params, command_id.lower()


# --- directory-fd helpers -------------------------------------------------------------

def _require_fd_relative_support() -> None:
    needed = (os.open, os.rename, os.unlink, os.stat, os.link, os.mkdir)
    if not (O_DIRECTORY and O_NOFOLLOW and all(function in os.supports_dir_fd for function in needed)
            and os.utime in os.supports_fd and hasattr(os, "fchmod")):
        raise ActionError("this platform cannot do directory-relative file operations; refusing")


def _path_components(path: str) -> list[str]:
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or posixpath.normpath(path) != path or "\x00" in path):
        raise ActionError("path must be absolute and normalised")
    return [part for part in path.split("/") if part]


def open_dir_nofollow(path: str) -> tuple[int, list[os.stat_result]]:
    """Open an absolute directory one component at a time from "/", never following a link.

    Returns the open directory fd and the fstat of every directory walked ("/" first, the
    directory itself last). Any symbolic link anywhere in the path is refused.
    """
    _require_fd_relative_support()
    components = _path_components(path)
    fd = os.open("/", DIR_FLAGS)
    try:
        chain = [os.fstat(fd)]
        for part in components:
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                raise ActionError(f"{path} does not exist") from None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                    raise ActionError(f"{path}: component {part!r} is a symbolic link or not a directory; refusing") from None
                raise ActionError(f"{path} could not be opened safely ({type(exc).__name__})") from None
            os.close(fd)
            fd = child
            chain.append(os.fstat(fd))
    except BaseException:
        os.close(fd)
        raise
    return fd, chain


def _hash_fd(fd: int, limit: int, deadline: float | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        if deadline is not None and time.monotonic() > deadline:
            raise ActionError("file I/O took longer than the quarantine time budget")
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ActionError("file is larger than the 512 MiB quarantine limit")
        digest.update(chunk)
    return digest.hexdigest(), total


def _copy_fd(source: int, target: int, deadline: float | None = None) -> str:
    """Copy all bytes from source to target and return the SHA-256 of what was written."""
    digest = hashlib.sha256()
    total = 0
    os.lseek(source, 0, os.SEEK_SET)
    while True:
        if deadline is not None and time.monotonic() > deadline:
            raise ActionError("file I/O took longer than the quarantine time budget")
        chunk = os.read(source, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > policy.MAX_QUARANTINE_BYTES:
            raise ActionError("file is larger than the 512 MiB quarantine limit")
        digest.update(chunk)
        view = memoryview(chunk)
        while view:
            written = os.write(target, view)
            view = view[written:]
    os.fsync(target)
    return digest.hexdigest()


def _write_json_at(dir_fd: int, name: str, payload: dict) -> None:
    temporary = f".tmp-{secrets.token_hex(8)}"
    fd = os.open(temporary, NEW_FILE_FLAGS, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _ensure_private_dir(path: Path, *, require_root: bool) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077 or (require_root and info.st_uid != 0):
        raise ActionError(f"{path} must be a root-owned directory with mode 0700")


def _open_private_dir(path: Path, *, require_root: bool) -> int:
    fd, chain = open_dir_nofollow(str(path))
    info = chain[-1]
    owner = 0 if require_root else os.geteuid()
    if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != owner:
        os.close(fd)
        raise ActionError(f"{path} must be a root-owned directory with mode 0700")
    return fd


# --- kill_process -------------------------------------------------------------------

def read_process_identity(pid: int, proc_root: Path = Path("/proc")) -> dict[str, Any] | None:
    """Name, parent, start time, effective UID and executable of a live process, or None."""
    base = proc_root / str(pid)
    try:
        stat_text = (base / "stat").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return None
        raise ActionError("process state could not be read") from None
    head, _, tail = stat_text.rpartition(")")
    fields = tail.split()
    if not head or len(fields) < 20:
        raise ActionError("process state is malformed")
    name = head.partition("(")[2]
    euid = None
    try:
        for line in (base / "status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Name:"):
                name = line.partition(":")[2].strip() or name
            elif line.startswith("Uid:"):
                values = line.partition(":")[2].split()
                if len(values) >= 2 and values[1].isdigit():
                    euid = int(values[1])
    except OSError:
        pass
    try:
        executable = os.readlink(base / "exe")
    except OSError:
        executable = ""
    return {"name": name, "ppid": int(fields[1]), "start_ticks": int(fields[19]),
            "state": fields[0], "executable": executable, "euid": euid}


def read_process_context(pid: int, proc_root: Path = Path("/proc")) -> dict[str, Any]:
    """The kernel-maintained cgroup and the argument vector of a process (best effort)."""
    base = proc_root / str(pid)
    try:
        cgroup = (base / "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        cgroup = None
    try:
        raw = (base / "cmdline").read_bytes()
        cmdline = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
    except OSError:
        cmdline = []
    return {"cgroup": cgroup, "cmdline": cmdline}


def cgroup_components(text: str | None) -> list[str] | None:
    """Path components of the process's systemd cgroup (v2 unified, else v1 name=systemd)."""
    if not text:
        return None
    path = None
    for line in text.splitlines():
        hierarchy, _, rest = line.partition(":")
        controllers, _, value = rest.partition(":")
        if hierarchy == "0" and controllers == "":
            path = value
            break
        if controllers == "name=systemd":
            path = value
    if path is None or not path.startswith("/"):
        return None
    return [part for part in path.split("/") if part]


def owning_unit(components: list[str]) -> tuple[str, list[str]] | None:
    """The unit the system manager placed the process in, and the path beneath it."""
    for index, part in enumerate(components):
        if part.endswith(".slice"):
            continue
        return part, components[index + 1:]
    return None


_INTERPRETER = re.compile(r"(python[0-9.]*|perl[0-9.]*|sh|bash|dash)")


def script_from_cmdline(cmdline: list[str]) -> str | None:
    """The script an interpreter runs, if it was given as a plain path argument."""
    for argument in cmdline[1:]:
        if argument in ("-c", "-m", "-e", "-E"):
            return None
        if argument.startswith("-"):
            continue
        return argument
    return None


def process_protection_reason(executable: str, euid: int | None, context: dict[str, Any],
                              config: Config) -> str | None:
    """Why a process must not be killed, decided from kernel-maintained facts only.

    Uses the systemd unit from /proc/PID/cgroup, the /proc/PID/exe link and, for
    interpreters run by root or the sensor account, the script path in /proc/PID/cmdline.
    The process name (comm) is never consulted: a process can set it to anything.
    """
    components = cgroup_components(context.get("cgroup"))
    if components is None:
        return "its systemd cgroup could not be read"
    found = owning_unit(components)
    if found is None:
        return "it is not inside any systemd unit"
    unit, beneath = found
    if policy.service_is_protected(unit, config.protected_services):
        # Below user@UID.service the unit names are chosen by that user, so only the
        # user manager itself (its init.scope) is protected there.
        if not (unit.startswith("user@") and beneath and beneath != ["init.scope"]):
            return f"it runs in the protected systemd unit {unit}"
    exe = executable[:-len(" (deleted)")] if executable.endswith(" (deleted)") else executable
    if policy.executable_is_protected(exe, config.protected_processes):
        return f"its executable {exe} is protected"
    trusted = {0} | ({config.sensor_uid} if config.sensor_uid is not None else set())
    if _INTERPRETER.fullmatch(posixpath.basename(exe)) and euid in trusted:
        script = script_from_cmdline(context.get("cmdline") or [])
        if script and script.startswith("/") and policy.executable_is_protected(script, config.protected_processes):
            return f"it runs the protected script {posixpath.normpath(script)}"
    return None


def _same_process(current: dict[str, Any] | None, params: dict[str, Any]) -> bool:
    return (current is not None and current["start_ticks"] == params["start_ticks"]
            and current["name"] == params["process_name"] and current["state"] not in ("Z", "X"))


def _pidfd_available() -> bool:
    return hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")


def kill_process(params: dict[str, Any], command_id: str, config: Config, *,
                 proc_root: Path = Path("/proc"), sleep: Callable[[float], None] = time.sleep,
                 own_pids: tuple[int, ...] | None = None) -> dict[str, Any]:
    pid = params["pid"]
    own = own_pids if own_pids is not None else (os.getpid(), os.getppid())
    if pid in own:
        raise ActionError("the FIRSTLIGHT daemon will not signal itself")
    current = read_process_identity(pid, proc_root)
    if current is None:
        raise ActionError("the process is no longer running; nothing was signalled")
    if not _same_process(current, params):
        raise ActionError("PID now belongs to a different process (name or start time changed); nothing was signalled")
    if current["ppid"] in (0, 2) or not current["executable"]:
        raise ActionError("kernel threads cannot be killed")
    # A pidfd pins the exact process, so the identity checked below cannot be swapped for a
    # new process with the same PID before the signal is sent. Without it, refuse.
    if not _pidfd_available():
        raise ActionError("pidfd_open is not available on this host, so the process cannot be pinned "
                          "against PID reuse; nothing was signalled")
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        raise ActionError("the process exited before it could be signalled") from None
    except OSError as exc:
        raise ActionError(f"the process could not be pinned with a pidfd ({type(exc).__name__}); nothing was signalled") from None
    try:
        current = read_process_identity(pid, proc_root)
        if not _same_process(current, params):
            raise ActionError("PID changed identity while it was being pinned; nothing was signalled")
        context = read_process_context(pid, proc_root)
        if not _same_process(read_process_identity(pid, proc_root), params):
            raise ActionError("PID changed identity while it was being inspected; nothing was signalled")
        reason = process_protection_reason(current["executable"], current["euid"], context, config)
        if reason:
            raise ActionError(f"process {pid} is protected on this host: {reason}; nothing was signalled")

        def send(sig: int) -> None:
            try:
                signal.pidfd_send_signal(pidfd, sig)
            except ProcessLookupError:
                pass

        def wait_gone(seconds: float) -> bool:
            deadline = time.monotonic() + seconds
            while True:
                if not _same_process(read_process_identity(pid, proc_root), params):
                    return True
                if time.monotonic() >= deadline:
                    return False
                sleep(0.1)

        # From the first signal on, any failure means the host may have changed: unknown.
        try:
            send(signal.SIGTERM)
            how = "SIGTERM"
            if not wait_gone(TERM_GRACE_SECONDS):
                send(signal.SIGKILL)
                how = "SIGKILL after SIGTERM was ignored"
                if not wait_gone(KILL_GRACE_SECONDS):
                    raise UnverifiedChange("the process is still running after SIGKILL")
        except UnverifiedChange:
            raise
        except Exception as exc:
            raise UnverifiedChange(f"a signal was sent but the outcome could not be confirmed ({type(exc).__name__}); "
                                   "inspect the process") from None
    finally:
        os.close(pidfd)
    return {"status": "applied", "command_id": command_id, "action": policy.KILL_PROCESS,
            "pid": pid, "start_ticks": params["start_ticks"], "process_name": params["process_name"],
            "detail": f"Process {params['process_name']} ({pid}) ended by {how}; verified gone."}


# --- quarantine_file ----------------------------------------------------------------

def _root_identities(roots: tuple[str, ...]) -> set[tuple[int, int]]:
    """(st_dev, st_ino) of every configured root reachable without following a link."""
    found = set()
    for root in roots:
        try:
            fd, chain = open_dir_nofollow(root)
        except ActionError:
            continue
        os.close(fd)
        found.add((chain[-1].st_dev, chain[-1].st_ino))
    return found


def quarantine_file(params: dict[str, Any], command_id: str, config: Config, *,
                    state_dir: Path = STATE_DIR, require_root: bool = True) -> dict[str, Any]:
    source = params["path"]
    parent_path, name = posixpath.split(source)
    if not name or name in (".", ".."):
        raise ActionError("the path does not name a file")
    deadline = time.monotonic() + policy.QUARANTINE_IO_BUDGET_SECONDS
    # Pin the parent directory; every later check and change is relative to this fd.
    parent_fd, chain = open_dir_nofollow(parent_path)
    try:
        roots = _root_identities(config.quarantine_roots)
        if not any((entry.st_dev, entry.st_ino) in roots for entry in chain):
            raise ActionError("file is outside every configured quarantine_root (checked by directory identity)")
        if hasattr(os, "fstatvfs") and os.fstatvfs(parent_fd).f_flag & getattr(os, "ST_RDONLY", 1):
            raise ActionError("the file's directory is read-only for this daemon; regenerate the quarantine-roots "
                              "drop-in (daemon.py --systemd-dropin) and restart the service")
        try:
            fd = os.open(name, FILE_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            raise ActionError("the file no longer exists; nothing was moved") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ActionError("the path is a symbolic link; quarantine the real path instead") from None
            raise ActionError(f"the file could not be opened safely ({type(exc).__name__})") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ActionError("only regular files can be quarantined")
            if info.st_nlink != 1:
                raise ActionError(f"the file has {info.st_nlink} hard links, so moving one name would leave the "
                                  "content in place; nothing was moved")
            digest, size = _hash_fd(fd, policy.MAX_QUARANTINE_BYTES, deadline)
            if digest != params["sha256"]:
                raise ActionError("the file's SHA-256 does not match the approved file; nothing was moved")

            quarantine_root = state_dir / "quarantine"
            _ensure_private_dir(quarantine_root, require_root=require_root)
            store_fd = _open_private_dir(quarantine_root, require_root=require_root)
            try:
                try:
                    os.mkdir(command_id, 0o700, dir_fd=store_fd)
                except FileExistsError:
                    raise ActionError("this command already has a quarantine entry; refusing to overwrite it") from None
                entry_fd = os.open(command_id, DIR_FLAGS, dir_fd=store_fd)
            finally:
                os.close(store_fd)
            try:
                _write_json_at(entry_fd, "manifest.json", {
                    "command_id": command_id, "original_path": source, "sha256": digest, "size": size,
                    "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                    "mtime_ns": info.st_mtime_ns, "quarantined_at": int(time.time()),
                })
                current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino) or current.st_nlink != 1:
                    raise ActionError("the file was replaced or linked while it was being checked; nothing was moved")
                try:
                    _move_into_quarantine(fd, info, digest, name, parent_fd, entry_fd, deadline)
                except UnverifiedChange:
                    raise
                except Exception as exc:
                    raise UnverifiedChange(f"the move was started but its outcome is unknown ({type(exc).__name__}); "
                                           "inspect the original directory and the quarantine entry") from None
            finally:
                os.close(entry_fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    return {"status": "applied", "command_id": command_id, "action": policy.QUARANTINE_FILE,
            "path": source, "sha256": digest,
            "detail": f"File moved to quarantine {command_id}; hash verified and original removed."}


def _move_into_quarantine(fd: int, info: os.stat_result, digest: str, name: str,
                          parent_fd: int, entry_fd: int, deadline: float) -> None:
    renamed = True
    try:
        os.rename(name, "content", src_dir_fd=parent_fd, dst_dir_fd=entry_fd)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        renamed = False
        # Different filesystem: copy the verified bytes, then remove the original name.
        out = os.open("content", NEW_FILE_FLAGS, 0o600, dir_fd=entry_fd)
        try:
            copied = _copy_fd(fd, out, deadline)
        finally:
            os.close(out)
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if copied != digest or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            os.unlink("content", dir_fd=entry_fd)
            raise UnverifiedChange("the file changed during the copy; the original was left in place")
        os.unlink(name, dir_fd=parent_fd)
    stored = os.stat("content", dir_fd=entry_fd, follow_symlinks=False)
    if not stat.S_ISREG(stored.st_mode) or stored.st_nlink != 1 or (
            renamed and (stored.st_dev, stored.st_ino) != (info.st_dev, info.st_ino)):
        raise UnverifiedChange("a different file was moved into quarantine; inspect it manually")
    check = os.open("content", FILE_FLAGS, dir_fd=entry_fd)
    try:
        os.fchmod(check, 0o400)
        stored_digest, _ = _hash_fd(check, policy.MAX_QUARANTINE_BYTES)
    finally:
        os.close(check)
    os.fsync(entry_fd)
    if stored_digest != digest:
        raise UnverifiedChange("the quarantined copy does not match the original hash; inspect manually")
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise UnverifiedChange("something exists at the original path again after the move; inspect manually")


def _read_manifest(entry_fd: int) -> dict[str, Any]:
    try:
        fd = os.open("manifest.json", FILE_FLAGS, dir_fd=entry_fd)
    except FileNotFoundError:
        raise ActionError("this quarantine entry has no manifest (already restored?)") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ActionError("quarantine manifest is not a regular file")
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        manifest = json.loads(raw[:MAX_MANIFEST_BYTES].decode("utf-8"))
        policy.normalize_quarantine_path(manifest["original_path"])
        if not all(isinstance(manifest[key], int) and not isinstance(manifest[key], bool)
                   for key in ("mode", "uid", "gid", "mtime_ns")):
            raise ValueError
        if not isinstance(manifest["sha256"], str):
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, policy.EndpointPolicyError):
        raise ActionError("quarantine manifest is malformed") from None
    return manifest


def restore_quarantined(command_id: str, *, restore_to: str | None = None, state_dir: Path = STATE_DIR,
                        require_root: bool = True) -> str:
    """Put a quarantined file back, never following a link or overwriting anything.

    The file goes back to its original directory only if that directory is reached
    without any symbolic link, is owned by root and is not writable by group or other.
    Otherwise ``restore_to`` must name a root-owned 0700 directory to restore into.
    Setuid, setgid and sticky bits are never restored.
    """
    try:
        if str(uuid.UUID(command_id)) != command_id.lower():
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise ActionError("command ID is invalid") from None
    command_id = command_id.lower()
    trusted_uid = 0 if require_root else os.geteuid()
    entry_fd = _open_private_dir(state_dir / "quarantine" / command_id, require_root=require_root)
    try:
        manifest = _read_manifest(entry_fd)
        parent_path, name = posixpath.split(manifest["original_path"])
        content_fd = os.open("content", FILE_FLAGS, dir_fd=entry_fd)
        try:
            content = os.fstat(content_fd)
            if not stat.S_ISREG(content.st_mode) or content.st_nlink != 1:
                raise ActionError("the quarantined content is not a single regular file")
            digest, _ = _hash_fd(content_fd, policy.MAX_QUARANTINE_BYTES)
            if digest != manifest["sha256"]:
                raise ActionError("the quarantined content no longer matches its recorded hash")

            if restore_to is None:
                destination = parent_path
                dest_fd, chain = open_dir_nofollow(parent_path)
                where = chain[-1]
                if where.st_uid != trusted_uid or stat.S_IMODE(where.st_mode) & 0o022:
                    os.close(dest_fd)
                    raise ActionError(
                        f"{parent_path} is not owned by root or is writable by group or other, so a restore there "
                        "could be redirected; nothing was restored. Run again with --restore-to DIR (a root-owned "
                        "0700 directory) and hand the file back yourself.")
            else:
                destination = restore_to
                dest_fd, chain = open_dir_nofollow(restore_to)
                where = chain[-1]
                if where.st_uid != trusted_uid or stat.S_IMODE(where.st_mode) & 0o077:
                    os.close(dest_fd)
                    raise ActionError("--restore-to must be a root-owned directory with mode 0700")
            try:
                mode = manifest["mode"] & 0o777  # never setuid, setgid or sticky
                restored = posixpath.join(destination, name)
                try:
                    os.link("content", name, src_dir_fd=entry_fd, dst_dir_fd=dest_fd, follow_symlinks=False)
                except FileExistsError:
                    raise ActionError(f"{restored} already exists; move it aside before restoring") from None
                except OSError as exc:
                    if exc.errno != errno.EXDEV:
                        raise ActionError(f"the file could not be restored ({type(exc).__name__})") from None
                    try:
                        out = os.open(name, NEW_FILE_FLAGS, 0o600, dir_fd=dest_fd)
                    except FileExistsError:
                        raise ActionError(f"{restored} already exists; move it aside before restoring") from None
                    try:
                        if _copy_fd(content_fd, out) != digest:
                            os.unlink(name, dir_fd=dest_fd)
                            raise ActionError("the copy did not match the recorded hash; nothing was restored")
                        _apply_attributes(out, manifest, mode, require_root)
                        os.fsync(out)
                    finally:
                        os.close(out)
                else:
                    placed = os.stat(name, dir_fd=dest_fd, follow_symlinks=False)
                    if (placed.st_dev, placed.st_ino) != (content.st_dev, content.st_ino):
                        raise UnverifiedChange(f"{restored} is not the restored file; inspect it manually")
                    _apply_attributes(content_fd, manifest, mode, require_root)
                os.fsync(dest_fd)
            finally:
                os.close(dest_fd)
        finally:
            os.close(content_fd)
        os.unlink("content", dir_fd=entry_fd)
        os.rename("manifest.json", "restored.json", src_dir_fd=entry_fd, dst_dir_fd=entry_fd)
        os.fsync(entry_fd)
    finally:
        os.close(entry_fd)
    return restored


def _apply_attributes(fd: int, manifest: dict[str, Any], mode: int, require_root: bool) -> None:
    if require_root:
        os.fchown(fd, manifest["uid"], manifest["gid"])
    os.fchmod(fd, mode)
    os.utime(fd, ns=(manifest["mtime_ns"], manifest["mtime_ns"]))


# --- stop_service -------------------------------------------------------------------

def _systemctl(*arguments: str, timeout: float) -> subprocess.CompletedProcess:
    """Run systemctl with list arguments; errors (including timeouts) propagate to the caller."""
    return subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=timeout, check=False)


def stop_service(params: dict[str, Any], command_id: str, config: Config, *,
                 run: Callable[..., subprocess.CompletedProcess] = _systemctl) -> dict[str, Any]:
    unit = params["unit"]
    try:
        shown = run("show", "--property=Id,Names,LoadState,ActiveState", "--", unit,
                    timeout=policy.SYSTEMCTL_QUERY_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError, ActionError) as exc:
        raise ActionError(f"systemctl show could not be run ({type(exc).__name__}); nothing was changed") from None
    properties = dict(line.split("=", 1) for line in (shown.stdout or "").splitlines() if "=" in line)
    if shown.returncode or properties.get("LoadState") != "loaded":
        raise ActionError(f"{unit} is not a loaded service on this host")
    canonical = properties.get("Id", "").strip()
    if not canonical.endswith(".service") or not policy._UNIT.fullmatch(canonical):
        raise ActionError(f"systemd did not report a canonical service name for {unit}; nothing was changed")
    names = {unit, canonical, *properties.get("Names", "").split()}
    protected = sorted(name for name in names if policy.service_is_protected(name, config.protected_services))
    if protected:
        raise ActionError(f"{unit} is {canonical} (names: {', '.join(sorted(names))}); {protected[0]} is protected "
                          "on this host, so nothing was changed")
    if properties.get("ActiveState") in ("inactive", "failed"):
        raise ActionError(f"{unit} is already stopped; nothing was changed")
    # From here on systemctl stop has been invoked: any failure is unknown, not failed.
    try:
        stopped = run("stop", "--", canonical, timeout=policy.SYSTEMCTL_STOP_TIMEOUT_SECONDS)
        if stopped.returncode:
            raise UnverifiedChange(f"systemctl stop {canonical} failed; check the unit state")
        state = run("is-active", "--", canonical, timeout=policy.SYSTEMCTL_QUERY_TIMEOUT_SECONDS).stdout.strip()
    except UnverifiedChange:
        raise
    except Exception as exc:
        raise UnverifiedChange(f"systemctl stop {canonical} was invoked but its outcome is unknown "
                               f"({type(exc).__name__}); check the unit state") from None
    if state not in ("inactive", "failed"):
        raise UnverifiedChange(f"{canonical} still reports '{state}' after stop")
    return {"status": "applied", "command_id": command_id, "action": policy.STOP_SERVICE, "unit": unit,
            "detail": f"{canonical} stopped and verified {state}. It is not disabled; "
                      f"'systemctl start {canonical}' undoes this."}


EXECUTORS: dict[str, Callable[..., dict[str, Any]]] = {
    policy.KILL_PROCESS: kill_process,
    policy.QUARANTINE_FILE: quarantine_file,
    policy.STOP_SERVICE: stop_service,
}


# --- at-most-once receipts and IPC ---------------------------------------------------

def write_json_atomic(path: Path, payload: dict, *, require_root: bool = True) -> None:
    _ensure_private_dir(path.parent, require_root=require_root)
    fd = os.open(str(path.parent), DIR_FLAGS) if O_DIRECTORY else None
    if fd is None or os.rename not in os.supports_dir_fd:
        raise ActionError("this platform cannot write the receipt ledger safely")
    try:
        _write_json_at(fd, path.name, payload)
    finally:
        os.close(fd)


def load_ledger(state_dir: Path = STATE_DIR) -> dict[str, Any]:
    path = state_dir / "receipts.json"
    if not path.exists():
        return {"receipts": {}, "seen": []}
    try:
        value = json.loads(read_root_private(str(path), MAX_STATE_BYTES))
    except json.JSONDecodeError:
        raise ActionError("receipt ledger is corrupt; manual recovery is required") from None
    if not isinstance(value, dict) or not isinstance(value.get("receipts"), dict):
        raise ActionError("receipt ledger is malformed")
    value.setdefault("seen", [])
    if not isinstance(value["seen"], list):
        raise ActionError("receipt ledger is malformed")
    return value


def _compact(ledger: dict[str, Any]) -> None:
    """Shrink finished receipts to bare IDs so no command ID is ever forgotten."""
    receipts, seen = ledger["receipts"], ledger["seen"]
    if len(receipts) < MAX_RECEIPTS:
        return
    finished = [key for key, value in receipts.items()
                if isinstance(value, dict) and value.get("status") in ("applied", "failed")]
    for old in finished:
        if len(receipts) < MAX_RECEIPTS or len(seen) >= MAX_SEEN_IDS:
            break
        receipts.pop(old)
        seen.append(old)
    if len(receipts) >= MAX_RECEIPTS:
        raise ActionError("receipt ledger is full (all compacted command IDs are retained so none can run again); "
                          "no new command will run until an operator reconciles and archives it")


def handle_request(payload: Any, *, peer_uid: int, expected_uid: int, config: Config,
                   state_dir: Path = STATE_DIR,
                   receipts_loader: Callable[[], dict[str, Any]] | None = None,
                   receipts_writer: Callable[[dict[str, Any]], None] | None = None,
                   executors: dict[str, Callable[..., dict[str, Any]]] | None = None) -> dict[str, Any]:
    if peer_uid != expected_uid:
        raise ActionError("local IPC peer is not the sensor service account")
    action, params, command_id = validate_request(payload, config)
    load = receipts_loader or (lambda: load_ledger(state_dir))
    save = receipts_writer or (lambda value: write_json_atomic(state_dir / "receipts.json", value))
    ledger = load()
    ledger.setdefault("receipts", {})
    ledger.setdefault("seen", [])
    receipts = ledger["receipts"]
    if command_id in receipts:
        prior = receipts[command_id]
        if isinstance(prior, dict) and prior.get("status") == "applied" and isinstance(prior.get("result"), dict):
            return prior["result"]
        return {"status": "unknown", "command_id": command_id,
                "detail": "A previous attempt of this command is unresolved; it will not be run again."}
    if command_id in set(ledger["seen"]):
        return {"status": "unknown", "command_id": command_id,
                "detail": "This command ID was already processed and its receipt archived; it will not be run again."}
    _compact(ledger)
    receipts[command_id] = {"status": "started", "action": action, "started_at": int(time.time())}
    save(ledger)
    run = (executors or EXECUTORS)[action]
    try:
        result = run(params, command_id, config)
    except UnverifiedChange as exc:
        receipts[command_id] = {"status": "unknown", "action": action, "detail": str(exc)[:300]}
        save(ledger)
        return {"status": "unknown", "command_id": command_id, "action": action, "detail": str(exc)[:300]}
    except ActionError as exc:
        # Executors raise ActionError only before their first host-changing call.
        receipts[command_id] = {"status": "failed", "action": action, "detail": str(exc)[:300]}
        save(ledger)
        return {"status": "failed", "command_id": command_id, "action": action, "detail": str(exc)[:300]}
    except Exception as exc:  # anything unexpected: the host may have changed
        receipts[command_id] = {"status": "unknown", "action": action, "detail": f"{type(exc).__name__}"}
        save(ledger)
        return {"status": "unknown", "command_id": command_id, "action": action,
                "detail": "The action could not be verified; inspect the endpoint before doing anything else."}
    receipts[command_id] = {"status": "applied", "action": action, "result": result}
    save(ledger)
    return result


def _peer_uid(connection: socket.socket) -> int:
    import struct
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1]


def serve(socket_path: str = SOCKET_PATH) -> None:
    import pwd
    if os.geteuid() != 0:
        raise SystemExit("the endpoint-actions daemon must run as root")
    sensor_uid = pwd.getpwnam("satark-sensor").pw_uid
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    os.chmod(path, 0o660)
    server.listen(4)
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            try:
                raw = b""
                while b"\n" not in raw and len(raw) <= MAX_REQUEST_BYTES:
                    chunk = connection.recv(min(1024, MAX_REQUEST_BYTES + 1 - len(raw)))
                    if not chunk:
                        break
                    raw += chunk
                if len(raw) > MAX_REQUEST_BYTES or b"\n" not in raw:
                    raise ActionError("request is oversized or incomplete")
                payload = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
                connection.settimeout(None)
                config = load_config()
                config.sensor_uid = sensor_uid
                response = handle_request(payload, peer_uid=_peer_uid(connection),
                                          expected_uid=sensor_uid, config=config)
            except (ValueError, UnicodeDecodeError, ActionError, OSError) as exc:
                response = {"status": "failed", "detail": str(exc)[:300]}
            try:
                connection.sendall(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
            except OSError:
                pass


def check_dropin(config: Config, dropin_path: str = DROPIN_PATH) -> str | None:
    """A problem with the installed quarantine-roots drop-in, or None if it is current."""
    if "quarantine_file" not in config.enabled:
        return None
    try:
        installed = Path(dropin_path).read_text(encoding="utf-8")
    except OSError:
        installed = None
    if installed != systemd_dropin(config):
        return (f"{dropin_path} does not match the configured quarantine_root lines; run "
                f"'daemon.py --systemd-dropin > {dropin_path}' then 'systemctl daemon-reload'")
    return None


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--socket", default=SOCKET_PATH)
    parser.add_argument("--restore-to", metavar="DIR",
                        help="with --restore: restore into this root-owned 0700 directory instead")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--serve", action="store_true", help="run the local IPC daemon")
    group.add_argument("--restore", metavar="COMMAND_ID", help="put a quarantined file back (run as root)")
    group.add_argument("--check-config", action="store_true", help="validate the config file and print what is enabled")
    group.add_argument("--systemd-dropin", action="store_true",
                       help="print the ReadWritePaths drop-in for the configured quarantine roots")
    args = parser.parse_args()
    if args.restore_to and not args.restore:
        parser.error("--restore-to needs --restore")
    try:
        if args.restore:
            if os.geteuid() != 0:
                raise SystemExit("--restore must run as root")
            print(f"Restored {restore_quarantined(args.restore, restore_to=args.restore_to)}")
        elif args.check_config:
            loaded = load_config()
            print("enabled: " + (", ".join(sorted(loaded.enabled)) or "nothing"))
            print("quarantine roots: " + (", ".join(loaded.quarantine_roots) or "none"))
            problem = check_dropin(loaded)
            if problem:
                raise SystemExit(problem)
        elif args.systemd_dropin:
            sys.stdout.write(systemd_dropin(load_config()))
        else:
            serve(args.socket)
    except ActionError as exc:
        raise SystemExit(f"refused: {exc}") from None
