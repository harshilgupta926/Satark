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

Quarantined files can be put back with ``--restore COMMAND_ID`` (run as root).
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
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
STATE_DIR = Path("/var/lib/satark-firstlight-actions")
MAX_REQUEST_BYTES = 8192
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_RECEIPTS = 5000
TERM_GRACE_SECONDS = 5.0
KILL_GRACE_SECONDS = 3.0

ACTION_NAMES = {
    policy.KILL_PROCESS: "kill_process",
    policy.QUARANTINE_FILE: "quarantine_file",
    policy.STOP_SERVICE: "stop_service",
}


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


def read_root_private(path: str, maximum: int) -> str:
    """Read a config or state file only if it is a root-owned, private regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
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
    if action == policy.KILL_PROCESS and policy.process_is_protected(params["process_name"], config.protected_processes):
        raise ActionError(f"'{params['process_name']}' is protected on this host")
    if action == policy.STOP_SERVICE and policy.service_is_protected(params["unit"], config.protected_services):
        raise ActionError(f"'{params['unit']}' is protected on this host")
    if action == policy.QUARANTINE_FILE:
        if not config.quarantine_roots:
            raise ActionError("no quarantine_root is configured, so no file can be quarantined")
        if not policy.path_is_under(params["path"], config.quarantine_roots):
            raise ActionError("file is outside every configured quarantine_root")
    return action, params, command_id.lower()


# --- kill_process -------------------------------------------------------------------

def read_process_identity(pid: int, proc_root: Path = Path("/proc")) -> dict[str, Any] | None:
    """Name, parent, start time and executable of a live process, or None if it is gone."""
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
    try:
        for line in (base / "status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Name:"):
                name = line.partition(":")[2].strip() or name
                break
    except OSError:
        pass
    try:
        executable = os.readlink(base / "exe")
    except OSError:
        executable = ""
    return {"name": name, "ppid": int(fields[1]), "start_ticks": int(fields[19]),
            "state": fields[0], "executable": executable}


def _same_process(current: dict[str, Any] | None, params: dict[str, Any]) -> bool:
    return (current is not None and current["start_ticks"] == params["start_ticks"]
            and current["name"] == params["process_name"] and current["state"] not in ("Z", "X"))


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
    if (policy.process_is_protected(current["name"], config.protected_processes)
            or policy.executable_is_protected(current["executable"])):
        raise ActionError(f"'{current['name']}' is protected on this host")

    # A pidfd pins the exact process, so the identity checked above cannot be swapped
    # for a new process with the same PID before the signal is sent.
    pidfd = None
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            raise ActionError("the process exited before it could be signalled") from None
        if not _same_process(read_process_identity(pid, proc_root), params):
            os.close(pidfd)
            raise ActionError("PID changed identity while it was being pinned; nothing was signalled")

    def send(sig: int) -> None:
        try:
            if pidfd is not None:
                signal.pidfd_send_signal(pidfd, sig)
            else:
                os.kill(pid, sig)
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

    try:
        send(signal.SIGTERM)
        how = "SIGTERM"
        if not wait_gone(TERM_GRACE_SECONDS):
            send(signal.SIGKILL)
            how = "SIGKILL after SIGTERM was ignored"
            if not wait_gone(KILL_GRACE_SECONDS):
                raise UnverifiedChange("the process is still running after SIGKILL")
    finally:
        if pidfd is not None:
            os.close(pidfd)
    return {"status": "applied", "command_id": command_id, "action": policy.KILL_PROCESS,
            "pid": pid, "start_ticks": params["start_ticks"], "process_name": params["process_name"],
            "detail": f"Process {params['process_name']} ({pid}) ended by {how}; verified gone."}


# --- quarantine_file ----------------------------------------------------------------

def _hash_fd(fd: int, limit: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ActionError("file is larger than the 512 MiB quarantine limit")
        digest.update(chunk)
    return digest.hexdigest(), total


def _ensure_private_dir(path: Path, *, require_root: bool) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077 or (require_root and info.st_uid != 0):
        raise ActionError(f"{path} must be a root-owned directory with mode 0700")


def quarantine_file(params: dict[str, Any], command_id: str, config: Config, *,
                    state_dir: Path = STATE_DIR, require_root: bool = True) -> dict[str, Any]:
    source = params["path"]
    if os.path.realpath(source) != source:
        raise ActionError("the path goes through a symbolic link; quarantine the real path instead")
    if not policy.path_is_under(source, config.quarantine_roots):
        raise ActionError("file is outside every configured quarantine_root")
    try:
        fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        raise ActionError("the file no longer exists; nothing was moved") from None
    except OSError as exc:
        raise ActionError(f"the file could not be opened safely ({type(exc).__name__})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ActionError("only regular files can be quarantined")
        digest, size = _hash_fd(fd, policy.MAX_QUARANTINE_BYTES)
        if digest != params["sha256"]:
            raise ActionError("the file's SHA-256 does not match the approved file; nothing was moved")

        quarantine_root = state_dir / "quarantine"
        _ensure_private_dir(quarantine_root, require_root=require_root)
        target_dir = quarantine_root / command_id
        try:
            target_dir.mkdir(mode=0o700)
        except FileExistsError:
            raise ActionError("this command already has a quarantine entry; refusing to overwrite it") from None
        target = target_dir / "content"
        manifest = {
            "command_id": command_id, "original_path": source, "sha256": digest, "size": size,
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
            "mtime_ns": info.st_mtime_ns, "quarantined_at": int(time.time()),
        }
        write_json_atomic(target_dir / "manifest.json", manifest, require_root=require_root)

        current = os.lstat(source)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ActionError("the file was replaced while it was being checked; nothing was moved")
        try:
            os.rename(source, target)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise ActionError(f"the file could not be moved ({type(exc).__name__})") from None
            # Different filesystem: copy the bytes already verified, then remove the original.
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                while chunk := os.read(fd, 1024 * 1024):
                    os.write(out, chunk)
                os.fsync(out)
            finally:
                os.close(out)
            current = os.lstat(source)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                os.unlink(target)
                raise UnverifiedChange("the file was replaced during the copy; the original was left in place")
            os.unlink(source)
    finally:
        os.close(fd)

    os.chmod(target, 0o400)
    check = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        stored, _ = _hash_fd(check, policy.MAX_QUARANTINE_BYTES)
    finally:
        os.close(check)
    if stored != digest:
        raise UnverifiedChange("the quarantined copy does not match the original hash; inspect manually")
    if os.path.lexists(source):
        raise UnverifiedChange("the original path still exists after the move; inspect manually")
    return {"status": "applied", "command_id": command_id, "action": policy.QUARANTINE_FILE,
            "path": source, "sha256": digest,
            "detail": f"File moved to quarantine {command_id}; hash verified and original removed."}


def restore_quarantined(command_id: str, *, state_dir: Path = STATE_DIR, require_root: bool = True) -> str:
    """Put a quarantined file back where it came from, with its original owner and mode."""
    if str(uuid.UUID(command_id)) != command_id.lower():
        raise ActionError("command ID is invalid")
    entry = state_dir / "quarantine" / command_id
    manifest = json.loads((entry / "manifest.json").read_text(encoding="utf-8"))
    original = manifest["original_path"]
    if os.path.lexists(original):
        raise ActionError(f"{original} exists again; move it aside before restoring")
    content = entry / "content"
    fd = os.open(content, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        digest, _ = _hash_fd(fd, policy.MAX_QUARANTINE_BYTES)
    finally:
        os.close(fd)
    if digest != manifest["sha256"]:
        raise ActionError("the quarantined content no longer matches its recorded hash")
    try:
        os.rename(content, original)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        shutil.copy2(content, original)
        os.unlink(content)
    os.chmod(original, manifest["mode"])
    if require_root:
        os.chown(original, manifest["uid"], manifest["gid"])
    os.utime(original, ns=(manifest["mtime_ns"], manifest["mtime_ns"]))
    (entry / "manifest.json").rename(entry / "restored.json")
    return original


# --- stop_service -------------------------------------------------------------------

def _systemctl(*arguments: str, timeout: int = 90) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ActionError(f"systemctl could not be run ({type(exc).__name__})") from None


def stop_service(params: dict[str, Any], command_id: str, config: Config, *,
                 run: Callable[..., subprocess.CompletedProcess] = _systemctl) -> dict[str, Any]:
    unit = params["unit"]
    shown = run("show", "--property=LoadState,ActiveState", unit, timeout=15)
    properties = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
    if shown.returncode or properties.get("LoadState") != "loaded":
        raise ActionError(f"{unit} is not a loaded service on this host")
    if properties.get("ActiveState") in ("inactive", "failed"):
        raise ActionError(f"{unit} is already stopped; nothing was changed")
    stopped = run("stop", unit)
    if stopped.returncode:
        raise UnverifiedChange(f"systemctl stop {unit} failed; check the unit state")
    state = run("is-active", unit, timeout=15).stdout.strip()
    if state not in ("inactive", "failed"):
        raise UnverifiedChange(f"{unit} still reports '{state}' after stop")
    return {"status": "applied", "command_id": command_id, "action": policy.STOP_SERVICE, "unit": unit,
            "detail": f"{unit} stopped and verified {state}. It is not disabled; 'systemctl start {unit}' undoes this."}


EXECUTORS: dict[str, Callable[..., dict[str, Any]]] = {
    policy.KILL_PROCESS: kill_process,
    policy.QUARANTINE_FILE: quarantine_file,
    policy.STOP_SERVICE: stop_service,
}


# --- at-most-once receipts and IPC ---------------------------------------------------

def write_json_atomic(path: Path, payload: dict, *, require_root: bool = True) -> None:
    _ensure_private_dir(path.parent, require_root=require_root)
    fd, temporary = tempfile.mkstemp(prefix=".actions-", dir=path.parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_receipts(state_dir: Path = STATE_DIR) -> dict[str, Any]:
    path = state_dir / "receipts.json"
    if not path.exists():
        return {}
    try:
        value = json.loads(read_root_private(str(path), MAX_STATE_BYTES))
    except json.JSONDecodeError:
        raise ActionError("receipt ledger is corrupt; manual recovery is required") from None
    if not isinstance(value, dict) or not isinstance(value.get("receipts"), dict):
        raise ActionError("receipt ledger is malformed")
    return value["receipts"]


def handle_request(payload: Any, *, peer_uid: int, expected_uid: int, config: Config,
                   state_dir: Path = STATE_DIR,
                   receipts_loader: Callable[[], dict[str, Any]] | None = None,
                   receipts_writer: Callable[[dict[str, Any]], None] | None = None,
                   executors: dict[str, Callable[..., dict[str, Any]]] | None = None) -> dict[str, Any]:
    if peer_uid != expected_uid:
        raise ActionError("local IPC peer is not the sensor service account")
    action, params, command_id = validate_request(payload, config)
    load = receipts_loader or (lambda: load_receipts(state_dir))
    save = receipts_writer or (lambda value: write_json_atomic(state_dir / "receipts.json", {"receipts": value}))
    receipts = load()
    if command_id in receipts:
        prior = receipts[command_id]
        if isinstance(prior, dict) and prior.get("status") == "applied" and isinstance(prior.get("result"), dict):
            return prior["result"]
        return {"status": "unknown", "command_id": command_id,
                "detail": "A previous attempt of this command is unresolved; it will not be run again."}
    if len(receipts) >= MAX_RECEIPTS:
        for old in [key for key, value in receipts.items() if isinstance(value, dict) and value.get("status") in ("applied", "failed")]:
            if len(receipts) < MAX_RECEIPTS:
                break
            receipts.pop(old, None)
        if len(receipts) >= MAX_RECEIPTS:
            raise ActionError("receipt ledger is full of unresolved actions; manual reconciliation is required")
    receipts[command_id] = {"status": "started", "action": action, "started_at": int(time.time())}
    save(receipts)
    run = (executors or EXECUTORS)[action]
    try:
        result = run(params, command_id, config)
    except UnverifiedChange as exc:
        receipts[command_id] = {"status": "unknown", "action": action, "detail": str(exc)[:300]}
        save(receipts)
        return {"status": "unknown", "command_id": command_id, "action": action, "detail": str(exc)[:300]}
    except ActionError as exc:
        # Refused before or during the change with a clear reason: report it as failed.
        receipts[command_id] = {"status": "failed", "action": action, "detail": str(exc)[:300]}
        save(receipts)
        return {"status": "failed", "command_id": command_id, "action": action, "detail": str(exc)[:300]}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        receipts[command_id] = {"status": "unknown", "action": action, "detail": f"{type(exc).__name__}"}
        save(receipts)
        return {"status": "unknown", "command_id": command_id, "action": action,
                "detail": "The action could not be verified; inspect the endpoint before doing anything else."}
    receipts[command_id] = {"status": "applied", "action": action, "result": result}
    save(receipts)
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
                response = handle_request(payload, peer_uid=_peer_uid(connection),
                                          expected_uid=sensor_uid, config=load_config())
            except (ValueError, UnicodeDecodeError, ActionError, OSError) as exc:
                response = {"status": "failed", "detail": str(exc)[:300]}
            try:
                connection.sendall(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
            except OSError:
                pass


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--socket", default=SOCKET_PATH)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--serve", action="store_true", help="run the local IPC daemon")
    group.add_argument("--restore", metavar="COMMAND_ID", help="put a quarantined file back (run as root)")
    group.add_argument("--check-config", action="store_true", help="validate the config file and print what is enabled")
    args = parser.parse_args()
    if args.restore:
        print(f"Restored {restore_quarantined(args.restore)}")
    elif args.check_config:
        loaded = load_config()
        print("enabled: " + (", ".join(sorted(loaded.enabled)) or "nothing"))
        print("quarantine roots: " + (", ".join(loaded.quarantine_roots) or "none"))
    else:
        serve(args.socket)
