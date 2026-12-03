#!/usr/bin/env python3
"""Collect a privacy-minimizing baseline from one connected physical SATARK device.

This tool is read-only with respect to the Android device. It does not launch
share intents, scan files, change settings, or claim that manual acceptance
steps passed. Its report is a device baseline plus an explicit pending matrix.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

PACKAGE = "com.satark.mobile"
MANUAL_CHECKS = (
    "whatsapp_single_pdf",
    "whatsapp_multiple_attachments",
    "telegram_single_and_multiple_attachments",
    "files_downloads_browser_share",
    "unicode_duplicate_long_and_zero_byte_names",
    "revoked_or_unavailable_content_uri",
    "below_and_above_64_mib_file_limit",
    "saf_nested_folder_and_persisted_grant",
    "saf_revocation_and_provider_timeout",
    "workmanager_reboot_doze_and_oem_battery",
    "airplane_mode_no_network_and_privacy",
    "large_folder_performance_memory_battery_temperature",
)


class DeviceAcceptanceError(RuntimeError):
    pass


def parse_devices(output: str) -> list[dict[str, str]]:
    devices = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        attributes = {}
        for token in parts[2:]:
            if ":" in token:
                key, value = token.split(":", 1)
                attributes[key] = value
        devices.append({"serial": serial, "state": state, **attributes})
    return devices


def parse_properties(raw: dict[str, str]) -> dict[str, str]:
    return {
        "manufacturer": raw.get("ro.product.manufacturer", "unknown"),
        "model": raw.get("ro.product.model", "unknown"),
        "device": raw.get("ro.product.device", "unknown"),
        "android_release": raw.get("ro.build.version.release", "unknown"),
        "api_level": raw.get("ro.build.version.sdk", "unknown"),
        "primary_abi": raw.get("ro.product.cpu.abi", "unknown"),
        "build_fingerprint_sha256": hashlib.sha256(
            raw.get("ro.build.fingerprint", "unknown").encode("utf-8")
        ).hexdigest(),
    }


def parse_battery(raw: str) -> dict[str, int | None]:
    values: dict[str, int | None] = {"level_percent": None, "temperature_tenths_c": None, "status": None}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        if key == "level":
            try:
                values["level_percent"] = int(value)
            except ValueError:
                pass
        elif key == "temperature":
            try:
                values["temperature_tenths_c"] = int(value)
            except ValueError:
                pass
        elif key == "status":
            try:
                values["status"] = int(value)
            except ValueError:
                pass
    return values


def _run(adb: str, serial: str | None, *args: str, timeout: int = 20) -> str:
    command = [adb]
    if serial:
        command.extend(["-s", serial])
    command.extend(args)
    try:
        completed = subprocess.run(command, check=True, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeviceAcceptanceError(f"ADB command failed: {type(exc).__name__}") from None
    return completed.stdout


def collect(adb: str = "adb", serial: str | None = None, runner: Callable | None = None) -> dict:
    invoke = runner or (lambda *args: _run(adb, serial, *args))
    devices = parse_devices(invoke("devices", "-l"))
    ready = [item for item in devices if item["state"] == "device"]
    if serial:
        ready = [item for item in ready if item["serial"] == serial]
    if len(ready) != 1:
        raise DeviceAcceptanceError("Connect exactly one authorized physical device, or select one with --serial.")
    device = ready[0]
    if device["serial"].lower().startswith(("emulator-", "localhost:")) or device.get("product", "").lower().startswith("sdk"):
        raise DeviceAcceptanceError("An emulator is not accepted as physical-device evidence.")

    property_names = (
        "ro.product.manufacturer", "ro.product.model", "ro.product.device",
        "ro.build.version.release", "ro.build.version.sdk", "ro.product.cpu.abi",
        "ro.build.fingerprint",
    )
    properties = {}
    for name in property_names:
        properties[name] = invoke("shell", "getprop", name).strip()

    package_dump = invoke("shell", "dumpsys", "package", PACKAGE)
    if f"Package [{PACKAGE}]" not in package_dump and f"Package {PACKAGE}" not in package_dump:
        raise DeviceAcceptanceError("SATARK File Guard is not installed on the connected device.")
    version_name = re.search(r"versionName=([^\s]+)", package_dump)
    version_code = re.search(r"versionCode=(\d+)", package_dump)
    requested = package_dump.split("requested permissions:", 1)[-1].split("install permissions:", 1)[0]
    internet_permission_present = "android.permission.INTERNET" in requested

    apk_path_output = invoke("shell", "pm", "path", PACKAGE)
    apk_paths = [line.split(":", 1)[1].strip() for line in apk_path_output.splitlines() if line.startswith("package:")]
    if not apk_paths:
        raise DeviceAcceptanceError("Android package manager did not return the installed APK path.")

    battery = parse_battery(invoke("shell", "dumpsys", "battery"))
    airplane = invoke("shell", "settings", "get", "global", "airplane_mode_on").strip()
    serial_hash = hashlib.sha256(device["serial"].encode("utf-8")).hexdigest()

    return {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "result": "UNVERIFIED_MANUAL_TESTS_REQUIRED",
        "device": {
            **parse_properties(properties),
            "serial_sha256": serial_hash,
            "transport": device.get("transport_id", "unknown"),
        },
        "application": {
            "package": PACKAGE,
            "version_name": version_name.group(1) if version_name else "unknown",
            "version_code": int(version_code.group(1)) if version_code else None,
            "installed_apk_paths": apk_paths,
            "internet_permission_declared": internet_permission_present,
            "privacy_check": "FAIL" if internet_permission_present else "PASS_STATIC_MANIFEST_CHECK",
        },
        "runtime": {
            "battery": battery,
            "airplane_mode_enabled": airplane == "1",
        },
        "manual_acceptance": {name: "PENDING_OPERATOR_TEST" for name in MANUAL_CHECKS},
        "limitations": [
            "This is a read-only device baseline, not a share-flow or malware-detection test.",
            "A PASS_STATIC_MANIFEST_CHECK only reports that INTERNET was not found in the package requested-permission block.",
            "Manual checks must be performed by an authorized operator and evidenced separately.",
            "The device serial is hashed; raw serial, user files, chat content and notification contents are not collected.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", help="ADB serial for one authorized physical device.")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = collect(adb=args.adb, serial=args.serial)
    except DeviceAcceptanceError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"result": report["result"], "output": str(args.output), "manual_checks": len(MANUAL_CHECKS)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
