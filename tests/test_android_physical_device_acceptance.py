from __future__ import annotations

import unittest

from scripts.android_physical_device_acceptance import (
    DeviceAcceptanceError,
    collect,
    parse_battery,
    parse_devices,
    parse_properties,
)


class AndroidPhysicalDeviceAcceptanceTests(unittest.TestCase):
    def test_parse_devices_and_properties(self):
        devices = parse_devices(
            "List of devices attached\n"
            "R58M123 device product:foo model:Pixel_8 transport_id:3\n"
        )
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["model"], "Pixel_8")
        props = parse_properties({
            "ro.product.manufacturer": "Google",
            "ro.product.model": "Pixel 8",
            "ro.product.device": "shiba",
            "ro.build.version.release": "16",
            "ro.build.version.sdk": "36",
            "ro.product.cpu.abi": "arm64-v8a",
            "ro.build.fingerprint": "private-fingerprint",
        })
        self.assertEqual(props["api_level"], "36")
        self.assertNotIn("private-fingerprint", str(props))

    def test_parse_battery(self):
        parsed = parse_battery("level: 82\ntemperature: 314\nstatus: 2\n")
        self.assertEqual(parsed["level_percent"], 82)
        self.assertEqual(parsed["temperature_tenths_c"], 314)
        self.assertEqual(parsed["status"], 2)

    def test_rejects_emulator(self):
        def runner(*args):
            if args == ("devices", "-l"):
                return "List of devices attached\nemulator-5554 device product:sdk_gphone64_x86_64\n"
            raise AssertionError(args)
        with self.assertRaisesRegex(DeviceAcceptanceError, "emulator"):
            collect(runner=runner)

    def test_rejects_missing_or_multiple_devices(self):
        with self.assertRaisesRegex(DeviceAcceptanceError, "exactly one"):
            collect(runner=lambda *args: "List of devices attached\n")

    def test_reports_manual_steps_as_pending_even_when_baseline_passes(self):
        def runner(*args):
            if args == ("devices", "-l"):
                return "List of devices attached\nphysical-serial device product:foo model:Pixel_8 transport_id:3\n"
            if args[:2] == ("shell", "getprop"):
                return {
                    "ro.product.manufacturer": "Google",
                    "ro.product.model": "Pixel 8",
                    "ro.product.device": "shiba",
                    "ro.build.version.release": "16",
                    "ro.build.version.sdk": "36",
                    "ro.product.cpu.abi": "arm64-v8a",
                    "ro.build.fingerprint": "fingerprint",
                }[args[2]]
            if args == ("shell", "dumpsys", "package", "com.satark.mobile"):
                return "Package [com.satark.mobile]\nversionCode=1 minSdk=24\nversionName=0.1.0\nrequested permissions:\n"
            if args == ("shell", "pm", "path", "com.satark.mobile"):
                return "package:/data/app/base.apk\n"
            if args == ("shell", "dumpsys", "battery"):
                return "level: 90\ntemperature: 300\n"
            if args == ("shell", "settings", "get", "global", "airplane_mode_on"):
                return "0"
            raise AssertionError(args)
        report = collect(runner=runner)
        self.assertEqual(report["result"], "UNVERIFIED_MANUAL_TESTS_REQUIRED")
        self.assertTrue(all(v == "PENDING_OPERATOR_TEST" for v in report["manual_acceptance"].values()))
        self.assertFalse(report["application"]["internet_permission_declared"])


if __name__ == "__main__":
    unittest.main()
