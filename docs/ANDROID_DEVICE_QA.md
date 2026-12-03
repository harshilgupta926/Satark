# SATARK physical Android acceptance

This is a **manual, real-device gate**. Emulator success, APK compilation, static source review and the baseline collector are not substitutes for tests with WhatsApp, Telegram, Android document providers and OEM background policies.

## 1. Prepare one test device

- Use an authorized device you own or administer. Do not use a participant's personal phone without consent.
- Supported baseline: Android API 24+ on ARM64; include Android 13+ for notification permission and Android 15/16 for current target compatibility. Add at least one OEM with aggressive background restrictions.
- Install the exact release-candidate APK from the immutable CI artifact. Record its SHA-256 and the Git commit SHA.
- Use only harmless, synthetic files. Do not send real malware to WhatsApp, Telegram, email, or a personal device.
- Enable USB debugging temporarily, authorize the host, and connect one device.

Collect a read-only baseline:

```bash
python scripts/android_physical_device_acceptance.py \
  --output artifacts/android-device-baseline.json
```

The script rejects emulators, records a privacy-minimized device/build fingerprint, installed SATARK version, requested INTERNET permission state, battery/airplane-mode state, and a pending manual test matrix. It does not launch apps or modify the phone. Its output is **UNVERIFIED_MANUAL_TESTS_REQUIRED** until the operator completes the manual matrix.

## 2. Share-intent acceptance

For each source app, record the source app/version, file type, attachment count, test case ID, SATARK outcome, screenshot/video reference (redacted), and whether the original remained unchanged.

| Source | Test | Expected result |
|---|---|---|
| WhatsApp | One synthetic PDF, APK-shaped benign fixture, image and generic binary | Each attachment opens SATARK and produces one bounded scan result. |
| WhatsApp | Multiple attachments of mixed types | Every attachment is accounted for; no silent drop or duplicate scan. |
| Telegram | Single and multiple attachments | Same contract as WhatsApp. |
| Files / Downloads | Single and multiple selected files | URI permission is valid for the duration needed; errors are actionable. |
| Browser download manager | Downloaded file shared to SATARK | File is scanned locally without upload or remote reputation lookup. |
| All | Unicode, long, duplicate, missing and zero-byte names | No crash, path confusion or accidental overwrite. |
| All | Provider URI expires or access is revoked before read | Explicit failed/skipped state; never a clean/no-threat verdict. |
| All | File just below and just above 64 MiB | Below-limit file scans; above-limit file is rejected before unbounded allocation. |

Never inspect WhatsApp/Telegram databases, chat content or unrelated shared storage. Test only files deliberately selected by the operator.

## 3. SAF, worker and privacy acceptance

Follow the Storage Access Framework, WorkManager and offline/privacy sections in this document's original device matrix. Include nested folders, persisted grants after restart, revocation, cloud-provider timeout, reboot, Doze, battery saver, notification denial/grant, cancellation, 1/100/1,000-file folders, and cleanup after failures.

For every run, capture:
- scanned / examined / skipped / failed counts;
- run completion state and whether a configured limit was reached;
- elapsed time, peak RSS/PSS, battery delta and temperature;
- temporary storage before/after;
- whether airplane mode was enabled and whether any network activity was observed;
- whether the source file's SHA-256 remained unchanged.

A partial or limit-reached scan must not be described as a complete scan. Unknown/no-match is not safe.

## 4. Acceptance report

A device run is accepted only when all required test cases have a result and evidence reference, the APK hash maps to the candidate SHA, no critical crash/data-loss/privacy issue remains, and an independent reviewer signs the record. Keep failures and skipped tests visible.

The baseline collector is available at `scripts/android_physical_device_acceptance.py`. It deliberately does not provide a mechanism to mark manual checks green; acceptance is a human-observed result.
