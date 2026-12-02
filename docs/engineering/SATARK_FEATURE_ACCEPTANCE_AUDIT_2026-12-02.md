# SATARK feature acceptance audit — 2026-12-02

## Result

This is a code and local-test acceptance snapshot, not a release certification.
The baseline checkout was clean on `codex/satark-audit-fixes` at
`3b6710fe472d71f94ab863fdb48f26a516ee2074`. The audit changes are tracked in
the branch history. No production credentials, customer data, real malware,
live Wazuh endpoints, or external side effects were used.

## Fixes made in this pass

| Finding | Evidence and change | Regression evidence |
| --- | --- | --- |
| SQLite backup code relied on `with connection` to close handles. That context manager only commits/rolls back; open handles then prevented temporary-file rename/cleanup on Windows. | Explicitly close source, destination, and verification connections in `scripts/satark_backup.py`. SQLite fixture/test connections now close deterministically too. | `tests/test_satark_backup.py`: backup/restore and response-ledger cases passed on Windows; symlink test skipped only because this host lacks symlink privilege. |
| The five model training scripts could proceed with a split that did not contain both binary classes, leading to unclear failures or invalid threshold/metric calculations. | Added `ml/training_validation.py` and invoked it in URL, message, email, PDF, and image trainers before feature-vectorizer/model fitting. Imports support both documented direct-script and package invocation. | `tests/test_ml_training_validation.py` covers valid/empty/single-class/invalid labels and verifies each trainer calls the guard before `.fit()`. All five `--help` commands ran directly. No model was retrained. |
| SQLite audit tests and symlink tests assumed Unix-like handle cleanup and symlink privileges. | Test connections now close; symlink-only tests skip narrowly on Windows `WinError 1314`. Backup POSIX mode-bit assertions are not applied on Windows. | Audit, backup, and native-sensor tests pass or skip on the specific unavailable Windows capability. Windows NTFS ACL privacy is still unverified. |
| Backup documentation described POSIX mode bits without a Windows ACL caveat. | Clarified the Windows ACL requirement in `docs/SELF_HOSTED_BACKEND.md`. | Documentation-only correction; Windows ACL acceptance remains an operator gate. |
| The opt-in hosted browser journey saved screenshots under a hard-coded `/tmp/claude-0/audit` path and did not close its browser or temp fixture if an assertion failed. | Uses a created, configurable `SATARK_WEB_ARTIFACTS` directory and closes browser/temp files in `finally`. | A new regression contract test covers portable artifacts and cleanup; script syntax and focused tests pass. The hosted workflow itself was not run because it creates durable users, cases, uploaded evidence, and investigations in the configured backend. |
| QR, PDF and video file pickers remained editable while a long-running decode/extraction/sampling operation was using the selected file; late media metadata/errors could also overwrite the new selection state. | Disable those pickers during processing and ignore metadata/error events whose source no longer matches the selected video. | QR/document/media contract tests assert the processing guards; all web tests and typecheck pass. |
| Classroom cleared the visible summary even if `sessionStorage.removeItem` failed, falsely indicating stored session data had been erased. | `clearLog` now reports storage failure; the UI keeps the data visible and reports that it was not removed. | `session-log.test.mjs` covers both successful removal and throwing storage implementations. |
| Reports hid the session analysis and reset export state even when the browser rejected `sessionStorage.removeItem`. | Shared `removeSessionValue` reports storage failure; the reports page retains the analysis and exposes an alert without claiming deletion. | Unit test covers accepted/rejected removal; local Chrome browser smoke verifies retained result/export state after a simulated storage denial. |

## Feature-by-feature status

| Area | Local evidence | Status and remaining acceptance |
| --- | --- | --- |
| Home and capability directory | Browser route/accessibility smoke in CI; route and service-readiness contract tests. | UI/navigation verified. Readiness only describes configured capabilities; deployment connectivity still needs operator verification. |
| Local investigation and URL review | Local-analysis, URL-security, no-network, no-match, and input-bound tests; browser route smoke. | Local text/URL triage workflows verified. Their heuristic scores are not calibrated verdicts and live reputation remains unavailable unless separately configured. |
| QR investigation | Bounded file contract tests; dynamic bundled `jsQR` fallback; the local browser smoke now uploads a valid synthetic PNG with a mocked native decoder result and checks the decoded payload UI and no-navigation boundary. | UI success path and safety boundary are verified with a mock. No actual encoded QR image fixture currently proves decoder success/parity across browsers; add that before claiming decoder parity. |
| Image review | Image dimension/forensic tests, malformed-input abstention, model parity and CI route smoke. | Local metadata/hash review works. The learned image signal remains experimental and does not establish authenticity or deepfake detection. |
| PDF/text document review | Browser smoke extracts synthetic PDF text; parser bounds/marker tests; report-export browser test passed with 10 pages and mixed scripts. | Core synthetic workflow and report generation verified. Encrypted, malformed, scanned/OCR, and every PDF feature combination are not covered; OCR remains unsupported. |
| Video/media review | CI browser suite generated a synthetic WebM and verified six-frame sampling; media feature and unavailable-score tests. | Bounded local frame review verified for synthetic WebM. Audio, transcription, and forensic authenticity analysis are intentionally unsupported. Local Windows route smoke requires FFmpeg. |
| Browser-only cases, evidence, investigation and reports | Local journey runs in Web CI: create case, attach/verify file, local investigation, audit chain, workspace export tamper rejection, report/PDF digest and reload persistence. | Browser-only device storage path verified. This is not hosted synchronization or durable server storage. |
| Hosted login, workspaces and invitations | Auth/API contract tests, tenant-isolation tests, browser route smoke. | Local/API code and access boundaries covered. The hosted live browser journey remains opt-in and was not run: it creates a persistent account, case, evidence object and investigation in its target backend. Email delivery/reset-token/provider acceptance needs a configured disposable service. |
| Learn, challenge and classroom | Challenge scoring parity, progress/session-log tests, classroom browser route smoke; storage-failure clearing now tested. | Local learning flows verified. No student records or cross-device sync are provided. |
| Native sensor page and Python sensor | Parser/state/journal tests and browser route smoke. | Fixture/local file behavior covered. Real OS permissions, supported-host behavior, rotation/reboot and production endpoint tests remain open. |
| Self-hosted API, tenancy, evidence and reports | SQLite tenant-isolation integration; full backend/migration suites passed in GitHub CI. | Local and CI database paths verified. Production PostgreSQL, reverse-proxy, shared limiter, multi-instance operations and backups still require a real deployment acceptance environment. |
| FIRSTLIGHT deterministic investigation | Engine, JS parity, fixtures, worker, replay/idempotency and migration checks passed in CI. | Deterministic fixture workflow verified. This does not prove detection coverage or live source provenance. |
| Wazuh investigation and response | Mocks, API, approval and executor tests passed in CI. | No live Indexer ingestion or authorized endpoint containment/reversal was performed. Keep Wazuh response disabled except in a controlled authorized lab. |
| Android File Guard | Python bridge and offline contract tests ran. | Android Gradle/emulator/device validation unavailable here: Gradle wrapper/Gradle and `adb` are absent. SAF/share, revocation, reboot/Doze/OEM and Play acceptance remain open. |
| URL, message, email, PDF and image learned models | Artifact integrity and browser/Python inference parity tests; split guards now run before fitting. | Five checked-in JSON artifacts are small logistic-regression models, advisory only. No training/evaluation was run because `ml/.datasets` is empty and provenance/licensing/representativeness is incomplete; image dataset rights are particularly unclear. |
| AI/Ollama prototype | Configuration and service-boundary contract tests. | Separate from shipped models. No curated task corpus, selected large model, training run, or quality evaluation is available; do not present it as trained/production-ready. |
| Deployment and operational controls | Build, container, Compose and configuration checks passed in CI. | No production secrets, customer data, monitoring, retention configuration, live providers, or operator acceptance were used. |

## Commands and observed results

- `npm test` — 297 passed, 0 failed.
- `npm run typecheck` — passed.
- `npm run test:integration` — 1 passed.
- `npm run build` — passed (first sandboxed attempt hit filesystem `EPERM`; the repository-local generated build was then allowed and completed).
- `node tests/report-pdf-browser.mjs` — passed against local server/Chrome.
- `node tests/browser-smoke.mjs` — local Chrome passed route interactions through reports (including storage-denial retention), QR, and PDF, then stopped at media fixture generation because `ffmpeg` is unavailable locally. GitHub Web CI passed the complete desktop/mobile route smoke with FFmpeg.
- `node tests/report-pdf-browser.mjs` — passed locally in Chrome: 10 pages, mixed scripts/long token, digest gate, size limit, and download feedback.
- `node --test tests/hosted-deployment-doc.test.mjs` and `node --check tests/live-journey.mjs` — passed; hosted live journey not executed because it writes durable state to the configured backend.
- `node --test tests/session-log.test.mjs tests/qr-page-contract.test.mjs tests/document-media-contract.test.mjs tests/hosted-deployment-doc.test.mjs` — 17 passed.
- `python -m pytest tests -q --tb=short` — blocked during collection by missing `argon2`, missing `reportlab`, and unavailable `fcntl`.
- `python -m pytest tests -q` with those uncollectable files excluded — 368 passed, 15 skipped, 127 subtests passed. This is not a full-suite pass.
- `python -m pytest tests/test_ml_training_validation.py tests/test_model_artifacts.py -q` — 8 passed, 12 subtests passed.
- Direct `python ml/train_<task>_model.py --help` checks — URL, message, email, PDF, and image trainer CLI startup all passed. No training data was supplied.
- Focused backup/audit tests — 15 passed, 1 skipped.
- `git diff --check` — passed.
- GitHub Actions for commit `305460b788b3f4e3bc4104ba33e2f5191d3d3080`: [CI passed](https://github.com/kaustubhdua/Satark/actions/runs/46827547499), including production browser/accessibility checks; [FIRSTLIGHT API CI passed](https://github.com/kaustubhdua/Satark/actions/runs/46827547545), including dependency-backed backend and isolated PostgreSQL backup/restore checks.

## External acceptance gates

1. Install the project’s supported Python dependency set in an isolated Windows environment, including `argon2-cffi` and `reportlab`, to run the modules the local host could not collect. Port/replace the POSIX `fcntl` implementation before claiming the Wazuh response helper works on Windows.
2. Install FFmpeg and Playwright Chromium on this Windows host to reproduce the already-passing GitHub production browser/media acceptance locally.
3. Run Android Gradle build and instrumented acceptance on emulators and authorized physical devices, including interrupted shares, revocation, reboot/Doze/OEM coverage.
4. Review licensing, provenance, deduplication and representativeness for each model corpus; obtain missing datasets only from lawful, documented sources. Run source-isolated evaluation with immutable held-out fixtures and compare browser/Python extraction before replacing artifacts.
5. Validate Wazuh ingestion and response only in a disposable authorized lab; record source event provenance, replay behavior, approval binding, at-most-once behavior, uncertain outcomes, independent verification and recovery.
6. Validate PostgreSQL migration/backup/restore against an isolated disposable service with dedicated least-privilege and backup roles. Verify target-platform file ACLs, encryption, retention and restore objectives.
7. Complete deployment acceptance for production secrets, TLS/proxy headers, shared abuse limits, monitoring, recovery, privacy and accessibility with operators.
8. Run the hosted live journey only against a disposable authorized backend; it currently leaves its created account/workspace/evidence behind, so clean those records through approved administrative retention procedures afterward.

No “all features complete” claim is supported by the current evidence.
