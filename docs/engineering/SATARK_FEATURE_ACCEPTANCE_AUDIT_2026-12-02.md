# SATARK feature acceptance audit — 2026-12-02

## Result

This is a code and local-test acceptance snapshot, not a release certification.
The starting checkout was clean on `codex/satark-audit-fixes` at
`3b6710fe472d71f94ab863fdb48f26a516ee2074`. No production credentials,
customer data, real malware, live Wazuh endpoints, or external side effects
were used. The fixes below remain uncommitted in the local checkout.

## Fixes made in this pass

| Finding | Evidence and change | Regression evidence |
| --- | --- | --- |
| SQLite backup code relied on `with connection` to close handles. That context manager only commits/rolls back; open handles then prevented temporary-file rename/cleanup on Windows. | Explicitly close source, destination, and verification connections in `scripts/satark_backup.py`. SQLite fixture/test connections now close deterministically too. | `tests/test_satark_backup.py`: backup/restore and response-ledger cases passed on Windows; symlink test skipped only because this host lacks symlink privilege. |
| The five model training scripts could proceed with a split that did not contain both binary classes, leading to unclear failures or invalid threshold/metric calculations. | Added `ml/training_validation.py` and invoked it in URL, message, email, PDF, and image trainers before feature-vectorizer/model fitting. Imports support both documented direct-script and package invocation. | `tests/test_ml_training_validation.py` covers valid/empty/single-class/invalid labels and verifies each trainer calls the guard before `.fit()`. All five `--help` commands ran directly. No model was retrained. |
| SQLite audit tests and symlink tests assumed Unix-like handle cleanup and symlink privileges. | Test connections now close; symlink-only tests skip narrowly on Windows `WinError 1314`. Backup POSIX mode-bit assertions are not applied on Windows. | Audit, backup, and native-sensor tests pass or skip on the specific unavailable Windows capability. Windows NTFS ACL privacy is still unverified. |
| Backup documentation described POSIX mode bits without a Windows ACL caveat. | Clarified the Windows ACL requirement in `docs/SELF_HOSTED_BACKEND.md`. | Documentation-only correction; Windows ACL acceptance remains an operator gate. |

## Feature status from source and available tests

| Area | Local evidence | Status and remaining acceptance |
| --- | --- | --- |
| Web unit/contract workflows (URL, QR, image, PDF, local cases/reports, challenge/learning, API boundary, capability status) | `npm test`: 294 passed; `npm run typecheck`: passed; `npm run build`: passed. | Implemented code paths with automated unit/contract coverage. This does not establish threat-detection quality or hosted persistence/live-provider behavior. |
| Browser navigation and media review | Local `node tests/browser-smoke.mjs` failed when `/media-review` setup invoked missing `ffmpeg` (`spawnSync ffmpeg ENOENT`). The pushed commit’s GitHub `CI` completed successfully, including the production browser and accessibility job with FFmpeg and Chromium. | Full synthetic browser-route acceptance passed in CI; the local Windows browser route run remains blocked by the missing encoder. This does not establish threat-detection quality or live-provider behavior. |
| PDF report download | `node tests/report-pdf-browser.mjs` passed with local Next server and installed Chrome: 10 pages, mixed scripts/long token, digest gate, size limit, and download feedback. | Locally verified for this fixture. This does not prove PDF extraction handles every malformed/encrypted/large file. |
| Self-hosted SQLite tenant isolation | `npm run test:integration`: 1 passed. | Local SQLite integration path passed. PostgreSQL, reverse-proxy deployment, shared rate limiting and multi-instance behavior need service-backed acceptance. |
| Python local suites | Runnable subset: 368 passed, 15 skipped, 127 subtests passed. The pushed commit’s GitHub `CI` and `FIRSTLIGHT API CI` completed successfully, including dependency-backed unit, migration, and FIRSTLIGHT jobs. | Local Windows Python cannot collect the complete suite because `argon2` and `reportlab` are missing and `fcntl` is POSIX-only. CI provides Linux/dependency-backed coverage, but no live Wazuh or production environment acceptance. |
| Backup and restore | SQLite archive, integrity, manifest, evidence rebasing, and optional FIRSTLIGHT ledger tests pass locally. | Windows NTFS ACLs are not validated by POSIX mode assertions. PostgreSQL dump/restore, operator credentials, and restore drills remain external acceptance. Archives are not encrypted by this utility. |
| FIRSTLIGHT and Wazuh | Fixture, parity, rules, worker and mocked-response tests run in the available Python suite. | Simulation/mock evidence only. No real Indexer ingestion, checkpoint replay, endpoint containment, reversal, or independent live verification was performed. Keep Wazuh response disabled unless explicitly configured for a controlled authorized lab. |
| Android File Guard | Python bridge/offline contract tests ran; emulator/device tests were not run. | Kotlin/Gradle build and Android runtime are unverified here: Gradle wrapper/Gradle and `adb` are unavailable. Physical-device, SAF/share targets, Doze/reboot/OEM and Play acceptance remain open. |
| Shipped learned models | Artifact/parity tests ran; five checked-in JSON classifiers are small logistic-regression weight maps. | Metrics are advisory and not broad safety guarantees. No training/evaluation was run because `ml/.datasets` contains no datasets and source/license/provenance review is incomplete, especially for the image data. No large model should be trained or substituted without task-scoped, licensed data and representative held-out acceptance. |
| AI/Ollama prototype | Configuration/contract tests ran. | The prototype is separate from shipped inference. No selected large model, curated training corpus, training run, or quality evaluation is available; do not call it trained or production-ready. |
| Deployment and real operations | Build and configuration contract tests ran. | No production deployment, secrets, backups, monitoring, data-retention configuration, provider keys, Wazuh lab, or operator approval were exercised. |

## Commands and observed results

- `npm test` — 294 passed, 0 failed.
- `npm run typecheck` — passed.
- `npm run test:integration` — 1 passed.
- `npm run build` — passed (first sandboxed attempt hit filesystem `EPERM`; the repository-local generated build was then allowed and completed).
- `node tests/report-pdf-browser.mjs` — passed against local server/Chrome.
- `node tests/browser-smoke.mjs` — failed at media fixture generation because `ffmpeg` is unavailable.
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

No “all features complete” claim is supported by the current evidence.
