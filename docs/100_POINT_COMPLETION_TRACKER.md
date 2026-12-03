# SATARK 100-point completion execution tracker

**Baseline:** `codex/satark-audit-fixes` at `9c38d926964f707cd25e436d5f8eae877686835b` (2026-12-03)  
**Purpose:** map the 100 product requirements to repository implementation and acceptance evidence. This is an execution ledger, not a declaration that all 100 are complete.

## Status rules

- **Implemented — automated evidence:** source and an automated regression/acceptance test exist. Re-run on the final release SHA.
- **Implemented — external verification open:** code/docs exist, but real device, provider, tenant, production or human evidence is still required.
- **Partial:** some behavior exists; the listed remaining acceptance work is not yet evidenced.
- **Not implemented / planned:** no complete product workflow or acceptance evidence is established.
- **Blocked externally:** cannot be honestly completed from repository changes alone; requires owner-controlled credentials, lab, devices, data or independent reviewers.

A source file or passing mock does not close an external acceptance gate. Statuses below are conservative and should be changed only with evidence attached.

## A. Android File Guard

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 1 | Share integration (WhatsApp, Telegram, Gmail, browsers, file managers, multi-file, revoked URI) | `MainActivity.kt`, `AndroidManifest.xml`, `tests/test_android_bridge.py`, `docs/ANDROID_DEVICE_QA.md` | Implemented — external verification open | Execute the documented single/multi-attachment matrix on real source apps; record URI grant failures and APK SHA. |
| 2 | File-format recognition independent of extension | `file_guard/engine.py`, `docs/SUPPORTED_FORMATS.md`, `tests/test_file_guard.py` | Partial | Expand and test supported Office/archive variants and malformed/unknown cases; document exact supported signatures. |
| 3 | Structural checks for malformed PE/ELF/DEX | `file_guard/structure.py`, `tests/test_file_guard_structure.py` | Implemented — automated evidence | Add adversarial boundary corpus and independently review parser bounds before release. |
| 4 | Detection coverage beyond hashes | `file_guard/agents.py`, `engine.py`, `tests/test_file_guard.py`, `tests/test_file_guard_yara.py` | Partial | Evaluate each enabled signal against a legally acquired, independent binary corpus. |
| 5 | Native Android YARA | `file_guard/agents.py`, `tests/test_file_guard_yara.py`, `android/app/build.gradle.kts` | Implemented only where runtime supports it; Android native support unverified | Prove ABI packaging, offline rule loading, memory/time limits on supported physical Android devices or explicitly mark unavailable. |
| 6 | Folder scanning and bounds | `FolderScanWorker.kt`, `tests/test_android_emulator_smoke.py`, `docs/ANDROID_DEVICE_QA.md` | Implemented — external verification open | Run nested/large folder, provider timeout, mutation, duplicate, storage exhaustion and permission-revocation tests on devices. |
| 7 | WorkManager reliability | `FolderScanWorker.kt`, `MainActivity.kt`, `docs/ANDROID_DEVICE_QA.md` | Implemented — external verification open | Record reboot, Doze, battery saver, force-stop and OEM-specific behavior; preserve best-effort wording. |
| 8 | Cancellation and recovery | `MainActivity.kt`, `FolderScanWorker.kt`, `tests/test_android_offline_contract.py` | Partial — stopped folder runs now persist examined/scanned/skipped counters and a cancellation timestamp; the app explicitly marks results partial and instructs a fresh rescan. Automatic resume from the last document is not implemented. | Verify provider interruption, revoked grants, process death and safe full rescan on physical devices; never label partial counters as a completed scan. |
| 9 | Searchable scan history and export | `file_guard/history.py`, `file_guard/report.py`, `MainActivity.kt`, `tests/test_file_guard_reports_and_evaluation.py` | Implemented — automated evidence | Verify filters, detail view, evidence verification and exports on a device with realistic history volume. |
| 10 | Physical Android acceptance | `scripts/android_emulator_smoke.py`, `scripts/android_physical_device_acceptance.py`, `tests/test_android_physical_device_acceptance.py`, `docs/ANDROID_DEVICE_QA.md` | Read-only physical-device baseline collector implemented; real device/share-flow acceptance blocked externally | Run WhatsApp/Telegram/SAF/WorkManager/performance/privacy matrix on physical ARM64 devices; attach APK SHA and operator evidence. |

## B. Detection engine and intelligence

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 11 | Unified detection pipeline | `file_guard/engine.py`, `file_guard/agents.py`, `web/src/lib/detection-engine.mjs`, `tests/test_analysis_engine.py` | Partial | Normalize cross-product result contracts and verify all supported tools preserve source/evidence/limitations. |
| 12 | Explainable findings | `file_guard/agents.py`, `web/src/lib/detection-engine.mjs`, `docs/ANALYSIS_LIMITATIONS.md` | Partial | Require rule/signal ID, severity, evidence, confidence limits and actionable next step for each finding. |
| 13 | False-positive evaluation | `scripts/evaluate_file_guard.py`, `scripts/validate_detection_corpus.py`, `tests/test_validate_detection_corpus.py`, `docs/MALWARE_CORPUS_ACQUISITION.md` | Evaluator and provenance/hash validator implemented; corpus and independent review blocked externally | Acquire terms-approved corpus, validate manifest, run holdout evaluation and publish reviewed false-positive metrics/confidence intervals. |
| 14 | False-negative evaluation | `scripts/evaluate_file_guard.py`, `scripts/validate_detection_corpus.py`, `docs/MALWARE_CORPUS_ACQUISITION.md` | Evaluation path implemented; independent malware corpus and miss review blocked externally | Add legally acquired time/family-held-out binaries and publish reviewed missed-family analysis. |
| 15 | Intelligence freshness and provenance | `file_guard/intelligence.py`, `web/src/lib/local-ioc-cache.mjs`, `scripts/import-local-ioc-cache.mjs`, `docs/LOCAL_IOC_CACHE.md` | Partial | Add operator lifecycle evidence for license, import, normalization, expiry, freshness and rollback; stale/empty must remain unavailable. |
| 16 | Versioned rule management | `firstlight_rules.py`, `web/src/lib/firstlight-engine.mjs`, `tests/test_firstlight_rules.py`, `tests/test_firstlight_js_parity.py`, `web/tests/fixtures/firstlight-parity.json`, `docs/FIRSTLIGHT_DETECTION_RULES.md` | Implemented — automated registry validation and Python/browser parity; operational review cadence remains an owner responsibility | Re-run registry and parity tests on the release SHA; review rule semantics against representative source telemetry before deployment. |
| 17 | Positive/negative/boundary rule tests | `tests/test_firstlight_rules.py`, `tests/test_file_guard_yara.py`, `tests/fixtures/yara/` | Implemented — automated evidence | Ensure each production rule ships with positive, negative and boundary fixtures. |
| 18 | Model provenance/reproducibility | `ml/training_validation.py`, `ml/models/`, `docs/MODEL_CARDS.md`, `tests/test_model_artifacts.py` | Partial | Record source hashes, split manifests, preprocessing, threshold, artifact hashes and reproducible evaluation outputs for each model. |
| 19 | Detection performance benchmarks | `scripts/benchmark_file_guard.py`, `tests/test_benchmark_file_guard.py`, `docs/DETECTION_EVALUATION.md` | Benchmark harness implemented; CI verification pending | Run against representative corpora on documented hardware; report throughput and Python allocation separately from total process RSS. |
| 20 | Honest verdict states | `file_guard/agents.py`, `file_guard/engine.py`, `docs/ANALYSIS_LIMITATIONS.md` | Implemented — automated evidence | Keep malicious match, suspicious, unknown, no-match and incomplete/unsupported states distinct in every UI/export. |

## C. FIRSTLIGHT investigation

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 21 | Alert-to-closure lifecycle | `firstlight_api.py`, `firstlight_engine.py`, `firstlight_investigation_worker.py`, `web/src/app/firstlight/` | Partial | Exercise every state transition against persistent PostgreSQL with two authorized users and restart recovery. |
| 22 | Case management | `firstlight_api.py`, `firstlight_engine.py`, `web/src/app/api/cases/`, `tests/test_firstlight_api.py` | Implemented — automated evidence | Verify assignment, priorities, tags, closure/reopen and history on the hosted persistent path. |
| 23 | Investigation tasks | `CaseTask` in `satark_backend.py`, migration `20261109_0011_case_tasks.py`, `/api/tasks`, `web/src/app/firstlight/case-task-board.tsx`, task API and UI contract tests | Task CRUD, due dates, assignment, status/priority, tenant RLS and audit history implemented; exact-head CI/live Postgres verification pending | Verify migration and RLS on PostgreSQL, then test task lifecycle with distinct real tenant roles in hosted environment. |
| 24 | Unified forensic timeline | `firstlight_engine.py`, `web/src/app/firstlight/insights.tsx`, `tests/test_firstlight_engine.py` | Partial | Verify cross-source ordering, timezone handling, filtering, annotations and pagination on large event sets. |
| 25 | IOC management | `firstlight_rules.py`, `firstlight_engine.py`, `web/src/data/local-ioc-cache.json`, `docs/LOCAL_IOC_CACHE.md` | Partial | Establish case-linked IOC CRUD, provenance, confidence, lifecycle and import/export. |
| 26 | Evidence-to-finding traceability | `firstlight_engine.py`, `tests/test_evidence_engine.py`, `web/src/components/ui/integrity-ledger.tsx` | Implemented — automated evidence | Verify each persisted finding links to source evidence, hash and timeline event in the hosted UI. |
| 27 | Case collaboration | `firstlight_api.py`, `web/src/app/api/cases/notes/`, `web/tests/case-notes-api.test.mjs` | Partial | Add/verify mentions, notifications, review requests and activity feed across distinct user identities. |
| 28 | Cross-entity case search | `web/src/lib/case-search.mjs`, `web/tests/case-search.test.mjs`, `web/src/app/firstlight/persistent-case-panel.tsx` | Workspace case-list search implemented with unit tests; server-side cross-entity search remains open | Implement tenant-scoped indexed search across evidence, IOCs, findings and reports with authorization tests. |
| 29 | Investigation templates | `web/src/lib/investigation-templates.mjs`, `web/src/app/firstlight/case-task-board.tsx`, `web/tests/investigation-templates.test.mjs` | Versioned phishing, malware, endpoint, credential and network playbooks now generate case-bound, audit-logged human review tasks; no commands or response actions are executable from a playbook | Re-run the playbook registry/UI/API task tests; add structured case metadata/questions and validate the playbook workflow with first-time analysts. |
| 30 | Closure/reopen with immutable history | `firstlight_api.py`, `firstlight_engine.py`, `tests/test_firstlight_api.py` | Partial | Require closure summary/classification/unresolved issues and prove reopening appends history without rewriting prior events. |

## D. Evidence integrity and reporting

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 31 | Chain-of-custody records | `firstlight_engine.py`, `tests/test_evidence_engine.py`, `docs/FIRSTLIGHT.md` | Partial | Verify uploader, timestamp, case, original name, size, hash and every access/action in a real multi-user environment. |
| 32 | SHA-256 integrity at boundaries | `firstlight_engine.py`, `web/src/lib/evidence-signature.mjs`, `web/tests/evidence-signature.test.mjs` | Implemented — automated evidence | Verify ingest/read/export against configured object storage and injected corruption. |
| 33 | Immutable originals | `firstlight_engine.py`, `tests/test_evidence_store.py` | Partial | Verify analysis/export never mutates stored originals; enforce retention and immutable/versioned storage policy. |
| 34 | Evidence provenance | `firstlight_engine.py`, `firstlight_ingest.py`, `firstlight_wazuh.py` | Partial | Normalize source type and source identity for Android, browser, Wazuh, upload and analyst-generated artifacts. |
| 35 | Evidence access controls | `firstlight_api.py`, `tests/test_authorization_matrix.py`, `docs/AUTHORIZATION_MATRIX.md` | Automated contract coverage; live tenant test open | Run cross-tenant negative tests with separate real non-production memberships and object IDs. |
| 36 | Storage failure/recovery | `firstlight_api.py`, `tests/test_evidence_store.py`, `tests/test_satark_isolation_and_uploads.py` | Partial | Exercise actual configured storage provider, interrupted uploads, DB/object inconsistency and process restart. |
| 37 | Professional report templates | `firstlight_engine.py`, `web/src/lib/report-snapshot-sections.mjs`, `web/src/lib/create-report-pdf.ts` | Partial | Validate executive, technical, evidence register, timeline and response sections for real persisted cases. |
| 38 | Robust PDF export | `web/src/lib/create-report-pdf.ts`, `tests/test_reports.py`, `web/tests/` | Implemented — automated evidence | Run long/Unicode/multipage reports in real browsers and verify print/readability. |
| 39 | Report authenticity manifest/signing | `web/src/lib/evidence-signature.mjs`, `web/src/lib/create-report-pdf.ts` | Partial | Bind report hash/version/case/evidence refs in a verifiable manifest; add signing/key-rotation policy. |
| 40 | Full backup/restore | `scripts/satark_backup.py`, `scripts/postgres_backup_restore_drill.py`, `docs/FIRSTLIGHT_BACKUP_RESTORE.md`, `tests/test_satark_backup.py` | Automated local/PostgreSQL drill coverage; production restore open | Perform encrypted off-host backup and isolated restore including DB, evidence, audit and response ledger; verify readback. |

## E. Wazuh and guarded response

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 41 | Real Wazuh connectivity | `firstlight_wazuh.py`, `docs/FIRSTLIGHT_WAZUH_INTEGRATION.md`, `scripts/bootstrap_wazuh_lab.sh`, `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` | Lab bootstrap and live probes exist; live connectivity blocked externally | Start owner-controlled Wazuh 4.14.x lab with trusted TLS, rotated credentials and authorized disposable agents; attach sanitized acceptance record. |
| 42 | Real alert ingestion | `firstlight_wazuh_worker.py`, `firstlight_ingest.py`, `tests/test_firstlight_wazuh_live_acceptance.py` | Code and gated acceptance harness exist; live verification open | Ingest actual lab alerts and verify provenance, hashes, tenant/case linkage and persistence. |
| 43 | Alert normalization | `firstlight_wazuh.py`, `firstlight_ingest.py`, `tests/test_firstlight_wazuh.py` | Partial | Validate schemas for representative Wazuh event families and preserve original source records. |
| 44 | Durable ingestion/checkpoint | `firstlight_wazuh_worker.py`, `tests/test_firstlight_wazuh_worker.py` | Implemented — automated evidence | Prove process-restart checkpoint continuity in the authorized lab. |
| 45 | Duplicate/delayed event handling | `firstlight_wazuh_worker.py`, `tests/test_firstlight_wazuh_worker.py` | Implemented — automated evidence | Exercise overlapping polling windows and delayed real events with restart. |
| 46 | Alert triage filters | `web/src/app/firstlight/`, `firstlight_api.py` | Partial | Verify severity/agent/rule/time/source/status/case filters against a realistic alert volume. |
| 47 | Request/approve/execute separation | `firstlight_response_api.py`, `firstlight_response_executor.py`, `tests/test_firstlight_response_api.py` | Implemented — automated evidence | Execute full separation with distinct disposable lab identities; ensure no single identity can bypass. |
| 48 | Endpoint response execution | `firstlight_response_api.py`, `firstlight_response_executor.py`, `integrations/response_actions.py`, `scripts/install_wazuh_agent_response.sh`, `scripts/install_wazuh_manager_response.sh`, `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` | Guarded execution code and install scripts exist; actual action/reversal blocked externally | Execute controlled IP block only against a dedicated test-client IP on a disposable agent; prove endpoint state and TTL/manual reversal with four identities. |
| 49 | Reversal/recovery | `firstlight_response_executor.py`, `tests/test_firstlight_response_executor.py` | Partial / live evidence open | Test TTL, manual reversal, uncertain result, lost connectivity and operator recovery in lab. |
| 50 | Response operations monitoring | `firstlight_response_api.py`, `web/src/app/firstlight/live-response-panel.tsx` | Partial | Surface pending/expired/unknown/failed-reversal/verification states from durable ledger with alerts. |

## F. Browser tools and web application

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 51 | Unified analysis UX/contracts | `web/src/app/{investigate,url,image-review,qr,pdf-review,media-review}/`, `web/src/lib/detection-engine.mjs` | Partial | Complete consistency audit of result layout, source evidence, limitations and next steps. |
| 52 | Explicit analysis lifecycle states | `web/src/app/`, `web/src/lib/local-analysis.mjs`, `web/tests/document-media-contract.test.mjs` | Partial | Verify queued/running/completed/failed/cancelled/unsupported state and announce transitions accessibly on every tool. |
| 53 | Cancellation | `web/src/lib/local-analysis.mjs`, `web/src/app/` | Not established for every tool | Add AbortSignal propagation and cancellation UI for every long-running operation; test cleanup and retry. |
| 54 | Processing bounds | `web/src/lib/bounded-json.mjs`, `web/src/lib/read-bounded-response.mjs`, `web/src/app/api/` | Implemented — automated evidence | Audit all upload, parse, image, PDF and provider boundaries for consistent limits. |
| 55 | Actionable error handling | `web/src/app/error.tsx`, `web/src/lib/read-bounded-response.mjs`, route tests | Partial | Ensure all failures say whether data was saved, retry safety and next action. |
| 56 | Analysis-to-case integration | `web/src/app/api/findings/`, `web/src/app/api/cases/`, `web/src/app/firstlight/` | Partial | Attach every relevant tool output to existing/new case with stable evidence reference and permission checks. |
| 57 | Analysis-to-report integration | `web/src/app/api/reports/`, `web/src/lib/report-snapshot-sections.mjs` | Partial | Generate reports from each completed tool result without manually reconstructing findings. |
| 58 | Browser-only persistence resilience | `web/src/lib/local-workspace.mjs`, `web/tests/local-journey.mjs` | Implemented — automated evidence | Extend quota/corrupt IndexedDB/multi-tab/crash tests across supported browsers. |
| 59 | First-time onboarding | `web/src/app/page.tsx`, `web/src/app/tools/page.tsx`, `docs/UI_DESIGN.md` | Partial | Run five-task usability sessions with users unfamiliar with SATARK; record task success and confusion. |
| 60 | Browser compatibility | `web/tests/browser-smoke.mjs`, `.github/workflows/web-ci.yml` | Chromium coverage present; cross-engine open | Run Firefox, WebKit/Safari and Edge on supported OS/browser versions. |

## G. UI/UX and accessibility

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 61 | Single design system | `web/src/app/design-system.css`, `arcade-refresh.css`, `satark-redesign.css`, `satark-arcade-finish.css` | Implemented — automated contract evidence | Audit duplicate tokens/overrides and review all app surfaces at current head. |
| 62 | Home dashboard | `web/src/app/page.tsx`, `web/src/app/tools/page.tsx` | Partial | First-use test: user identifies purpose, available mode and next action without docs. |
| 63 | Investigation workspace | `web/src/app/firstlight/`, `web/src/app/investigate/page.tsx` | Partial | Task-based usability review of evidence, findings, timeline and next action. |
| 64 | FIRSTLIGHT command centre | `web/src/app/firstlight/page.tsx`, `persistent-case-panel.tsx`, `live-response-panel.tsx` | Partial | Validate alert queue/case/evidence/timeline/response states with real authorized backend data. |
| 65 | Navigation | `web/src/app/site-header.tsx`, `web/tests/browser-smoke.mjs` | Implemented — automated evidence | Confirm all detail routes reachable and keyboard/mobile navigation works on devices. |
| 66 | Readable typography | `web/src/app/layout.tsx`, `web/src/app/satark-redesign.css` | Implemented — automated contract evidence | Manual contrast/readability review for dense tables, evidence and long-form content. |
| 67 | Purposeful animations | `web/src/app/satark-arcade-finish.css`, `arcade-atmosphere.tsx` | Implemented — automated contract evidence | Manual motion review, reduced-motion and low-power device check. |
| 68 | Responsive layouts | `web/tests/browser-smoke.mjs` | Automated viewport coverage; physical QA open | Verify real 320/390/tablet/laptop/ultrawide devices, zoom and touch targets. |
| 69 | WCAG 2.2 AA | `web/tests/browser-smoke.mjs`, axe checks, reduced-motion tests | Partial | Manual keyboard, screen-reader, contrast and focus-order audit; document exceptions. |
| 70 | First-time usability tests | `docs/USABILITY_ACCEPTANCE_STUDY.md` | Study protocol implemented; participant sessions blocked externally | Recruit at least five unfamiliar participants, run task protocol, publish anonymized outcomes and retest fixes. |

## H. Security, privacy and architecture

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 71 | Authentication security | `firstlight_api.py`, `web/src/lib/satark-auth.ts`, auth route tests | Partial | Verify email, reset, session expiry, MFA policy and abuse controls in configured deployment. |
| 72 | Authorization matrix | `docs/AUTHORIZATION_MATRIX.md`, `tests/test_authorization_matrix.py` | Implemented — automated evidence | Validate every role/action against live non-production identities. |
| 73 | Tenant isolation | `firstlight_api.py`, `tests/test_satark_isolation_and_uploads.py`, `tests/test_satark_postgres.py` | Automated contract/integration coverage; live account test open | Execute cross-tenant API/object/export/search negatives with separate credentials and tenant-owned records. |
| 74 | API security review | `firstlight_api.py`, `web/src/app/api/`, `tests/test_url_security.py`, `tests/test_rate_limiter.py` | Partial | Complete route-by-route SSRF, CSRF, CORS, authz, injection, path, size and rate-limit review; add tests for every finding. |
| 75 | Upload security | `tests/test_satark_isolation_and_uploads.py`, `tests/test_evidence_store.py`, bounded readers | Partial | Fuzz filenames/MIME/archives/oversize/traversal and verify actual storage provider isolation. |
| 76 | Secrets management | `.env.example`, CI secret scanning, deployment docs | Partial | Review Git history, workflow logs, browser bundles, error paths, reports and production secret rotation. |
| 77 | Cryptographic review | `web/src/lib/evidence-signature.mjs`, `firstlight_engine.py`, `firstlight_response_api.py` | Partial | Formal review of signing, key storage/rotation, randomness, encryption and threat boundaries. |
| 78 | Dependency/supply-chain security | Dependabot, npm/pip audits, CodeQL workflows | Automated scans; container/license breadth open | Verify exact-head scans, container image scanning, license inventory and remediation SLA. |
| 79 | Formal threat model | `docs/ARCHITECTURE.md`, `docs/SECURITY_IMPLEMENTATION_PLAN.md` | Partial | Maintain explicit assets, actors, trust boundaries, abuse cases, mitigations and residual risks. |
| 80 | Independent security assessment | `docs/SECURITY_REVIEW_ASVS.md`, `.github/workflows/security-dast.yml`, CodeQL workflow | Review protocol and manual ZAP passive baseline added; independent assessment blocked externally | Independent reviewer maps ASVS/WSTG/MASVS, tests trust boundaries and retests findings on exact candidate SHA. |

## I. Backend, infrastructure and reliability

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 81 | Production deployment | `docs/PRODUCTION_DEPLOYMENT.md`, `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` | Deployment runbook exists; no SATARK deployment configured in connected Render workspace | Provision owner-controlled host/domain/storage after cost approval; deploy exact tested SHA and verify authenticated workflows. |
| 82 | PostgreSQL correctness | `tests/test_satark_postgres.py`, `tests/test_satark_migrations.py`, FIRSTLIGHT API CI | Implemented — automated evidence | Validate migration/rollback and concurrency against owner production-like DB. |
| 83 | Worker reliability | `firstlight_investigation_worker.py`, `firstlight_wazuh_worker.py`, worker tests | Implemented — automated evidence | Run crash/restart/retry/dead-letter tests with actual broker/storage and Wazuh lab. |
| 84 | Object storage | `firstlight_api.py`, `tests/test_evidence_store.py`, deployment docs | Partial | Exercise the configured production provider, credentials, lifecycle and recovery; no mock-only closure. |
| 85 | Backup automation | `scripts/satark_backup.py`, `scripts/run_satark_backup.sh`, `docs/PRODUCTION_BACKUPS.md` | Backup code and Restic configuration documented; off-host provider not configured | Configure an independent encrypted Restic repository, scheduler, retention, alerting and access controls in owner environment. |
| 86 | Recovery drills | `scripts/postgres_backup_restore_drill.py`, `tests/test_satark_backup.py`, `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` | Automated/local drill exists; off-host production restore blocked externally | Restore a real encrypted off-host snapshot on a separate host and verify DB/evidence/audit/tenant/ledger readback plus RPO/RTO. |
| 87 | Observability | Structured logging and health snapshots: `web/src/lib/health-snapshot.mjs`, API health routes | Partial | Add/verify production metrics, traces and correlation IDs with sensitive-data redaction. |
| 88 | Operational alerts | Deployment and health checks | Not established as complete operator alerting | Configure alert delivery and test downtime/worker/backup/storage/Wazuh/response failure notifications. |
| 89 | Performance SLOs | No complete published SLO matrix identified | Not implemented | Set and measure p95 latency, throughput, scan resource budgets and job queue age. |
| 90 | Rollback procedures | `docs/PRODUCTION_DEPLOYMENT.md`, `docs/RELEASE_CHECKLIST.md` | Partial | Perform an actual application/image/config rollback and migration recovery rehearsal. |

## J. Testing, documentation and release

| # | Requirement | Implementation / evidence | Current disposition | Closure evidence |
|---:|---|---|---|---|
| 91 | Full test suite | `.github/workflows/ci.yml`, `web-ci.yml`, `android-file-guard.yml`, `firstlight-api-ci.yml` | Current-head CI in progress at tracker creation | Require all required workflows green on one final immutable SHA; cancelled/superseded runs do not count. |
| 92 | End-to-end journeys | `web/tests/browser-smoke.mjs`, `web/tests/live-journey.mjs`, `tests/e2e_smoke.py` | Partial | Cover complete real persistence and failure paths across all major products. |
| 93 | Real integration acceptance | `scripts/accept_firstlight_wazuh_live.py`, `scripts/accept_firstlight_worker_live.py`, PostgreSQL CI | Harnesses exist; external integrations open | Test actual SMTP, storage, Wazuh and devices in approved disposable infrastructure. |
| 94 | Physical Android tests | `docs/ANDROID_DEVICE_QA.md`, `scripts/android_physical_device_acceptance.py`, `tests/test_android_physical_device_acceptance.py` | Baseline collector added; physical tests blocked externally | Execute physical device matrix and attach sanitized device/run records. |
| 95 | Security regression tests | `tests/test_authorization_matrix.py`, upload/URL/response tests, CodeQL | Implemented — automated evidence | Add regression test for each confirmed security issue and run adversarial suite on final SHA. |
| 96 | API documentation | `docs/FIRSTLIGHT_WAZUH_API.md`, `docs/SELF_HOSTED_BACKEND.md`, API schema routes | Partial | Publish versioned endpoint schemas, auth, bounds, errors, examples and compatibility policy. |
| 97 | Operator documentation | `docs/PRODUCTION_DEPLOYMENT.md`, `docs/FIRSTLIGHT_BACKUP_RESTORE.md`, runbooks | Partial | Validate fresh install/upgrade/troubleshoot/backup/restore/incident/rollback from clean host. |
| 98 | User documentation | `android/README.md`, `docs/OFFLINE_FILE_GUARD.md`, web onboarding | Partial | Have non-developers follow guides without assistance and update unclear steps. |
| 99 | Release provenance | GitHub workflows and release docs; no current signed release evidence confirmed | Partial | Produce signed APK/container/web artifacts, SHA-256 checksums, SBOM and provenance attestation for release SHA. |
| 100 | Independent final acceptance | `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md`, `docs/SECURITY_REVIEW_ASVS.md`, `docs/USABILITY_ACCEPTANCE_STUDY.md` | Acceptance protocol documented; no independent sign-off | Independent operator installs exact release, follows docs, runs core workflows and signs off recorded evidence. |

## Added acceptance tooling (current branch work)

- `scripts/android_physical_device_acceptance.py` collects a privacy-minimized baseline from one physical device. It explicitly leaves real share/SAF/WorkManager checks pending.
- `scripts/validate_detection_corpus.py` checks dataset provenance fields, independent-label declaration, split metadata, duplicate hashes and per-sample SHA-256. It does not validate the truth of labels or license terms.
- FIRSTLIGHT saved cases now have a tested client-side search across title, case ID, status, severity and assignee; this is not yet indexed server-side search across evidence/IOCs/findings/reports.
- FIRSTLIGHT now has tenant-scoped case tasks with audited create/update, assignee membership checks, due dates, status/priority and a workspace UI. PostgreSQL migration/RLS and exact-head CI still require verification.
- `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` gives exact procedures for physical Android, Wazuh response, tenant/object storage, malware corpus, production restore and independent review.
- `docs/SECURITY_REVIEW_ASVS.md` and `docs/USABILITY_ACCEPTANCE_STUDY.md` define external review protocols.
- `.github/workflows/security-dast.yml` adds a manual ZAP passive baseline against an ephemeral production Next.js build. It is not an authenticated penetration test.

## Exact-head CI snapshot at tracker creation

For `9c38d926964f707cd25e436d5f8eae877686835b`:

- **Passed:** FIRSTLIGHT API CI, CodeQL, Phase 0 inventory, general CI (including Next.js web validation, production browser/accessibility smoke and validation jobs).
- **Still running:** Web CI frontend job; Android APK build. Android offline Python engine tests had passed.
- These are point-in-time GitHub Actions observations, not a production-readiness decision. Refresh before release.

## External acceptance blockers that code changes cannot honestly replace

1. Physical supported Android devices and source-app sharing permissions.
2. Authorized Wazuh 4.14.x lab, disposable agents, trusted TLS and rotated credentials.
3. Distinct real tenant identities and a production-like object-storage provider.
4. Independent labelled/licensed binary corpus and human-reviewed false-positive/miss analysis.
5. Owner-controlled production secrets, DNS/TLS, durable storage, monitoring and backup retention.
6. Independent usability and security reviewers.

## Change-control rule

Do not mark a row complete because a UI exists, a mock passes, a workflow is skipped, or documentation says it should work. Attach a test name, exact commit SHA, environment, result and (where appropriate) operator evidence. Keep live response disabled until the Wazuh approval/execution/reversal gates are accepted. Keep production status **NO-GO** until every applicable external gate is closed.
