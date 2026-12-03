# External acceptance execution runbook

**Candidate:** SATARK / FIRSTLIGHT. Use one immutable candidate SHA throughout each run.  
**Status at creation:** all six external acceptance areas below are **BLOCKED / UNVERIFIED** until real evidence is attached. This document is an execution protocol, not proof that a lab, deployment or review exists.

## Global evidence contract

Every run records: candidate SHA, UTC start/end, environment, operator/reviewer, tool versions, exact commands, exit codes, test counts, redacted logs/artifact references, and a final PASS / FAIL / BLOCKED / SKIPPED / UNVERIFIED status.

- PASS means the test actually ran, all assertions passed, and evidence is attached for that SHA.
- SKIPPED is BLOCKED for release.
- Never store API tokens, passwords, raw incident telemetry, malware binaries, private user files or customer data in GitHub issues/artifacts.
- Use disposable, isolated systems. Do not use production agents, public customer endpoints or a production tenant for destructive/response tests.
- Do not set feature flags or deployment secrets to make a check appear green.

## 1. Physical Android devices and real sharing apps

Follow [ANDROID_DEVICE_QA.md](ANDROID_DEVICE_QA.md). Install the exact APK from CI on at least two physical ARM64 devices, including an Android 13+ device and an OEM with aggressive background limits.

Start with:

```bash
python scripts/android_physical_device_acceptance.py --output artifacts/android-device-baseline.json
```

Then manually run WhatsApp single/multi, Telegram single/multi, Files/Downloads/browser share, URI revocation, SAF, WorkManager, airplane-mode, privacy and performance scenarios. The baseline script is read-only and cannot mark the manual tests passed. Attach redacted observations and APK hash to the private release evidence bundle.

**Blocked by:** physical device access, app versions/accounts, authorized operator time and independent review.

## 2. Authorized Wazuh lab and actual response/reversal

Use [FIRSTLIGHT_WAZUH_INTEGRATION.md](FIRSTLIGHT_WAZUH_INTEGRATION.md), [FIRSTLIGHT_RESPONSE_EXECUTOR.md](FIRSTLIGHT_RESPONSE_EXECUTOR.md), and [FIRSTLIGHT_LIVE_RESPONSE.md](FIRSTLIGHT_LIVE_RESPONSE.md).

1. Create an isolated Wazuh 4.14.x Manager/Indexer lab with private networking and trusted TLS. The existing `scripts/bootstrap_wazuh_lab.sh` prepares a local telemetry lab; it does not itself install the SATARK response watchdog on a systemd Linux endpoint.
2. Use a disposable Linux VM with systemd and iptables as the response agent. Install the agent and enroll it in the lab. Install the manager command definition with `scripts/install_wazuh_manager_response.sh` only after reviewing the diff and setting its explicit lab confirmation. Install the endpoint watchdog with `scripts/install_wazuh_agent_response.sh` on the disposable agent.
3. Confirm manager and agent versions, TLS SAN, least-privilege API permissions, agent status and numeric ID. Restrict manager API access to the lab network.
4. Use a dedicated test client with a known source IP under your control. Confirm that the test source is not an administrator/VPN/DNS/manager/API address and is safe to block for the short configured TTL. Do not use a public resolver, shared NAT address or production user IP.
5. Generate a harmless telemetry event and prove ingestion/checkpoint/restart first. Use `scripts/accept_firstlight_wazuh_live.py` and `scripts/accept_firstlight_worker_live.py` as their documented read-only and explicitly write-authorized probes.
6. In the authenticated FIRSTLIGHT case workspace, use four distinct lab identities: requester, approver, executor and independent verifier. Create a request bound to the exact disposable agent and test-client IP; approve it with the second identity; execute it with the third; independently inspect provider/agent state with the fourth.
7. Prove the firewall rule is present, the controlled test-client connection is blocked, and the watchdog automatically removes the rule at the configured TTL. Repeat with manual reversal and watchdog/agent restart while the rule is active. Verify recovery and out-of-band access.
8. Record Wazuh task/log references, before/after firewall state, timestamps, watchdog logs and response-ledger audit verification. An HTTP 200 or `submitted` ledger state is not proof of endpoint execution.
9. Verify expiry, replay rejection, changed parameters, duplicate concurrent request, timeout/unknown outcome, and manual reconciliation. Do not retry an ambiguous provider call.

Only after an independent lab reviewer signs the evidence may the owner set `FIRSTLIGHT_WAZUH_RESPONSE_TTL_VERIFIED=true` and consider enabling the feature in that isolated environment. Keep production response disabled until a separate security review authorizes it.

**Blocked by:** owner-controlled lab host/VM, test-client IP, Wazuh credentials/CA, four separate identities and an independent verifier.

## 3. Real tenant identities and evidence storage

SATARK's documented production architecture is self-hosted Docker + PostgreSQL + private evidence storage; it is not the unrelated Render services or archived Neon branch discovered in the connected account. Do not attach SATARK to another project's database or storage.

1. Provision a dedicated non-production SATARK environment using [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md), with separate PostgreSQL runtime and backup roles.
2. Create tenant A and tenant B with separate owner/analyst/viewer identities. Do not reuse a superuser or service-role identity as an end-user test account.
3. Configure the actual private object-storage provider used by the environment. Store credentials only in its secret manager. Verify TLS, private bucket policy, encryption, lifecycle, versioning/retention and audit logs.
4. Upload uniquely generated test evidence into tenant A and tenant B. Read, verify, export, mutate, delete, and cross-reference records as each role.
5. Prove tenant A cannot enumerate/read/write/export tenant B cases, evidence, findings, notes or reports; repeat in the other direction. Prove viewer writes fail. Test object-key guessing and presigned URL leakage.
6. Restart the API/worker and re-read each object by its authorized identity. Inject object-store timeout, missing object, corrupted bytes and database/object metadata mismatch; all must fail closed.
7. Record object IDs, hashes, storage policy evidence, identity/role matrix, HTTP status/assertion summaries and redacted audit references.

CI Postgres tests are valuable regression tests but do not replace distinct real identities and the configured object-storage provider. No SATARK Render service or Render Postgres database was present in the connected Render workspace at the time this runbook was written; no unrelated service was modified.

**Blocked by:** owner-selected host/provider, cost/retention decision, provider credentials, DNS/TLS and distinct test identities.

## 4. Independently labelled malware corpus

Use [MALWARE_CORPUS_ACQUISITION.md](MALWARE_CORPUS_ACQUISITION.md). The existing evaluator is offline; the new `scripts/validate_detection_corpus.py` validates manifest provenance and hashes before evaluation.

1. Select a corpus whose terms permit the intended research use. Record license/terms, source, collection date and labelling methodology.
2. Keep malware samples outside the Git repository and ordinary developer workstation. Use a dedicated isolated analysis host/VM, no shared folders, no auto-preview, no execution and controlled egress.
3. Include both benign and malicious binaries; keep a time-separated or family-held-out evaluation split; review overlap with training hashes/rules.
4. Have labels independently reviewed. Track source/family and deduplicate exact and near-duplicate samples.
5. Build a versioned manifest with per-sample SHA-256, label, file type, provenance and split metadata. Run the manifest validator, then `scripts/evaluate_file_guard.py`.
6. Publish per-format precision/recall/specificity/FPR/FNR, abstention/coverage, unscanned counts and confidence intervals. Include reviewed false positives and misses. Do not turn an alert/no-alert into a safe/malicious certainty claim.

**Blocked by:** approved dataset terms, safe isolated corpus storage, sufficient benign/malicious binaries, independent labelling and reviewer sign-off.

## 5. Production deployment, off-host encryption and full restore

Use [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md) and [PRODUCTION_BACKUPS.md](PRODUCTION_BACKUPS.md).

1. Select a host, domain, region, data residency, retention policy, budget and responsible operator. Confirm costs before provisioning.
2. Deploy the exact candidate SHA on an owner-controlled Linux host. Configure TLS, SMTP, PostgreSQL, private evidence storage, persistent response ledger, workers and redacted observability.
3. Use separate runtime and backup database roles. Restrict network access; never expose PostgreSQL or Wazuh Manager API publicly.
4. Provision an independent S3-compatible backup destination. Generate a Restic password and store it separately in an approved password manager/offline recovery vault. Never commit credentials.
5. Initialize Restic, start the backup scheduler, and verify a real encrypted snapshot in the remote repository.
6. On a separate recovery host, restore to an empty isolated database and evidence directory. Verify PostgreSQL rows/migrations, all evidence hashes, response ledger integrity/audit chain, tenant boundaries and authenticated application readback.
7. Measure RPO/RTO; test missing remote, wrong password, corrupted snapshot, interrupted upload and rollback. Capture the exact deployed SHA and image digests.
8. Do not point the live domain to the new stack until the owner approves the deployment and the recovery drill passes.

**Blocked by:** host/domain, SMTP, private storage, off-host backup account, secrets, cost approval and operator access. No SATARK service or Render Postgres instance was available in the connected Render workspace; no deployment was attempted.

## 6. Independent security and first-time usability reviews

Use [SECURITY_REVIEW_ASVS.md](SECURITY_REVIEW_ASVS.md) and [USABILITY_ACCEPTANCE_STUDY.md](USABILITY_ACCEPTANCE_STUDY.md).

- A reviewer who did not implement the feature must assess web/API/mobile trust boundaries, authorization, tenant isolation, evidence integrity, upload parsing, secrets, dependencies, response approval and recovery.
- Run source review, CodeQL, dependency/SBOM checks, ZAP passive baseline, OWASP ASVS/WSTG and MASVS/MASTG mapping. Active tests require explicit authorization and an isolated target.
- Retest every finding and attach the original finding, severity, affected version, fix commit, regression test and reviewer disposition.
- Recruit at least five participants unfamiliar with SATARK for moderated task-based usability testing. Use synthetic files and test tenants. Measure task completion, time, errors, help requests and post-task confidence. Include desktop, mobile, keyboard-only and screen-reader participants where possible.
- The independent reviewer, not the implementer, signs the acceptance report. Do not write “independent review passed” based on an AI/self-review or automated scanner.

**Blocked by:** external security reviewer and participant recruitment/consent. Internal automated checks can reduce risk but cannot impersonate these reviews.

## Release gate

All six areas remain release-blocking until the required evidence is attached for the exact candidate SHA. Production readiness remains **NO-GO** while any applicable gate is BLOCKED, SKIPPED or UNVERIFIED.
