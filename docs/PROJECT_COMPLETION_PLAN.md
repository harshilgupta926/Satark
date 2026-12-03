# SATARK project completion plan

**Research date:** 2026-11-30  
**Baseline reviewed:** `main` at `fbd000c7cb8b52db9dcb62a47a9d4e3e30dc52a8`; the acceptance changes documented below were then made in the working tree.
**Purpose:** define what “complete” means for the features shown in the product status screenshot and for a release of the whole platform.

**Execution ledger:** use [`100_POINT_COMPLETION_TRACKER.md`](100_POINT_COMPLETION_TRACKER.md) for the 100-point repository mapping, current conservative status, test references and external closure evidence. The tracker is the operational checklist; this document remains the release-scope and definition-of-done reference.

This is a code-and-document review, not a penetration test, mobile-device certification, or fresh production deployment audit. The production snapshot in `PRODUCT_COMPLETION_AUDIT.md` is dated 2026-11-12 and is stale. A newer production smoke run for the baseline commit passed on 2026-11-29. It verified public routes, baseline headers, configuration, and synthetic local analysis. The hosted-authenticated persistence check was skipped because the deployment was detected in browser-only mode. The run confirms the baseline SHA is deployed, not that hosted case persistence or Wazuh is live.

## Completion definition

SATARK is complete for a stated release scope when every advertised workflow has a defined owner, supported configuration, useful failure state, and repeatable acceptance evidence on the exact release commit. A route rendering, a configuration template, or a passing mock is not enough to call an integration live. There is no defensible “zero loopholes” claim for security software; the achievable bar is explicit scope, adversarial review, measured coverage, and a maintained response process.

Use three separate release labels:

1. **Code complete:** the documented behavior exists, including limits, error handling, and recovery paths.
2. **Release accepted:** automated and manual acceptance evidence passes on the exact candidate SHA; supported Android devices and integrations are exercised.
3. **Production ready:** real deployment configuration, operators, monitoring, backup/restore, incident response, and rollback have been exercised. Keep this label separate from the first two.

## Screenshot feature status against this checkout

| Area | What the repository implements | What still makes it incomplete |
| --- | --- | --- |
| Triage tools and Academy | Browser-local deterministic text/URL/image/QR/PDF/media review and educational lesson/challenge/classroom pages; user-selected documents/media are processed locally within documented bounds | Complete real-browser keyboard/mobile/accessibility review; evaluate detection quality on independently labelled data; clearly retain “not a verdict” behavior; confirm each file-size/parser failure path |
| Case workspace | Browser-local storage plus an authenticated self-hosted API, tenant membership and server persistence | Recheck the current deployment, configure the API/database in the intended environment, and demonstrate multi-user negative authorization and persistence/readback on non-owner roles |
| Reports | TXT/JSON exports, persistent digest-verified report snapshots, and now a direct local PDF download path using `pdfmake` | Exercise PDF pagination/Unicode/large inputs in supported browsers; confirm saved PDF export is refused if the server digest fails; decide whether CSV is actually needed |
| Threat intelligence | Read-only offline IOC cache, freshness/provenance states and an operator-supplied local feed importer; analysis does not fetch feeds | Select an approved source and license, populate/review the feed, document update cadence and expiry, and verify match/no-match/stale/unavailable outcomes. Empty cache is an honest unavailable capability, not completed live intelligence |
| FIRSTLIGHT / human control | Durable investigation/evidence workflows and a guarded Wazuh 4.14.x response implementation with separate roles and independent verification in hosted mode | Configure the private service and authorized disposable-agent lab; test approval binding, expiry/replay, ambiguous outcomes, verification, reversal, audit, and recovery. Browser-only mode correctly cannot execute endpoint actions |
| Android File Guard | Offline scanner, selected/share-intake flow, SAF folder grants, local history and evidence report | Complete physical-device/OEM lifecycle checks and publish independently labelled detection quality metrics. A historical hash subset and emulator launch do not establish antivirus coverage |

The attached slide's Supabase and “simulated response only” labels do not describe this checkout: the current source uses a SATARK-owned self-hosted API and contains a guarded Wazuh response implementation. That code is not proof that either service is configured or live in a deployment.

## Work completed in this change

- Added a real client-generated PDF download for local report notes and the last successful session analysis.
- Added a persistent-report PDF action that fetches the saved snapshot and requires a successful server SHA-256 verification before generation.
- Used the MIT-licensed `pdfmake` 0.3.15 package with its bundled Roboto font. The generated document is text-only, client-side, and does not load report-provided images, URLs, or fonts.
- Added page numbering, generation timestamp, report limitations, bundled Roboto font, and a 300,000-character generation bound. Font coverage is not universal; verify unsupported-script handling before promising every language. JSON remains the fallback for oversized reports.
- Updated the capability directory and marked the old parity matrix as a historical baseline where it conflicts with newer implementation.
- Added a dedicated production-browser PDF acceptance test. It generates a 10-page report, checks its PDF header and trailer, parses pages and content with PDF.js, verifies the browser download confirmation, proves a saved report with a mismatched digest cannot download, and proves a digest-matched saved snapshot can download.
- Wired that acceptance test into `npm run test:browser` and the Web CI browser step. Made the Playwright smoke runner accept an explicit installed Chromium executable for local Windows runs.
- Normalized Compose fixtures to LF before contract assertions so the package suite runs on Windows checkouts as well as Linux CI.

## Verification completed for this working tree

- `npm run typecheck`: passed.
- `npm test`: 286 tests passed after the Windows newline fix.
- `npm run build`: passed using the production configuration. The initial sandboxed build could not create Next.js standalone trace directories; rerunning outside the filesystem sandbox completed successfully.
- `tests/report-pdf-browser.mjs` against the locally served production build: passed in Chrome. The local export was a valid 10-page PDF; the mocked persistent-report flow rejected a mismatched digest and downloaded a matching snapshot.
- Full `npm run test:browser`: not fully verified on this Windows host. It stops in existing media-fixture setup because FFmpeg is not installed locally. Web CI installed FFmpeg and Chromium and passed the complete desktop/mobile route suite and dedicated PDF acceptance on the published code commit.
- `python -m pytest tests`: not run successfully on this host. The available Python 3.14 environment lacks project dependencies and is Windows, while one Wazuh test imports POSIX-only `fcntl`. The Linux API and general CI suites passed on the published code commit.
- Read-only Vercel production environment inventory (secret values not requested) contains no `SATARK_API_INTERNAL_URL`, `FIRSTLIGHT_API_URL`, or `FIRSTLIGHT_API_TOKEN`. It also contains legacy Supabase variable names; current frontend source does not use them. Production persistence therefore cannot be enabled until an actual private API host and scoped credentials are provisioned and configured.

## Published acceptance evidence

The code and acceptance changes were published as commit [`195f1f8d5524444c7c626eb323fe55b0dd44f2b3`](https://github.com/kaustubhdua/Satark/commit/195f1f8d5524444c7c626eb323fe55b0dd44f2b3). Its [general CI](https://github.com/kaustubhdua/Satark/actions/runs/46323124028), [FIRSTLIGHT API CI](https://github.com/kaustubhdua/Satark/actions/runs/46323124000), [Web CI](https://github.com/kaustubhdua/Satark/actions/runs/46323124070), [CodeQL](https://github.com/kaustubhdua/Satark/actions/runs/46323124002), and [production smoke](https://github.com/kaustubhdua/Satark/actions/runs/46323191735) all passed. The matching Vercel production deployment is READY at `dpl_FXZwbYHKC1xtaiT9hvdkeADfP4mf` and serves that SHA. The production smoke's authenticated persistence step was **skipped** because the deployment is in browser-only mode, so the checks do not demonstrate hosted case storage or authenticated tenant isolation.

The generated PDF is a readable review artifact, not a cryptographically sealed file. The digest on a persistent report authenticates the retrieved snapshot against the server's stored value; it does not prove source truth, collection history, or custody. PDF output itself is not signed or independently anchored.

## Prioritized completion gates

### P0 — Make the advertised workflows dependable

1. **PDF acceptance:** verify the downloaded file opens in major desktop/mobile PDF viewers; test empty input, multi-page notes, long unbroken URLs, CJK/Indic/emoji text, quotes/markup-shaped text, and the size limit. For persistent reports, tamper the stored snapshot in an isolated test environment and prove PDF export refuses it. Keep the UI error visible when generation fails.
2. **Case lifecycle:** on a clean test environment, create account/workspace/case, add notes/evidence, reload, sign out/in, and read back the same records. Attempt cross-tenant read/write/delete/export/verify using distinct users and a non-owner database role. Include concurrent updates and retry/idempotency behavior.
3. **FIRSTLIGHT evidence:** import representative sanitized records from each supported source; retain the original-file digest, source timestamps and identifiers when present, and explicit unknowns when absent. Verify evidence, run investigation, save findings/report, reopen, and reconcile IDs/digests after a restart.
4. **Wazuh preview and response:** in a private lab with disposable allowlisted agents, exercise real read-only ingestion and restart/replay. For response, verify target/action/case/tenant/expiry binding, distinct requester/approver/executor/verifier, duplicate/replay resistance, timeout/ambiguous “unknown” behavior, independent endpoint-state checks, and reversal/recovery. Never validate containment against production endpoints.
5. **Analysis and media failure paths:** verify unsupported, malformed, encrypted, oversized and parser-timeout inputs fail closed without data loss or false “safe” status. Check QR decode does not auto-open destinations and document text is never executed or fed to external models without an explicit configured policy.
6. **Status truth:** show not configured, unavailable, stale, no match, match and live-verified as distinct states. “No match” and model output must never be presented as a clean verdict. An empty IOC cache must remain visibly unconfigured.

### P1 — Close security, durability and mobile acceptance

1. **Web/API security review:** map the web app and backend to a scoped OWASP ASVS 5.0.0 control set. Review authentication/session/CSRF, tenant authorization, file and JSON bounds, output encoding, SSRF boundaries, rate/concurrency/cost limits, secret handling, audit-log access, and security headers. Record exceptions and retest every fix.
2. **Android review:** use the current OWASP MASVS and MASTG controls as the checklist for storage, cryptography, privacy, platform permissions, data processing, and resilience. Test real Android devices across supported API levels/OEMs: share grants, SAF grant/revoke, restart, reboot, process death, Doze, large files, cancellation and cleanup. Automated tools alone are not a complete mobile review.
3. **Evidence and reports:** keep source bytes separate from normalized rows and reports; retain explicit source, time-zone, method/version, missing-field, hash and integrity meanings. Add a durable independently protected audit anchor only if the product makes tamper-evidence claims. Do not label a hash alone as chain of custody or forensic certification.
4. **Detection quality:** evaluate on a lawful, independently labelled, representative, held-out corpus with leakage-resistant splits. Publish class balance, coverage, false-positive/negative rates, abstention, data date/license, supported formats and known blind spots. Keep model scores advisory until calibrated and externally evaluated.
5. **Operations:** configure HTTPS/TLS, private API/networking, secrets and rotation, required MFA/email policy, durable volumes, shared/global abuse limits, monitoring/alerts, encrypted off-host backup, retention/deletion policy, incident owner and tested rollback. Perform an isolated restore and measure RPO/RTO before sensitive data is accepted.
6. **Supply chain:** require exact-SHA CI, CodeQL/static analysis, dependency audit, lockfile review, container/base-image pinning and SBOM/artifact provenance. Review advisories on every dependency update; a package's license and “zero vulnerabilities” install output are only one point-in-time input.

### P2 — Product and release acceptance

1. Test every primary user journey on desktop and narrow mobile, with keyboard-only use, screen reader announcements, visible focus, 200% zoom/reflow, reduced motion, color-independent states, and accessible error/retry behavior.
2. Measure performance and resource limits for large evidence files, multi-page reports, Android scans and investigation queues. Ensure cancellation and background work do not silently lose state.
3. Reconcile product pages, roadmap, README, capability registry, deployment documentation and runtime health status so a single feature has one consistent definition of local, persistent, configured, live-verified, simulated and unavailable.
4. Release against one immutable SHA. Archive CI results, manual acceptance notes, sanitized artifacts, deployment SHA, configuration snapshot (excluding secrets), restore evidence, owners, known limitations and a human go/no-go decision.

## External actions still required

These cannot be completed by changing source code alone:

- Choose a license-compatible IOC feed for the intended use and provide a reviewed feed file/source policy; no feed is bundled by design.
- Provision the self-hosted API, PostgreSQL/evidence storage, mail/MFA settings, TLS, monitoring and backup destination; configure `SATARK_API_INTERNAL_URL`, `FIRSTLIGHT_API_URL` and scoped server tokens only after those services exist and pass readiness checks.
- Supply an authorized private Wazuh lab and disposable agents; response stays disabled without that controlled acceptance.
- Supply physical Android devices/OEMs and a lawful, independently labelled evaluation corpus.
- Configure and verify authenticated flows against a hosted SATARK API; current production smoke detects browser-only mode and skips authenticated persistence reads.
- Recheck production after any later code change; the successful deployment and smoke evidence above are bound to the published code commit.

## Research basis

- OWASP ASVS 5.0.0 is a versioned basis for testing web application controls; pin requirement references to the version because identifiers can change: [ASVS overview](https://asvs.owasp.org/), [downloads](https://asvs.owasp.org/downloads/).
- OWASP MASVS groups mobile controls across storage, cryptography, authentication, network, platform, code, resilience and privacy. Its assessment guidance states automated tools alone cannot complete verification: [MASVS](https://mas.owasp.org/MASVS/), [assessment guidance](https://mas.owasp.org/MASVS/04-Assessment_and_Certification/).
- NIST SP 800-61 Rev. 3 (April 2025) integrates incident response into CSF 2.0 risk management: [NIST publication](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
- NIST SP 800-86 provides practical computer/network forensics guidance while explicitly not claiming to be an all-inclusive forensic procedure or legal advice: [NIST publication](https://csrc.nist.gov/pubs/sp/800/86/final). This supports retaining provenance and limits, not claiming certification.
- The PDF path uses [pdfmake](https://github.com/bpampuch/pdfmake), whose repository documents MIT licensing, browser use and direct download methods. The chosen version is pinned to 0.3.15; do not enable URL/image/font loading for untrusted report fields. See [client-side documentation](https://pdfmake.github.io/docs/0.3/getting-started/client-side/) and [0.3.15 changelog](https://github.com/bpampuch/pdfmake/blob/master/CHANGELOG.md).
- Current Wazuh docs describe the 4.14 API, including Active Response, and the 4.14.11 release notes document fixes to Active Response request handling. The product's tested compatibility and lab version still must be checked against its adapter before upgrading: [API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html), [4.14.11 release notes](https://documentation.wazuh.com/current/release-notes/release-4-14-11.html).
