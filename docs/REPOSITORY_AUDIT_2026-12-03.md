# SATARK page and repository audit — 2026-12-03

## Scope and status

This is the first cleanup pass on `codex/satark-audit-fixes` (PR #272).
It records the route-by-route source review, repository hygiene findings and
changes made in this pass. It is **not** a security certification, penetration
test, or claim that every line in every tracked file has been manually reviewed.

The repository contains several distinct maintained products: the Next.js
browser workspace, the Streamlit/Python application, Android File Guard,
FIRSTLIGHT API and workers, deployment/backup tooling, model/evaluation
assets, and test fixtures. They must not be treated as disposable duplicates:
the Next.js and Streamlit interfaces exercise different workflows, while the
Python, Android and API packages are active product components.

## Page-by-page review

All 19 App Router pages are included in `web/tests/browser-smoke.mjs`. The
browser smoke suite checks route rendering and common failures; the route
specific acceptance tests provide deeper interaction coverage where noted.

| Route | Responsibility reviewed | Review notes |
| --- | --- | --- |
| `/` | Product overview and first-use entry points | Keeps quick-start steps and the detailed capability map collapsed; the expanded directory is intentionally secondary rather than repeated in the initial viewport. |
| `/investigate` | Message/text triage | Keep deterministic signals, model hints and limitations distinguishable. |
| `/url` | URL structure inspection | URL is treated as text; do not navigate to the submitted destination. |
| `/image-review` | Image metadata and fingerprinting | Hash and metadata are not represented as proof of authenticity. |
| `/qr` | QR payload decoding | Local bounded decoding; decoded destinations are not fetched or opened automatically. |
| `/pdf-review` | PDF/text extraction and review | Local bounded processing; OCR and content limits must remain explicit. |
| `/media-review` | Video metadata and frame sampling | Bounded sampling; no audio transcription or deepfake verdict is claimed. |
| `/tools` | Capability directory | Tool availability and limitations remain explicit; this is the detailed directory linked from the overview. |
| `/cases` | Case register and device workspace | Browser tests cover create, title edit, status update, persistence after reload, role restrictions and backup restore/tamper rejection. |
| `/reports` | Saved report history and exports | Browser journey covers report snapshot persistence, PDF download, digest verification and readable PDF content. |
| `/firstlight` | Incident command and persistent case workspace | Existing journeys cover import, evidence integrity, investigation, audit-chain verification, persistence and report hand-off in browser-only mode. Hosted mode has a separate API/worker acceptance path. |
| `/native-sensor` | Local Linux endpoint sensor | Keep local collection boundaries, supported input formats and operator limitations visible. |
| `/learn` | Guided security learning | Educational content remains separate from operational findings. |
| `/challenge` | Scam-awareness challenge | Gamified progression is a learning feature; it must not be presented as a real security score. |
| `/classroom` | Session pattern review | Session-derived summaries and exports remain distinct from incident evidence. |
| `/login` | Authentication and workspace selection | Browser-only use remains available without forcing account creation; hosted account claims depend on the API. |
| `/accept-invitation` | Workspace invitation acceptance | Invitation status must come from the token/API response, not a decorative success state. |
| `/verify-email` | Email verification | Verification status must come from the server response. |
| `/reset-password` | Password reset | Reset action remains an explicit form submission with visible result/error feedback. |

## Repository hygiene findings and changes

1. Removed `web/src/app/arcade.css` (22,336 characters). It was not imported
   by the root layout and its own documentation described an obsolete
   `.arcade` root class that the current app no longer sets. The active theme
   is provided by `design-system.css`, `arcade-refresh.css`,
   `satark-redesign.css` and the separate decorative
   `arcade-atmosphere.tsx` component.
2. Updated `docs/ARCADE_THEME.md` so it no longer points developers to the
   deleted stylesheet or obsolete root class.
3. Updated `docs/UI_DESIGN.md`; its previous guidance described an older
   Streamlit-first visual system and conflicted with the current Next.js
   synthwave workspace.
4. The first browser smoke run against the production build exposed a stacking regression: the
   global arcade content layer applied `position: relative` to the fixed route
   transition veil. The selector now excludes `.route-veil`, and a regression
   contract test protects the fixed overlay. This was caught by the existing
   browser geometry assertion rather than hidden by changing the test.
5. A first-pass identifier-count heuristic incorrectly classified the Cases
   `FormEvent` and Media Review `SyntheticEvent` imports as unused because each
   appeared only once beyond its import in a type annotation. The compiler
   caught this immediately; both required imports were restored. No event
   handler types were removed.
6. Kept the Streamlit UI, Python modules, Android sources, historical
   release-evidence records, test fixtures and deployment files. Their
   presence is not evidence of dead code: they are referenced by active
   application paths, CI or documented release/restore workflows.
7. Scanned the tracked tree for generated outputs and private local artifacts.
   No tracked `node_modules`, Next build directory, Python bytecode/cache,
   APK, database, archive, log or backup artifact was found. The small
   `web/tests/synthetic-scanned.pdf` is an intentional deterministic browser
   test fixture and was retained.

## Existing automated evidence reviewed

- `web/tests/browser-smoke.mjs` enumerates all 19 routes and runs the route
  checks at desktop (1440px), tablet (768px), mobile (390px) and narrow mobile
  (320px) viewports. Axe checks run for each route/viewport. Mobile navigation
  coverage checks its changing accessible name, Escape dismissal and focus
  restoration; a reduced-motion browser context checks that decorative motion
  and button transitions are suppressed.
- `web/tests/local-journey.mjs` exercises browser-only import, case save,
  original evidence upload and digest verification, local investigation,
  audit-chain verification, report snapshot, PDF export, backup integrity,
  backup restore and reload persistence.
- Case browser tests exercise create/edit/status/reload and role restrictions.
- Report tests cover snapshot sections and export integrity contracts.
- FIRSTLIGHT tests cover import identity, evidence hashes, tamper states,
  API bounds, tenant-scoped persistence contracts and response boundaries.
- The web CI pipeline runs type-check, the web test suite, dependency audit,
  production build, browser smoke and the browser-only end-to-end journey.
- Repository CI and CodeQL are the broader Python/API/Android/static-analysis
  gates. Their results must be checked against the exact current PR head.

## Still required before calling the audit complete

- Finish the current-head CI, CodeQL, browser smoke and end-to-end runs; inspect
  any failure logs and fix root causes.
- Review every API route and backend module for authorization, tenant
  isolation, input bounds, error handling, persistence and rollback behavior.
- Continue the line-level review of Python, Android/Kotlin, worker, migration,
  deployment and backup code. Preserve historical evidence and fixtures unless
  a reference scan plus tests prove an item is obsolete.
- Perform visual and keyboard QA on real desktop, tablet and mobile browsers.
  Automated viewport checks are not a substitute for device testing.
- Re-check the final tree for unreferenced files and stale documentation after
  the remaining audits, then record the exact tested commit and results.
