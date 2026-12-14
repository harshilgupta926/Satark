# SATARK completion plan

Status as of 2026-12-13. Each item is done only when its check passes on the exact commit that ships.

## Branches in flight (merge in this order)

| Branch | PR | Contains |
|---|---|---|
| `integ/verify-285` | #286 | All of #285 (never reached `main`), Windows line endings, FIRSTLIGHT status fixes, alert grouping, working "Run correlation investigation", UTC times |
| `web/customer-ready` | open from branch | Plain-language copy, unconfigured known-bad list hidden |
| `detect/scam-patterns` | open from branch | Brand impersonation and Indian scam rules, URL model v4, model evaluation tools |
| `ui/professional` | open from branch | Product look: readable type, no status panels, short copy, arcade background kept |

CI must pass on each head, including the Linux-only sensor and response-helper tests.

## 1. Website: product look on every page

Goal: every page shows only what a customer uses. No setup readouts, no explanations that belong in a deck, no counts, one-sentence leads.

- [x] Theme: readable controls, calm text, single panel frames, arcade background kept.
- [x] Homepage: hero, mission select, Academy strip.
- [x] Investigate: fold the result's limitations list and the "local-only" notice into one collapsed "Details" line.
- [x] URL, QR, Document, Image, Video, File Guard: same pass on result panels; drop "Next steps" boxes that repeat advice.
- [x] FIRSTLIGHT: trim the hero, empty states and tab intros; keep the investigation flow.
- [x] Cases, Reports, Sensor, Academy, Challenge, Classroom, sign-in pages: same pass.
- [x] Footer: links only.
- [x] Merge the six stacked stylesheets into one theme file with no visual change (screenshot diff at 1440, 1024, 768, 390, 360 and 320 px).
- Check: browser suite on all 20 pages at six widths with axe; screenshots reviewed.

## 2. Every feature works, or is removed

| Feature | State | Action |
|---|---|---|
| Message and link check | Works | Keep; add tests for each new rule |
| Link inspector, QR, Document, Image, Video, File Guard | Work in browser | Keep; per-button browser tests |
| Cases, Reports, audit chain (browser and server) | Work | Keep; tamper and restore tests exist |
| FIRSTLIGHT investigation and alert groups | Works (fixed) | Keep |
| Linux sensor enrollment and upload | Works with a SATARK server | Keep; verify on a Linux VM (owner) |
| Live response (IP block) | Works, off by default | Keep; add process kill, file quarantine, service stop (section 4) |
| Known-bad list | Not configured | Hidden until a licensed feed is chosen |
| Private AI model | Optional | Shown only when configured |
| Android File Guard | Only a debug APK published | Removed from the site until a signed release exists (owner keystore) |
| Alert notifications | Not built | Not advertised; build email/webhook delivery or keep absent |

- Check: a browser test per control (click, real input, expected result), run in browser-only and server modes.

## 3. Detection and models

Every model change goes through `ml/promote.py`, with a held-out test the model never trained on and a Python/browser parity check.

- [x] URL v4: subdomain shortcut removed; false alarms on popular sites cut 2-4x.
- [x] Message model: checked against real smishing (Mishra & Soni 2022); no gain, not promoted.
- [x] Rules: brand impersonation, KYC/UPI/legal-threat/remote-access patterns.
- [x] URL: add path and query features with a benign URL source that has real paths; target recall back above v3 at v4's false-alarm rate.
- [x] Email: external evaluation on the Zenodo 2025 phishing-email set (CC BY 4.0); retrain only if it wins.
- [ ] PDF: blocked. No licensed independent set with matching structural features exists (EMBER2024 PDF records lack them). A PDFiD-style table now ships alongside the model.
- [x] Executables (File Guard): evaluate an EMBER-based static model (licence check first). Shipped as satark-pe-static-v1.
- [x] Image: licensed sources found; satark-image-v2 shipped on Image check and Video frames (weak spots in the model card).
- [ ] Indian scam messages: no real licensed set exists. A synthetic audited set is used only as a stress test; English/Hindi/Hinglish rules, TRAI sender checks and lookalike detection added.
- Check: model card per model with held-out and external numbers; parity test; promotion log entry.

## 4. FIRSTLIGHT response actions

- [x] Process kill: PID plus kernel start time, pinned with a pidfd; protection by systemd unit and executable path.
- [x] File quarantine: root-only quarantine with hash and manifest; `--restore` and `--restore-to`; directory-fd operations.
- [x] Service stop: per-host enable plus a protected list checked against every alias; never the sensor or SSH (design changed from an allowlist, see docs/NATIVE_ENDPOINT_SENSOR.md).
- Each action: off by default, separate enable file, second-person approval, expiry, replay refusal, receipt, UNKNOWN on an unverifiable outcome.
- Check: helper unit tests on Ubuntu CI; end-to-end on a disposable Linux VM (owner).

## 5. Code quality

- [x] Python: ruff lint (pyflakes rules) across the repo, enforced in CI. Formatting not applied repo-wide.
- [x] Web: TypeScript noUnusedLocals/noUnusedParameters enforced instead of ESLint; dead CSS removed in the merge.
- [ ] Read every changed file once more for naming, dead branches and comments that restate code.
- Check: lint clean in CI.

## 6. Release

- [ ] Merge the branches above (PR #293); CI green on `main`.
- [ ] Vercel deploys `main`; production smoke passes against the deployed commit.
- Owner-only (needs your machines or accounts): signed Android release and phone test; Linux VM run of sensor and response helper; hosted deployment with MFA, worker restart and backup restore; real S3 bucket.
