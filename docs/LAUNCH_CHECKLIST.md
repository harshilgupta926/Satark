# Launch checklist: before charging customers

Everything in the code is done and tested (see `RELEASE_ACCEPTANCE_MATRIX.md`). What is left needs the owner's accounts, money, signature or legal judgement. Work top to bottom; tick each item.

## 1. Ship the current build

- [ ] PR #293 is already merged, but the work since then lives only on `integ/all`. Open a new PR from `integ/all` into `main` (https://github.com/kaustubhdua/Satark/compare/main...integ/all), wait for CI, merge. Vercel deploys `main`.
- [ ] Decide whether to keep the optional **Link survey** (SATARK's server visits a link the user submits). It is on by default; set `SATARK_LINK_SURVEY=off` to disable it.
- [ ] Open https://satark-rose.vercel.app and check the home page shows the example result card and the footer shows Privacy and Terms.
- [ ] Run the production smoke test against the live site:
  `cd web; $env:SATARK_WEB_URL='https://satark-rose.vercel.app'; node tests/browser-smoke.mjs`
- [ ] Close the superseded PRs #290, #291 and #292.

## 2. Hosted service (accounts, team cases, FIRSTLIGHT)

The Vercel site runs in browser-only mode. Accounts, shared cases and FIRSTLIGHT need the backend host described in `PRODUCTION_DEPLOYMENT.md`.

- [ ] Rent a host with persistent disk; point a domain at it.
- [ ] PostgreSQL: `SATARK_DATABASE_URL`.
- [ ] Email: `SATARK_SMTP_HOST`, `SATARK_SMTP_PORT`, `SATARK_SMTP_USERNAME`, `SATARK_SMTP_PASSWORD`, `SATARK_SMTP_FROM`; then turn on `SATARK_REQUIRE_EMAIL_VERIFICATION`.
- [ ] MFA: generate and store `SATARK_MFA_ENCRYPTION_KEY`; turn on `SATARK_REQUIRE_MFA` for admin accounts.
- [ ] Evidence storage: S3 bucket with its own credentials (step 5 of *Configure*).
- [ ] `SATARK_PUBLIC_BASE_URL` set to the public HTTPS address.
- [ ] Backups running, and one restore drill done on a separate host (`PRODUCTION_BACKUPS.md`).
- [ ] Post-deploy checks in `OWNER_ACCEPTANCE_RUNBOOK.md` §3.

## 3. Legal (needs a lawyer)

- [ ] **Licence.** SATARK is AGPL-3.0. Selling a hosted service is allowed, but every user must be able to get the source of the running version (the Terms page links to the repository). To sell it closed-source you would need every copyright holder's agreement to relicense. Get advice before the first sale.
- [ ] **Privacy policy and terms.** Drafts are live at `/privacy` and `/terms`. A lawyer should review them, in particular the DPDP Act 2023 grievance process and liability wording.
- [ ] Set `NEXT_PUBLIC_SATARK_OPERATOR_NAME` (your business name) and `NEXT_PUBLIC_SATARK_CONTACT_EMAIL` (a grievance/support address) in Vercel, then redeploy. Until then the pages use a generic wording.
- [ ] Register the business and check GST registration for software sales.

## 4. Billing

- [ ] Decide plans and prices (for example: free browser checks; paid team workspace with shared cases and FIRSTLIGHT, priced per seat).
- [ ] Open a payment-gateway account (Razorpay, Cashfree or Stripe India) and complete its KYC.
- [ ] Then the subscription and plan-limit code can be built against that account.

## 5. Trust

- [ ] One outside security review or penetration test of the hosted service.
- [ ] FIRSTLIGHT response actions (kill, quarantine, stop service) stay off until they pass the live Linux test in `OWNER_ACCEPTANCE_RUNBOOK.md` §1.
- [ ] Android File Guard: sign the release build with your own key before publishing (§2).

## 6. First customers

- [ ] Free pilot with two or three friendly groups (a school, a small firm, a cyber-awareness group). Collect feedback and permission to quote them.
- [ ] Keep detection claims honest: link to `MODEL_CARDS.md`, which lists each model's measured accuracy and limits.

## Open test item

- [ ] `web/tests/every-control.mjs` passes every route at desktop and phone size. The earlier phone failure on Reports → saved report → "Verify & save HTML" was a real layout bug: the report row did not wrap, so that button sat past the right edge of a 375 px screen and a tap missed it. The row now wraps.
