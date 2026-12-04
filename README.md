# SATARK

Check a link, message, file, QR code, PDF or image before you trust it, then keep the evidence in a case you can prove was not altered.

SATARK runs in two modes from one Next.js app:

| Mode | You need | You get |
| --- | --- | --- |
| **Browser-only** (default) | Just the web app | Every checker, cases, notes, findings, SHA-256-sealed evidence, hash-chained audit log and PDF/TXT/JSON reports. Everything stays in your browser profile; nothing is uploaded. |
| **Self-hosted** | FastAPI backend, PostgreSQL, workers | The same, plus accounts, MFA, multi-user workspaces with row-level security, durable evidence storage, background investigations and Wazuh telemetry with approval-gated response. |

## What is in it

| Page | What it does |
| --- | --- |
| `/investigate` | Scores a pasted message or email with rules and two small learned models. |
| `/url` | Splits a link into scheme, host and path and scores the host. Never opens it. |
| `/qr` | Decodes a QR code to text before your phone acts on it. |
| `/pdf-review` | Extracts PDF text (with OCR for scanned pages) and flags pressure language. |
| `/image-review` | Reads image metadata and fingerprints the file. |
| `/media-review` | Samples frames from a video for manual review. |
| `/file-guard` | Hashes any file, compares its signature with its name, flags auto-run tricks and broken program headers. |
| `/native-sensor` | Runs 12 detection rules over Linux auth logs. |
| `/firstlight`, `/cases`, `/reports` | Incident workspace: evidence, timeline, findings, sealed reports. |
| `/learn`, `/challenge`, `/classroom` | Scam-awareness lessons, a 100-level challenge and a group mode. |

An Android build of File Guard scans shared files offline against a bundled hash database. It is published on the Releases page as a debug-signed evaluation APK with a SHA-256 file.

## Models

Five small binary-token logistic-regression models (URL host, message, email, PDF, image) are trained by the scripts in `ml/`. The JSON weights in `ml/models` are byte-identical to the copies the web app loads, and Python and JavaScript inference agree to 1e-9. They are advisory hints beside the rules, never verdicts. Each model file contains its own held-out metrics. The image model was evaluated on only 30 examples and should be treated as a weak signal. Data sources are listed in `NOTICE.md`.

## Run it

```bash
cd web
npm install
npm run dev          # http://localhost:3000, browser-only mode
```

Self-hosted stack (needs Docker):

```bash
cp .env.example .env     # fill in every secret
docker compose -f docker-compose.local.yml up --build
```

Optional local AI notes: `scripts/setup-ollama.sh` (or `.ps1`) installs Ollama and a small model. A browser or server hosted on Vercel cannot reach an Ollama running on your own machine, so the assistant is only available when the web app runs next to it. Without Ollama, the deterministic rules and learned models still work.

Production uses `docker-compose.production.yml` (PostgreSQL with separate runtime and backup roles, Caddy for TLS, restic backups). Live Wazuh response is off by default and needs an explicitly configured private Wazuh Manager.

## Test it

```bash
cd web && npm run typecheck && npm test && npm run build && npm run test:browser
python -m pip install -r requirements.txt -r firstlight-api-requirements.txt pytest
python -m pytest tests
```

## Layout

| Path | Contents |
| --- | --- |
| `web/` | Next.js app and the in-browser engines (`src/lib`) |
| `firstlight_*.py`, `satark_backend.py`, `evidence_store.py` | FastAPI service, investigation engine, workers |
| `file_guard/` | Python reference implementation of File Guard (the web engine mirrors it) |
| `ml/` | Model training scripts, data and weights |
| `android/` | Offline File Guard app |
| `integrations/` | Wazuh agent and manager response helpers |
| `migrations/`, `deploy/` | Alembic migrations, database roles, TLS edge |
| `scripts/` | Backups, acceptance drills, dataset import |

## Limits

SATARK gives triage guidance, not verdicts or forensic certification. A clean result means nothing known matched, never that content is safe. The browser-only mode keeps data in one browser, so use Export on the Cases page for backups.

Licensed under AGPL-3.0. See `LICENSE` and `NOTICE.md`.
