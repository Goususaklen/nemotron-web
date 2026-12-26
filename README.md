# C7

[![C7 V2.1 CI](https://github.com/Goususaklen/nemotron-web/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Goususaklen/nemotron-web/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

C7 is a fast, phone-first PWA workspace for chat, coding, and hardware — one clean interface, no wrapper bloat.
It routes each request to the right model, verifies generated code in a sandbox, and keeps your work in sync across devices.

## Preview

![C7 chat workspace](docs/screenshots/chat.png)

![C7 verification report](docs/screenshots/verify.png)

## Features

- **Multi-provider routing** — FastAPI tries NVIDIA, Groq, and Perplexity in order, with per-model cooldowns and automatic failover when a provider is slow or down.
- **PWA support** — installable app shell (`manifest.json` + `sw.js`) with offline-capable repeat loads; live API and streaming traffic is never cached.
- **Verification engine** — generated code is checked by independent tests (`verification_engine.py`) before it is trusted, with a pass/fail report you can download.
- **Sandbox & device modules** — isolated code execution (`sandbox_service.py`), APK/binary inspection, workspace diffs and rollback, plus registered hardware nodes (ESP32 etc. via `direct_device.py` and `/nodes`).

## Architecture

```
┌──────────────────────────────┐
│  PWA client                  │
│  index.html · sw.js          │
│  manifest.json               │
│  chat UI · workspace · nodes │
└──────────────┬───────────────┘
               │  HTTPS · NDJSON stream (/chat)
               ▼
┌──────────────────────────────┐
│  FastAPI backend (main.py)   │
│  /health · /chat · /run      │
│  /verify · /auth · /api/...  │
└──────┬───────────┬───────────┘
       │           │
       ▼           ▼
┌────────────┐  ┌───────────────────────────────┐
│ Providers  │  │ Local modules                 │
│ NVIDIA     │  │ verification_engine.py        │
│ Groq       │  │ sandbox_service.py            │
│ Perplexity │  │ direct_device.py (device I/O) │
└────────────┘  └───────────────────────────────┘
```

The browser talks only to the FastAPI backend. The backend picks a healthy provider, streams the reply back as NDJSON events, and — for code tasks — runs the result through the verification engine and sandbox before files land in your workspace.

## Local setup

Requires Python 3.11+.

```bash
cp .env.example .env
pip install -r requirements.txt
```

Set the environment variables your deployment needs (names only — never commit values):

| Variable | Required? | Used for |
| --- | --- | --- |
| `NVIDIA_API_KEY` | Yes* | NVIDIA provider (first in the routing chain) |
| `GROQ_API_KEY` | No | Groq provider (failover) |
| `PERPLEXITY_API_KEY` | No | Perplexity provider (failover, OpenAI-compatible) |
| `PERPLEXITY_MODEL` | No | Optional Perplexity model override (defaults to `sonar`) |
| `AUTH_SECRET` | Yes (production) | Session/JWT signing secret (32+ chars; required in production) |
| `AUTH_SECRET_PREVIOUS` | No | Previous `AUTH_SECRET`, for smooth secret rotation |
| `DATA_ENCRYPTION_KEY` | No | Encrypts stored account data (e.g. emails) |
| `APP_PIN` | No | Legacy app PIN fallback |
| `APP_PIN_HASH` | No | Argon2id hash for `APP_PIN` (preferred over `APP_PIN`) |
| `TURSO_DATABASE_URL` | No | Turso (libSQL) database for accounts & sync |
| `TURSO_AUTH_TOKEN` | No | Turso auth token |
| `C7_DB_PATH` | No | Local SQLite path when Turso is not configured |
| `GMAIL_WEBHOOK_URL` | No | Webhook that sends OTP sign-in emails |
| `OWNER_EMAIL` | No | Owner account email for privileged access |
| `CORS_ORIGINS` | No | Comma-separated allowed CORS origins |
| `C7_ENV` | No | Set to `production` on hosted deploys |
| `C7_LOG_LEVEL` | No | Structured log level (defaults to `INFO`) |
| `TRUSTED_PROXY_HOPS` | No | Trusted proxy hops for client IP detection |
| `SANDBOX_RUNNER_URL` | No | Remote isolated sandbox runner URL |
| `SANDBOX_RUNNER_KEY` | No | Bearer key for the remote sandbox runner |
| `C7_VENV_CACHE` | No | Cache path for sandbox virtualenvs |
| `C7_ALLOW_HOST_SANDBOX` | No | Allow host sandbox execution in isolated environments |

\* At least one provider API key is required for `/chat`.

Run the app:

```bash
uvicorn main:app --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000/> (health check: `/health`).

## Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## License

MIT © 2026 Goususaklen (Gousu-Lab). See [LICENSE](LICENSE).
