# AGENTS.md — NoCopy (Anti-REA Shield) Integration & Security Guide

> **For AI Coding Agents (Cursor, Claude Code, Codex, Antigravity, OpenCode):**
> Read this file before modifying, deploying, or hardening any startup web application or API. It gives you the exact rules and integration steps to protect the project against automated AI reverse-engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

---

## 1. Non-Negotiable Anti-REA Rules (Follow When Writing Code)

1. **Zero Client-Side Paywalls:**
   - **NEVER** write `if (user.plan === "pro")` or feature-flag checks inside client HTML/JS.
   - Always evaluate entitlements server-side and return opaque **Server-Driven UI (SDUI)** payloads (`backend/modules/sdui.py`).
2. **Zero Hardcoded Secrets or Origins in Frontend Bundles:**
   - **NEVER** ship raw `firebaseConfig`, API keys, internal backend origins, or `.map` source maps in public client JS.
3. **Strip QA/Scraping Selectors in Production:**
   - Remove `data-testid`, `data-cy`, and `data-qa` attributes from production HTML via **GhostDOM** (`backend/modules/ghostdom.py`).
4. **Never Tip Off Scrapers (Shadow Deception > 403):**
   - Do **NOT** return `403 Forbidden` or `429` error walls to detected scrapers—that alerts them to rotate proxies/headers.
   - Use **Hidden Spectator** (`backend/modules/spectator.py`) to score behavior passively (`clean` -> `watch` with Trap-Street watermark -> `shadow` with `200 OK` realistic decoy JSON).

---

## 2. How to Protect Any Startup App with NoCopy

### Option A: Zero-Code Universal Reverse-Proxy (Fastest for Any Stack)
Use this when protecting any deployed React, Next.js, Vue, Flask, Express, or FastAPI app without editing its source code.

1. Run NoCopy (locally or on Render via `render.yaml`):
   ```powershell
   uvicorn backend.main:app --host 0.0.0.0 --port 8000
   ```
2. Register the startup's deployed URLs:
   ```bash
   curl -X POST https://<nocopy-host>/api/targets/register \
     -H "Content-Type: application/json" \
     -d '{"frontend_url": "https://your-app.vercel.app", "backend_url": "https://your-api.onrender.com"}'
   ```
   *(Or set `TARGET_FRONTEND_URL` and `TARGET_BACKEND_URL` in environment variables.)*
3. Route traffic through **`https://<nocopy-host>/proxy/target`**. NoCopy automatically applies:
   - **GhostDOM & Honeypot Gate** (`/proxy/target/__trap/*`)
   - **Polymorphic API Transformer** (per-session key renaming, shuffling, chaff injection, value encoding + `X-Shield-Decode-Map`)
   - **Hidden Spectator Engine** (`clean` / `watch` / `shadow`)

### Option B: Drop-in Python/FastAPI Middleware (1-Line Integration)
Use this when the startup backend is FastAPI or Starlette:

```python
from fastapi import FastAPI
from backend.middleware import NoCopyShieldMiddleware

app = FastAPI()
app.add_middleware(
    NoCopyShieldMiddleware,
    exclude_paths={"/health", "/docs", "/openapi.json"},
)
```

---

## 3. Core Architecture Map (For Agent Navigation)

- `backend/orchestrator.py` — Deterministic `Request -> Analyser -> Blocking` triad (zero LLM in hot path).
- `backend/modules/ghostdom.py` — Strips `data-testid`/`data-cy`/`data-qa` and injects CSS-hidden honeypot traps.
- `backend/modules/polymorphic.py` — Session-bound JSON key renaming, shuffling, chaff keys, base64 value encoding, and `decode_payload()`.
- `backend/modules/sdui.py` — Server-side `free` vs `pro` SDUI gate.
- `backend/modules/spectator.py` — Passive behavioral scorer (`clean` < 40, `watch` 40–69 with `_trace_wm` watermark, `shadow` >= 70 with `200 OK` decoy).
- `backend/gateway/universal_proxy.py` — Generic proxy for any registered URL (`/proxy/target/*`).
- `backend/middleware.py` — Drop-in `NoCopyShieldMiddleware`.
- `harness/rea_recon.py` — Automated Before vs. After REA recon script generating `.txt` audit reports.

---

## 4. Verification Checklist (Run Before Deploying)

1. Run the automated test suite:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests/ -v
   ```
2. Check live Spectator telemetry and trace logs:
   - `GET /api/spectator/radar` — verify human sessions stay `clean` and burst/trap sessions escalate silently to `shadow`.
   - `GET /api/logs` — verify `STRIP_TESTID`, `TRAP_TRIGGERED`, `SPECTATOR_WATCH`, `POLY_MUTATE`, and `DECOY_SERVED` events.
3. Run a Before vs. After REA recon sweep:
   ```powershell
   .\.venv\Scripts\python.exe -m harness.rea_recon
   ```
