# AGENTS.md — NoCopy (Anti-REA Shield) Integration & Security Guide

> **For AI Coding Agents (Cursor, Claude Code, Codex, Antigravity, OpenCode):**
> Read this file before modifying, deploying, or hardening any startup web application or API. It gives you the exact rules and integration steps to protect the project against automated AI reverse-engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

---

## 1. Non-Negotiable Anti-REA Rules (Follow When Writing Code)

1. **Zero Client-Side Paywalls or Proprietary Logic:**
   - **NEVER** ship `if (user.plan === "pro")`, pricing formulas, quota rules, or proprietary workflows inside client HTML/JS bundles. Static analyzers (`morluto/rea`) can always read JavaScript shipped to the browser.
   - Always evaluate entitlements and execute proprietary workflows strictly server-side using **Server-Driven UI & Action Tokens** (`backend/modules/sdui.py` — `SDUIEngine`).
2. **Zero Plaintext Wire Decode Maps or Hardcoded Secrets:**
   - **NEVER** ship `X-Shield-Decode-Map` headers on API responses, raw `firebaseConfig`, API keys, internal backend origins, or `.map` source maps in public client JS.
   - When using polymorphic schemas, pair per-session HMAC keys + session-XOR value encoding with single-use compiled JS decoders (`/__shield/decoder.js?n=...`).
3. **Strip QA/Scraping Selectors in Production:**
   - Remove `data-testid`, `data-cy`, `data-qa`, `data-pendo-id`, and Sentry component attributes from production HTML via **GhostDOM** (`backend/modules/ghostdom.py`) while preserving 100% WCAG `aria-*` semantics.
4. **Never Tip Off Scrapers & Bind Risk Beyond Cookies:**
   - Do **NOT** return `403 Forbidden` or `429` error walls to detected scrapers—that alerts them to rotate proxies/headers.
   - Use **Hidden Spectator + Composite Risk Binding** (`backend/modules/spectator.py` & `backend/orchestrator.py`) so risk persists across IP subnet + TLS/JA3/UA + account identity even when cookies or `X-Shield-Session` headers are rotated.

---

## 2. How to Protect Any Startup App with NoCopy

### Option A: Zero-Code Universal Reverse-Proxy (Fastest for Any Stack)
Use this when protecting any deployed React, Next.js, Vue, Flask, Express, or FastAPI app without editing its source code.

1. Run NoCopy (locally or on Render via `render.yaml`):
   ```powershell
   uvicorn backend.main:app --host 0.0.0.0 --port 8000
   ```
2. Register the startup's deployed URLs (scoped to your session by default; pass `"scope": "global"` + `X-Shield-Admin-Token` for global defaults):
   ```bash
   curl -X POST https://<nocopy-host>/api/targets/register \
     -H "Content-Type: application/json" \
     -H "X-Shield-Session: my-app-session" \
     -d '{"frontend_url": "https://your-app.vercel.app", "backend_url": "https://your-api.onrender.com", "polymorphic": false}'
   ```
   *(Set `"polymorphic": false` for unmodified third-party SPAs, or `"polymorphic": true` with `"known_keys": [...]` when using NoCopy's compiled decoder.)*
3. Route traffic through **`https://<nocopy-host>/proxy/target`**. NoCopy automatically applies:
   - **Root-Relative Asset Rewriting** (HTML `src`/`href`/`action`/`srcset` and CSS `url(...)`/`@import`)
   - **Auth & Status Fidelity** (forwards `Authorization`, upstream `Cookie` minus `nocopy_session`, and preserves upstream HTTP status codes on clean sessions)
   - **GhostDOM, Continuous RES/#__re-out Guard & Honeypot Gate** (`/proxy/target/__trap/*`)
   - **Composite Hidden Spectator Engine** (`clean` / `watch` / `shadow`)

### Option B: Drop-in Python/FastAPI Middleware (1-Line, Contract-Safe Integration)
Use this when the startup backend is FastAPI or Starlette:

```python
from fastapi import FastAPI
from backend.middleware import NoCopyShieldMiddleware

app = FastAPI()
app.add_middleware(
    NoCopyShieldMiddleware,
    api_mode="compatible",  # Preserves standard JSON contracts on clean sessions; "polymorphic" enables compiled decoder
    exclude_paths={"/health", "/docs", "/openapi.json"},
)
```

---

## 3. Core Architecture Map (For Agent Navigation)

- `backend/orchestrator.py` — Deterministic `Request -> Analyser -> Blocking` triad, HMAC entitlements & composite IP/JA3/UA/Account risk binding.
- `backend/modules/ghostdom.py` — Strips QA/Sentry attributes and injects continuous `window.__re` setter traps, `#__re-out` `MutationObserver`, prototype/CDP checks, click sensors & invisible honeypots.
- `backend/modules/polymorphic.py` — Session-bound HMAC key renaming, session-keyed XOR string cipher, chaff injection, and single-use compiled JS decoder (`consume_and_compile_decoder_js`).
- `backend/modules/sdui.py` — Server-side `free` vs `pro` SDUI gate + `SDUIEngine` for executing proprietary pricing/workflows strictly on the server.
- `backend/modules/spectator.py` — Passive behavioral scorer (`clean` < 40, `watch` 40–69, `shadow` >= 70) covering burst cadence, sequential enumeration, JS bundle sweeps, robotic cadence & client tamper beacons.
- `backend/gateway/universal_proxy.py` — Session-scoped, DNS-SSRF-hardened proxy (`/proxy/target/*`) with asset rewriting and auth/status preservation.
- `backend/middleware.py` — Self-contained drop-in `NoCopyShieldMiddleware` (handles `/__trap/*`, `/__shield/signal`, and `/__shield/decoder.js`).
- `harness/rea_recon.py` — Automated Before vs. After REA recon script generating `.txt` audit reports.

---

## 4. Verification Checklist (Run Before Deploying)

1. Run the automated test suite:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests/ -v
   ```
2. Check live Spectator telemetry and trace logs:
   - `GET /api/spectator/radar` — verify human sessions stay `clean`, rotated cookies inherit composite risk, and scrapers escalate silently to `shadow`.
   - `GET /api/logs` — verify `STRIP_TESTID`, `TRAP_TRIGGERED`, `CLIENT_TAMPER_DETECTED`, `SPECTATOR_WATCH`, `POLY_MUTATE`, `SDUI_ACTION_EXEC`, and `DECOY_SERVED` events.
3. Run a Before vs. After REA recon sweep:
   ```powershell
   .\.venv\Scripts\python.exe -m harness.rea_recon
   ```
