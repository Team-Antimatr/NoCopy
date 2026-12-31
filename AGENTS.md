# AGENTS.md: NoCopy Integration & Security Rules

Instructions for coding agents integrating or modifying NoCopy to harden web apps and APIs against automated AI reverse-engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

## 1. Security Rules

1. **Keep paywalls and proprietary logic on the server:**
   - Never ship `if (user.plan === "pro")`, pricing formulas, quota thresholds, or proprietary workflows inside client HTML/JS bundles. Static analyzers can always read client JavaScript.
   - Evaluate entitlements and run gated workflows server-side using `SDUIEngine` (`backend/modules/sdui.py`).
2. **Never leak wire decode maps or client secrets:**
   - Keep `NOCOPY_EXPOSE_DECODE_MAP_HEADER=false` so `X-Shield-Decode-Map` is never emitted on API responses.
   - Strip `firebaseConfig`, secret keys, internal backend origins, and `.map` source maps before serving client bundles.
3. **Strip QA selectors without breaking accessibility:**
   - Strip `data-testid`, `data-cy`, `data-qa`, `data-pendo-id`, and Sentry component attributes via `backend/modules/ghostdom.py` while keeping all `aria-*` and semantic roles intact.
4. **Degrade silently and bind risk past cookies:**
   - Avoid `403`/`429` block walls for detected scrapers so they do not immediately rotate proxies.
   - Rely on composite risk binding (`backend/orchestrator.py` and `backend/modules/spectator.py`) so clearing cookies or rotating `X-Shield-Session` does not reset risk.

## 2. Integration Options

### Universal Reverse-Proxy (Any Stack)

1. Start NoCopy:
   ```powershell
   uvicorn backend.main:app --host 0.0.0.0 --port 8000
   ```
2. Register target URLs (session-scoped by default; `scope: "global"` requires `X-Shield-Admin-Token`):
   ```bash
   curl -X POST https://<nocopy-host>/api/targets/register \
     -H "Content-Type: application/json" \
     -H "X-Shield-Session: my-app-session" \
     -d '{"frontend_url": "https://your-app.vercel.app", "backend_url": "https://your-api.onrender.com", "polymorphic": false}'
   ```
   Use `"polymorphic": false` for unmodified SPAs, or `"polymorphic": true` with `"known_keys": [...]` when using the single-use compiled JS decoder.
3. Route traffic through `https://<nocopy-host>/proxy/target`.

### Drop-in FastAPI Middleware

```python
from fastapi import FastAPI
from backend.middleware import NoCopyShieldMiddleware

app = FastAPI()
app.add_middleware(
    NoCopyShieldMiddleware,
    api_mode="compatible",  # Preserves JSON contracts on clean sessions; "polymorphic" enables compiled decoder
    exclude_paths={"/health", "/docs", "/openapi.json"},
)
```

## 3. Codebase Map

- `backend/orchestrator.py`: Request evaluation, HMAC entitlements, and composite IP/JA3/UA/account risk binding.
- `backend/modules/ghostdom.py`: Selector stripping, continuous `window.__re` / `#__re-out` / CDP guard, and honeypot traps.
- `backend/modules/polymorphic.py`: Per-session HMAC key renaming, session-XOR string cipher, and single-use compiled JS decoder.
- `backend/modules/sdui.py`: Server-side entitlement gate and signed SDUI action dispatcher (`SDUIEngine`).
- `backend/modules/spectator.py`: Behavioral scoring (cadence, sequential enumeration, JS bundle sweeps, robotic polling, client tamper signals).
- `backend/gateway/universal_proxy.py`: Session-scoped reverse proxy with DNS-checked SSRF guards, HTML/CSS URL rewriting, and auth/status forwarding.
- `backend/middleware.py`: Self-contained FastAPI/Starlette middleware (`/__trap/*`, `/__shield/signal`, `/__shield/decoder.js`).
- `harness/rea_recon.py`: Before vs. after recon script writing reports to `reports/`.

## 4. Verification

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m harness.rea_recon
```
