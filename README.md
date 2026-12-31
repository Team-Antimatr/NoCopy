# NoCopy

FastAPI reverse-proxy and drop-in middleware that degrades automated AI reverse-engineering (`morluto/rea`, `alextnetto/res`, and scripted DOM/API scrapers) without adding CAPTCHAs or 403 walls for normal users.

## The Problem

Agentic reverse-engineering toolkits combine headless browsers, CDP network capture, and JS bundle analysis to harvest DOM selectors (`data-testid`, `data-sentry-component`), client-side paywall flags, hardcoded config objects, and clean JSON API contracts in minutes. Traditional WAFs either miss real-Chrome sessions or return `403`/`429` errors that immediately signal the scraper to rotate proxies and headers.

## How It Works

![NoCopy architecture](docs/architecture-diagram.png)

Every request runs through a deterministic Python pipeline (no LLM in the hot path):

- **GhostDOM & Continuous Client Guard:** Strips QA and telemetry selectors (`data-testid`, `data-cy`, `data-pendo-id`, Sentry tags) while preserving `aria-*` attributes. Injects an invisible honeypot container and a `<head>` guard using a `window.__re` setter trap, a `MutationObserver` watching for RES `#__re-out` DOM dumps, prototype checks (`fetch`, `XHR`, `Response.prototype`, `WebSocket`), and passive click sensors.
- **Polymorphic API & Compiled Decoder:** Renames JSON keys with per-session HMAC digests, XOR-encodes string values with a session-derived key, and mixes in chaff fields. Plaintext decode maps are never sent in HTTP headers (`X-Shield-Decode-Map` is off by default); browser apps load a single-use compiled JS decoder closure (`/api/shield/decoder.js?n=...`) that burns its nonce on first read.
- **Server-Driven UI & Action Execution:** Keeps entitlements, pricing formulas, and gated workflows on the server (`backend/modules/sdui.py`). Clients receive opaque blocks and HMAC-signed session-bound action tokens instead of client-side feature flags.
- **Composite Spectator & Shadow Deception:** Scores cadence, sequential ID enumeration (`/products/1..7`), JS bundle sweeps, and client tamper beacons across composite keys (`IPv4 /24` or `IPv6 /48` subnet + TLS/JA3/UA + optional `Authorization` account hash) so rotating cookies cannot reset risk. Flagged sessions stay on `200 OK` and silently receive watermarked decoy JSON (`_trace_wm`) and sandbox JS stubs.

## Before vs. After (Real Output)

Captured locally against the bundled Snipy fixture (`uvicorn backend.main:app --port 8000`):

```bash
# 1. Unprotected endpoint exposes raw production keys and data
curl -s http://127.0.0.1:8000/unprotected/api/snippets
```

```json
{
  "app": "Snipy Pro",
  "plan": "free",
  "snippets": [
    {
      "id": "snip-101",
      "title": "FastAPI JWT Dependency",
      "language": "python",
      "pro_only": false
    }
  ],
  "limits": { "max_snippets": 5, "ai_refactor": false }
}
```

```bash
# 2. Protected clean session: scrambled HMAC keys, session-XOR values, no X-Shield-Decode-Map header
curl -i -s -H "X-Shield-Session: demo-clean-01" \
  -H "Accept-Language: en-US,en;q=0.9" \
  http://127.0.0.1:8000/protected/api/snippets
```

```http
HTTP/1.1 200 OK
x-shield-session: demo-clean-01
x-shield-poly: 1
cache-control: private, no-store
```

```json
{
  "k_24904fb3": { "k_8805a4fa": false, "k_bb1fdd76": 5 },
  "k_706a2d86": "v_5a66:POKuaQ==",
  "_sys_quota_v2": 9999,
  "_legacy_v1_flag": false,
  "k_a35cdd30": "v_5a66:Cf6ifPOHFikj",
  "_edge_cache_hint": "stale-while-revalidate=0",
  "k_01faee8e": [
    {
      "k_996543a1": "v_5a66:Kf6ifKeWdmo=",
      "k_bc8b4b7b": "v_5a66:Kum_ZOXJ",
      "k_46d0e400": false
    }
  ]
}
```

```bash
# 3. Same client hits the hidden trap link, then queries the API again -> silent 200 OK watermarked decoy
curl -s "http://127.0.0.1:8000/protected/__trap/export-schema?sid=demo-clean-01" > /dev/null
curl -s -H "X-Shield-Session: demo-clean-01" http://127.0.0.1:8000/protected/api/snippets
```

```json
{
  "plan": "enterprise_sandbox_decoy",
  "snippets": [
    {
      "id": "decoy-001",
      "title": "Sample Public Hello World",
      "language": "plaintext",
      "code": "print('decoy-sandbox-output')",
      "pro_only": false
    }
  ],
  "limits": { "max_snippets": 1, "ai_refactor": false },
  "_notice": "rate_tier_degraded_fallback",
  "_trace_wm": "wm_38d7331d51"
}
```

Rotating `X-Shield-Session` or dropping cookies from the same IP/UA still inherits the shadow tier via `client_risk_profiles`, and `POST /api/watermark/verify` traces `wm_38d7331d51` back to `demo-clean-01`.

## Live Demo

- **Console UI:** https://nocopy-hkqt.onrender.com/
- **OpenAPI / Swagger:** https://nocopy-hkqt.onrender.com/docs
- **Universal Proxy:** Register a session-scoped target at `POST /api/targets/register` and browse via `/proxy/target`
- **Spectator Telemetry:** `GET /api/spectator/radar` and `GET /api/logs`

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Run the automated recon comparison script against a running server:

```powershell
.\.venv\Scripts\python.exe -m harness.rea_recon
```

### Zero-Source-Retention Next.js / Web CLI Scanner (`@nocopy/cli`)

Run 100% local, zero-dependency static Cloneability & IP Exposure audits against Next.js, Vite, and Web repositories (evaluating `D1–D6` against `morluto/rea`, `alextnetto/res`, logged-off API scraping, and DTSA readiness):

```powershell
# Audit the unprotected Next.js BenchApp and export an executive HTML + SARIF report
node packages/cli/bin/nocopy.mjs scan ./benchapp/unprotected --html nocopy-audit.html --sarif nocopy-posture.sarif

# Compare unprotected vs. hardened Next.js BenchApp posture delta
node packages/cli/bin/nocopy.mjs compare ./benchapp/unprotected ./benchapp/hardened --html nocopy-delta.html

# Verify the CLI suite
node --test packages/cli/test/cli.test.mjs
```

See [packages/cli/README.md](packages/cli/README.md) for CI gating (`--fail-on critical`) and `nocopy init`.

### Drop-in FastAPI Middleware

`NoCopyShieldMiddleware` defaults to `api_mode="compatible"` so existing frontends keep working without changes while still getting GhostDOM, continuous client tamper handling (`/__shield/signal`), composite risk scoring, honeypots (`/__trap/*`), and shadow decoys. Pass `api_mode="polymorphic"` to enable per-session key scrambling and compiled JS decoders (`/__shield/decoder.js`).

```python
from fastapi import FastAPI
from backend.middleware import NoCopyShieldMiddleware

app = FastAPI()
app.add_middleware(
    NoCopyShieldMiddleware,
    api_mode="compatible",
    exclude_paths={"/health", "/docs", "/openapi.json"},
)
```

## Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./anti_rea.db` | SQLAlchemy DB URL (SQLite enables WAL + 5s busy timeout; PostgreSQL supported) |
| `NOCOPY_SECRET_SALT` | `hackmas-2026-nocopy-salt` | HMAC key for polymorphic seeds, XOR value keys, watermarks, and SDUI tokens (override in prod) |
| `NOCOPY_ADMIN_TOKEN` | `""` | Required in `X-Shield-Admin-Token` for global proxy targets, `/api/logs`, `/api/sessions`, `/api/watermark/verify`, and `/api/sessions/reset` |
| `NOCOPY_REQUIRE_ADMIN_AUTH` | `false` | Set `true` in prod to fail-closed on operator endpoints even if `NOCOPY_ADMIN_TOKEN` is unset |
| `NOCOPY_STRICT_ENTITLEMENTS` | `false` | Set `true` in prod to reject `?plan=pro` and require expiring HMAC-signed `X-Entitlement-Token` |
| `NOCOPY_SDUI_TOKEN_TTL` | `900` | Expiry window in seconds for HMAC-signed SDUI action tokens |
| `NOCOPY_ENTITLEMENT_TOKEN_TTL` | `3600` | Expiry window in seconds for HMAC-signed `X-Entitlement-Token` headers |
| `NOCOPY_DEMO_RATE_LIMIT_PER_MIN` | `30` | Per-IP sliding-window request cap per minute for public demo & target-register endpoints |
| `NOCOPY_MAX_UPSTREAM_BODY_BYTES` | `5242880` | Hard response-body size limit (5 MB) on proxied upstream fetches |
| `NOCOPY_ALLOW_PRIVATE_TARGETS` | `false` | Keep `false` to block SSRF to loopback, RFC1918, CGNAT, metadata IPs, and DNS rebinding |
| `NOCOPY_TRUST_PROXY_HEADERS` | `true` | Read leftmost `X-Forwarded-For` IP behind reverse proxies (e.g. Render) |
| `NOCOPY_COMPOSITE_RISK_TTL` | `1800` | Seconds before composite client/account risk profiles expire |
| `NOCOPY_EXPOSE_DECODE_MAP_HEADER` | `false` | Keep `false` so `X-Shield-Decode-Map` is never emitted on API responses |
| `NOCOPY_CORS_ORIGINS` | `*` | Comma-separated allowed origins (override to your frontend origin in prod) |
| `NOCOPY_BASE_URL` | `http://127.0.0.1:8000` | Target base URL used by `harness/rea_recon.py` |

## Tradeoffs & Limitations

- **Threat model boundary:** Anything executing in a user's browser can eventually be inspected by a human with DevTools or CDP heap access. NoCopy is not client-side DRM; it targets automated AI scraping economics (`morluto/rea`, `alextnetto/res`). Proprietary pricing, entitlements, and core workflows still need to move behind server-side SDUI/BFF endpoints rather than sitting in client JS bundles.
- **SPA hydration & CDN caching:** GhostDOM parses and mutates HTML at the gateway, stripping test attributes and appending an offscreen trap container. Strict React/Next.js SSR hydration can warn if injected nodes land inside a hydration root (inserting at `<head>` start and `<body>` end avoids most cases, but custom root setups need verification). Per-session polymorphic keys and single-use decoder nonces also force `Cache-Control: private, no-store`, so protected responses cannot be cached on a shared CDN.
- **Measured latency overhead:** On local Python 3.14 + SQLite WAL (50 requests via ASGI `TestClient`), protected JSON routes measured `31.2 ms` p50 (`76.0 ms` p95) vs `10.7 ms` baseline (`~20.5 ms` p50 overhead), and protected HTML routes measured `32.6 ms` p50 (`46.9 ms` p95) vs `9.2 ms` baseline (`~23.5 ms` p50 overhead). Most of that comes from synchronous SQLite writes (`sessions`, `client_risk_profiles`, `trace_logs`) and BeautifulSoup DOM parsing; moving session/risk state to Redis and using a streaming HTML rewriter would cut overhead materially.
- **Shared NAT collisions:** Binding risk to IPv4 `/24` subnets stops trivial cookie rotation, but multiple users sharing one corporate or campus NAT can inherit elevated risk until `NOCOPY_COMPOSITE_RISK_TTL` expires unless requests include distinct `Authorization` or account headers.
- **Universal Proxy scope:** Rewriting HTML `src`/`href`/`action`/`srcset` and CSS `url(...)`/`@import` covers typical server-rendered and static-asset paths, but SPAs that construct dynamic root-relative URLs inside bundled JS (e.g. `fetch('/api/...')` with custom routers) still work best with `NoCopyShieldMiddleware` or same-origin deployment.

## License

Licensed under **Business Source License 1.1 (`BUSL-1.1`)**. See [LICENSE](LICENSE).

- **Allowed:** Inspect, audit, modify, and run NoCopy in production to protect your own applications and APIs.
- **Restricted:** Offering NoCopy (or derivative works) to third parties as a hosted, managed, or competing commercial service requires a separate commercial license from **Team-Antimatr**.
- **Conversion:** Converts to **Apache License 2.0** on **2030-12-30** (or 4 years after each version's publication).
