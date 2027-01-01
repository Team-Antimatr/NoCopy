<div align="center">

# NoCopy

**Developer-first IP posture, build-time hardening, and silent runtime anti-reconnaissance against automated AI reverse-engineering.**

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL--1.1-9d4edd?style=flat-square)](LICENSE)
[![CLI: Node 20+ Zero Deps](https://img.shields.io/badge/CLI-Node%2020%2B%20%C2%B7%200%20Deps-140d1e?style=flat-square&labelColor=3c096c)](packages/cli/README.md)
[![Runtime: FastAPI · Python 3.11+](https://img.shields.io/badge/Runtime-FastAPI%20%C2%B7%20Python%203.11%2B-140d1e?style=flat-square&labelColor=3c096c)](backend/main.py)
[![Verification: 43 Passing](https://img.shields.io/badge/Checks-30%20Pytest%20%2B%2013%20Node-103320?style=flat-square&color=16a34a)](tests/test_hardening.py)

<br />

[**Live Console**](https://nocopy-hkqt.onrender.com/) &nbsp;&middot;&nbsp;
[**Executive HTML Report**](https://nocopy-hkqt.onrender.com/api/audit/benchapp/report.html?mode=compare) &nbsp;&middot;&nbsp;
[**CLI Guide**](packages/cli/README.md) &nbsp;&middot;&nbsp;
[**MCP Server**](packages/mcp/README.md) &nbsp;&middot;&nbsp;
[**Next.js SDK**](packages/next/README.md) &nbsp;&middot;&nbsp;
[**OpenAPI Docs**](https://nocopy-hkqt.onrender.com/docs)

</div>

---

## Why NoCopy

Modern AI reverse-engineering toolkits combine two automated vectors that traditional WAFs miss:

1. **Static artifact harvesting (`morluto/rea`):** Pulls exposed `.map` source maps, unbundles client chunks, scrapes `NEXT_PUBLIC_*` / hardcoded keys, and extracts client-side pricing formulas, paywall checks, and system prompts in minutes.
2. **Live behavioral reconnaissance (`alextnetto/res`):** Drives a real authenticated browser to harvest `data-testid` / `data-pendo-id` selectors, monkey-patch `window.fetch` / `XHR` / `WebSocket` (`window.__re`), map clean REST/GraphQL schemas, and crawl sequential endpoints.

Conventional WAFs either miss real-Chrome sessions or return noisy `403`/`429` errors that immediately signal the scraper to rotate proxies and headers. **NoCopy defends both layers** — eliminating static/build-time IP leaks locally with zero runtime overhead, and degrading live automated recon silently on `200 OK` with watermarked decoys.

---

## Architecture Overview

![NoCopy architecture](docs/architecture-diagram.png)

| Layer | Where It Runs | What It Does |
| :--- | :--- | :--- |
| **Static & Build-Time Posture** ([`packages/cli`](packages/cli/README.md)) | Local terminal & GitHub Actions (**100% local · Zero-Source-Retention**) | Zero-dependency Node.js CLI auditing Next.js, Vite, and Web repos across **6 exposure dimensions (`D1–D6`)**. Exports dark-mode Executive HTML, SARIF 2.1.0 for GitHub Code Scanning, PR Markdown, and build-time Next.js hardening (`0 ms` runtime latency, `aria-*` preserved). |
| **Shift-Left Coding-Agent MCP** ([`packages/mcp`](packages/mcp/README.md)) | Claude Code, Cursor, Codex & Antigravity (**100% local stdio**) | Zero-dependency JSON-RPC 2.0 MCP server (`nocopy_audit_code`, `nocopy_suggest_split`, `nocopy_scan_repo`) that catches client-side paywalls, pricing formulas, and system prompts while code is written and generates `"use server"` split refactors. |
| **Next.js Build, Edge & Trap-Street SDK** ([`packages/next`](packages/next/README.md)) | `next.config.ts`, Edge Middleware & Route Handlers (**Web Crypto · 0 `node:*` imports**) | Drop-in `withNoCopy` config wrapper, fail-open tenant-scoped Edge Anti-Recon Middleware (`/32` IP + `applyInternalHeaders()` spoof stripping so `x-nocopy-*` never leaks to browsers), and covert 24–32 bit confidence-scored per-tenant Trap-Street watermarking. |
| **GhostDOM & Continuous Client Guard** ([`ghostdom.py`](backend/modules/ghostdom.py)) | Python Gateway / Middleware | Strips QA & telemetry selectors (`data-testid`, `data-cy`, `data-pendo-id`, Sentry tags) while preserving WCAG `aria-*`. Injects a `<head>` guard (`window.__re` setter trap, `#__re-out` `MutationObserver`, native `fetch`/`XHR`/`Response`/`WebSocket` integrity checks, passive click sensors) and offscreen honeypot traps. |
| **Polymorphic API & Compiled Decoder** ([`polymorphic.py`](backend/modules/polymorphic.py)) | Gateway / Middleware (`api_mode="polymorphic"`) | Renames JSON keys with per-session HMAC digests, XOR-encodes string values with a session-derived key, and mixes chaff fields. Never emits plaintext decode maps in HTTP headers; serves a single-use nonce-bound compiled JS decoder closure (`/api/shield/decoder.js?n=...`). |
| **Server-Driven UI & Action Gate** ([`sdui.py`](backend/modules/sdui.py)) | Backend (`SDUIEngine`) | Moves pricing curves, paywall entitlements, and gated workflows off client JS bundles behind expiring HMAC-signed, session-bound action tokens. |
| **Composite Spectator & Shadow Deception** ([`spectator.py`](backend/modules/spectator.py), [`orchestrator.py`](backend/orchestrator.py)) | Backend Orchestrator | Scores cadence, sequential ID enumeration (`/products/1..7`), JS bundle sweeps, and tamper beacons across `IPv4 /24` (or `IPv6 /48`) + TLS/JA3 + UA + optional authenticated account hash. Flagged sessions stay on `200 OK` and receive indexed watermarked decoys (`_trace_wm`) and sandbox JS stubs. |

---

## Real Output: Before vs. After

### 1. Static Next.js 15 Audit (`packages/cli` vs. `benchapp/`)

Captured verbatim from `node packages/cli/bin/nocopy.mjs compare ./benchapp/unprotected ./benchapp/hardened --no-color`:

```text
╭────────────────────────────────────────────────────────────────────────────╮
│ ◆ NoCopy  Before vs. After Hardening Comparison   100% LOCAL · ZERO-UPLOAD │
╰────────────────────────────────────────────────────────────────────────────╯
  Before: benchapp-unprotected (17 findings)  →  After: benchapp-hardened (0 findings)
  Extraction Posture:  Automated < 1 hr extraction   ━━▶   Blocked (manual rebuild required)
  Delta:  17/17 static & API leaks eliminated · 0 remaining

  DIMENSION-BY-DIMENSION POSTURE DELTA
  ──────────────────────────────────────────────────────────────────────────────
  D1  Static Artifact Exposure      CRITICAL  →    LOW      (4 → 0)
  D2  Client-Side IP Density        CRITICAL  →    LOW      (3 → 0)
  D3  Behavioral Recon Surface        HIGH    →    LOW      (4 → 0)
  D4  Data, API & AI Extraction     CRITICAL  →    LOW      (4 → 0)
  D5  Forensic & Legal Readiness      HIGH    →    LOW      (2 → 0)
  D6  Non-Technical Moat Advisory     HIGH    →  MODERATE   (advisory)
  ──────────────────────────────────────────────────────────────────────────────
  Eliminated Rule Classes: NC-D1-001, NC-D1-002, NC-D1-004, NC-D1-005, NC-D2-001, NC-D2-002,
  NC-D2-003, NC-D3-001, NC-D3-002, NC-D3-003, NC-D4-001, NC-D4-002, NC-D4-003, NC-D5-001, NC-D5-002
```

### 2. Runtime Polymorphic API & Silent `200 OK` Shadow Deception

Captured locally against the bundled Snipy fixture (`uvicorn backend.main:app --port 8000`):

<details open>
<summary><strong>Step 1 — Unprotected API exposes raw production keys and limits</strong></summary>

```bash
curl -s http://127.0.0.1:8000/unprotected/api/snippets
```

```json
{
  "app": "Snipy Pro",
  "plan": "free",
  "snippets": [
    { "id": "snip-101", "title": "FastAPI JWT Dependency", "language": "python", "pro_only": false }
  ],
  "limits": { "max_snippets": 5, "ai_refactor": false }
}
```

</details>

<details open>
<summary><strong>Step 2 — Protected clean session: HMAC keys, session-XOR values, zero wire decode map</strong></summary>

```bash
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
    { "k_996543a1": "v_5a66:Kf6ifKeWdmo=", "k_bc8b4b7b": "v_5a66:Kum_ZOXJ", "k_46d0e400": false }
  ]
}
```

</details>

<details open>
<summary><strong>Step 3 — Triggered scraper silently stays on <code>200 OK</code> with an indexed watermarked decoy</strong></summary>

```bash
curl -s "http://127.0.0.1:8000/protected/__trap/export-schema?sid=demo-clean-01" > /dev/null
curl -s -H "X-Shield-Session: demo-clean-01" http://127.0.0.1:8000/protected/api/snippets
```

```json
{
  "plan": "enterprise_sandbox_decoy",
  "snippets": [
    { "id": "decoy-001", "title": "Sample Public Hello World", "language": "plaintext", "code": "print('decoy-sandbox-output')", "pro_only": false }
  ],
  "limits": { "max_snippets": 1, "ai_refactor": false },
  "_notice": "rate_tier_degraded_fallback",
  "_trace_wm": "wm_38d7331d51"
}
```

Rotating `X-Shield-Session` or dropping cookies from the same IP/UA still inherits shadow risk via `client_risk_profiles`, and `POST /api/watermark/verify` attributes `wm_38d7331d51` back to `demo-clean-01` via an indexed `watermark_id` lookup.

</details>

---

## Live Demo

- **Interactive Console & In-Memory Code Audit:** https://nocopy-hkqt.onrender.com/
- **Executive HTML Report (BenchApp Before vs. After):** https://nocopy-hkqt.onrender.com/api/audit/benchapp/report.html?mode=compare
- **Live BenchApp Posture JSON:** `GET /api/audit/benchapp`
- **OpenAPI / Swagger Docs:** https://nocopy-hkqt.onrender.com/docs
- **Universal Proxy:** Register a session-scoped target via `POST /api/targets/register` (defaults to `polymorphic: false` for safe SPA compatibility) and browse at `/proxy/target`

> **Production Safety on Render:** Hosted Render deployments automatically enforce fail-closed admin auth (`403` on `/api/logs`, `/api/sessions`, `/api/watermark/verify`, and `/api/sessions/reset`), strict signed entitlements, demo rate limiting, security headers, and demo-scoped public Spectator Radar redaction.

---

## Quickstart

### A. Local Next.js / Web CLI Audit (Zero `npm install` Required)

Requires **Node.js 20+**. Zero external packages, zero network calls:

```bash
# 1. Audit the unprotected Next.js 15 BenchApp and export HTML + SARIF 2.1.0 reports
node packages/cli/bin/nocopy.mjs scan ./benchapp/unprotected \
  --html nocopy-audit.html \
  --sarif nocopy-posture.sarif \
  --fail-on critical

# 2. Measure Before vs. After hardening delta
node packages/cli/bin/nocopy.mjs compare ./benchapp/unprotected ./benchapp/hardened \
  --html nocopy-delta.html

# 3. Scaffold a GitHub Actions CI gate and Next.js build-hardening snippet
node packages/cli/bin/nocopy.mjs init . --write

# 4. Run CLI, MCP, and Next.js SDK verification suites
node --test packages/cli/test/cli.test.mjs packages/mcp/test/mcp.test.mjs packages/next/test/next.test.mjs
```

### B. Next.js Edge Shield, Trap-Street & Coding-Agent MCP

Both `@nocopy/next` (Web Crypto API, zero `node:*` imports, compatible with Vercel Edge Runtime, Cloudflare Workers, and Node 20+) and `@nocopy/mcp` ship with zero runtime dependencies:

```ts
// middleware.ts — Fail-open tenant-scoped Edge shield (never leaks x-nocopy-* to browser responses)
import { NextResponse } from "next/server";
import { applyInternalHeaders, createNoCopyEdgeShield } from "@nocopy/next";

const shield = createNoCopyEdgeShield({
  tenantId: "acme-prod",
  secret: process.env.NOCOPY_SECRET!,
  mode: "SILENT_CANARY",
});

export async function middleware(request: Request) {
  const decision = await shield.evaluate(request);
  const requestHeaders = applyInternalHeaders(request, decision);
  return NextResponse.next({ request: { headers: requestHeaders } });
}
```

Connect `@nocopy/mcp` to Claude Code, Cursor, Codex, or Antigravity via `.mcp.json`:

```json
{
  "mcpServers": {
    "nocopy": {
      "command": "node",
      "args": ["/absolute/path/to/NoCopy/packages/mcp/bin/nocopy-mcp.mjs"]
    }
  }
}
```

### C. Runtime Shield Gateway & Verification Suite

Requires **Python 3.11+**:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Run the automated before/after recon comparison against a running server:

```powershell
.\.venv\Scripts\python.exe -m harness.rea_recon
```

### D. Drop-in FastAPI Middleware

`NoCopyShieldMiddleware` defaults to `api_mode="compatible"` so existing frontends keep working without changes while getting GhostDOM, continuous tamper handling (`/__shield/signal`), composite risk binding, honeypots (`/__trap/*`), and `200 OK` shadow decoys. Pass `api_mode="polymorphic"` to enable per-session key scrambling and compiled JS decoders (`/__shield/decoder.js`).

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

---

## Repository Structure

```text
NoCopy/
├── packages/
│   ├── cli/               # Zero-dependency Node.js CLI (@nocopy/cli): D1–D6 scanner, HTML/SARIF/Markdown reporters & tests
│   ├── mcp/               # Zero-dependency MCP server (@nocopy/mcp) for Claude Code, Cursor, Codex & Antigravity
│   └── next/              # Edge-native Web Crypto Next.js SDK (@nocopy/next): withNoCopy, Edge shield & Trap-Street engine
├── benchapp/
│   ├── unprotected/       # Next.js 15 App Router baseline (17 static, client-IP, DOM, API & AI leaks)
│   └── hardened/          # Hardened Next.js 15 App Router counterpart (0 leaks, Server Actions, auth/rate-limit, canary)
├── backend/
│   ├── main.py            # FastAPI gateway, posture audit endpoints, admin auth & security headers
│   ├── middleware.py      # Drop-in FastAPI/Starlette NoCopyShieldMiddleware
│   ├── orchestrator.py    # Composite risk binding, expiring entitlement tokens & sliding-window rate limits
│   ├── gateway/           # Async bounded universal_proxy.py & snipy_proxy.py with DNS-checked SSRF guards
│   └── modules/           # ghostdom.py, polymorphic.py, sdui.py, spectator.py, posture_scanner.py
├── frontend/              # Zero-build interactive Posture Audit Console, In-Memory Sandbox & Spectator Radar UI
├── harness/               # Automated before/after recon script writing reports to reports/
└── tests/                 # 30 pytest cases covering gateway, hardening, proxy fidelity, tokens, NAT isolation & posture routes
```

---

## Configuration

<details>
<summary><strong>Environment variables reference (15 settings)</strong></summary>

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./anti_rea.db` | SQLAlchemy DB URL (SQLite enables WAL + 5s busy timeout; PostgreSQL supported) |
| `NOCOPY_SECRET_SALT` | `hackmas-2026-nocopy-salt` | HMAC key for polymorphic seeds, XOR value keys, watermarks, and SDUI tokens (override in prod) |
| `NOCOPY_ADMIN_TOKEN` | `""` | Required in `X-Shield-Admin-Token` for global proxy targets, `/api/logs`, `/api/sessions`, `/api/watermark/verify`, and `/api/sessions/reset` |
| `NOCOPY_REQUIRE_ADMIN_AUTH` | `false` (`true` on Render) | Fail-closed (`403`) on operator endpoints even if `NOCOPY_ADMIN_TOKEN` is unset |
| `NOCOPY_STRICT_ENTITLEMENTS` | `false` (`true` on Render) | Reject `?plan=pro` and require expiring HMAC-signed `X-Entitlement-Token` |
| `NOCOPY_SDUI_TOKEN_TTL` | `900` | Expiry window in seconds for HMAC-signed SDUI action tokens |
| `NOCOPY_ENTITLEMENT_TOKEN_TTL` | `3600` | Expiry window in seconds for HMAC-signed `X-Entitlement-Token` headers |
| `NOCOPY_DEMO_RATE_LIMIT_PER_MIN` | `30` | Per-IP sliding-window request cap per minute for public demo, snippet audit & target-register endpoints |
| `NOCOPY_MAX_UPSTREAM_BODY_BYTES` | `5242880` | Hard response-body size limit (5 MB) on streamed async upstream proxy fetches |
| `NOCOPY_ALLOW_PRIVATE_TARGETS` | `false` | Keep `false` to block SSRF to loopback, RFC1918, CGNAT, metadata IPs, and DNS rebinding |
| `NOCOPY_TRUST_PROXY_HEADERS` | `true` | Read leftmost `X-Forwarded-For` IP behind reverse proxies (e.g. Render) |
| `NOCOPY_COMPOSITE_RISK_TTL` | `1800` | Seconds before composite client/account risk profiles expire |
| `NOCOPY_EXPOSE_DECODE_MAP_HEADER` | `false` | Keep `false` so `X-Shield-Decode-Map` is never emitted on API responses |
| `NOCOPY_CORS_ORIGINS` | `*` | Comma-separated allowed origins (override to your frontend origin in prod) |
| `NOCOPY_BASE_URL` | `http://127.0.0.1:8000` | Target base URL used by `harness/rea_recon.py` |

</details>

---

## Tradeoffs & Scope Boundaries

- **Client-side boundary:** Anything executing in a user's browser can eventually be inspected by a human with DevTools or CDP heap access. NoCopy is not client-side DRM; it eliminates accidental static/API handouts and degrades automated extraction economics (`morluto/rea`, `alextnetto/res`). Sensitive pricing curves, entitlements, and LLM prompts must live behind Next.js Server Actions or SDUI/BFF endpoints.
- **Build-time vs. runtime tradeoffs:** Stripping QA selectors and source maps at build time (`next.config.ts` `compiler.reactRemoveProperties` + `productionBrowserSourceMaps: false`) adds **0 ms runtime latency** and keeps full CDN caching and React SSR hydration intact. Runtime HTML parsing (`GhostDOM`) and per-session polymorphic responses add middleware overhead and require `Cache-Control: private, no-store`, disabling shared CDN caching on polymorphic routes.
- **Measured runtime gateway latency:** On local Python 3.14 + SQLite WAL (50 requests via ASGI `TestClient`), protected JSON routes measured `31.2 ms` p50 (`76.0 ms` p95) vs. `10.7 ms` baseline (`~20.5 ms` overhead), and protected HTML routes measured `32.6 ms` p50 (`46.9 ms` p95) vs. `9.2 ms` baseline (`~23.5 ms` overhead). Moving session/risk state from synchronous SQLite writes to Redis and adopting a streaming HTML rewriter cuts runtime overhead materially.
- **Shared NAT handling:** Binding anonymous risk to IPv4 `/24` (or IPv6 `/48`) subnets blocks trivial cookie rotation. Clean authenticated users (`Authorization` / account key) behind a shared corporate or campus NAT are capped at `watch` tier (`risk <= 55`) so one anonymous scraper does not poison unrelated logged-in sessions.
- **Universal Proxy scope:** Rewriting HTML `src`/`href`/`action`/`srcset` and CSS `url(...)`/`@import` covers server-rendered apps and static assets; SPAs that synthesize root-relative API paths dynamically inside bundled JS work best with `NoCopyShieldMiddleware` or same-origin deployment.

---

## License

Licensed under **Business Source License 1.1 (`BUSL-1.1`)**. See [LICENSE](LICENSE).

- **Allowed:** Inspect, audit, modify, and run NoCopy in production to protect your own applications and APIs.
- **Restricted:** Offering NoCopy (or derivative works) to third parties as a hosted, managed, or competing commercial service requires a separate commercial license from **Team-Antimatr**.
- **Conversion:** Converts to **Apache License 2.0** on **2030-12-30** (or 4 years after each version's publication).
