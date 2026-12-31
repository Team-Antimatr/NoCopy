# NoCopy — Anti-REA Shield (GhostDOM, Composite Spectator & Server-Driven Gateway)

Deterministic, zero-LLM runtime defense gateway protecting SaaS frontends and APIs against AI-assisted reverse engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

## Project Structure

```text
NoCopy/
├── backend/
│   ├── config.py              # Settings (DATABASE_URL, admin token, composite TTL, security toggles)
│   ├── database.py            # SQLAlchemy engine (SQLite WAL + busy_timeout + additive migrations)
│   ├── models.py              # SessionRecord, ClientRiskProfile, ProxyTargetRecord, DecoderNonce, TraceLog
│   ├── orchestrator.py        # Deterministic Request -> Analyser -> Blocking triad & composite risk binding
│   ├── main.py                # FastAPI app, compiled decoder endpoint, attack demo, tamper & watermark APIs
│   ├── middleware.py          # Contract-safe NoCopyShieldMiddleware (compatible & polymorphic modes)
│   ├── modules/
│   │   ├── ghostdom.py        # Module 1: GhostDOM (WCAG-safe), continuous RES/#__re-out guard & honeypots
│   │   ├── polymorphic.py     # Module 2: HMAC keys, session-XOR values & single-use compiled JS decoder
│   │   ├── sdui.py            # Module 3: Server-Driven UI Paywall Gate & Server-Side Action Engine
│   │   └── spectator.py       # Phase 2+: Composite IP/UA/Account risk, enumeration & bundle sweep scoring
│   ├── fixtures/
│   │   └── snipy.py           # Local Snipy Pro mock (/unprotected/* vs /protected/* + SDUI actions)
│   └── gateway/
│       ├── snipy_proxy.py     # Snipy-specific reverse-proxy wrapper (/proxy/snipy/*)
│       └── universal_proxy.py # Session-scoped, DNS-SSRF-hardened proxy with HTML/CSS asset rewriting
├── frontend/
│   ├── index.html             # Zero-build semantic UI & interactive inline SVG architecture flows
│   ├── styles.css             # Neutral dark design token system (Inter & JetBrains Mono)
│   └── app.js                 # Vanilla JS console controller, scrollspy & live telemetry
├── harness/
│   └── rea_recon.py           # Automated REA-style recon & .txt report generator
├── tests/
│   ├── test_backend_mvp.py               # Phase 1 GhostDOM, Polymorphic, Honeypot & SDUI tests
│   ├── test_spectator_phase2.py          # Phase 2 Hidden Spectator passive escalation tests
│   ├── test_universal_and_middleware.py  # Universal Proxy & drop-in middleware tests
│   └── test_security_and_improvements.py # Hardening, composite risk, DNS SSRF, rewriting & SDUI action tests
├── docs/
│   ├── Anti-REA-Shield-Architecture.pdf
│   └── architecture-diagram.png
├── requirements.txt
├── render.yaml
├── AGENTS.md                  # AI Coding Agent integration & Anti-REA security rules
└── README.md
```

## Key Runtime Defenses (v0.3.0)

- **Zero Wire Decode Header (`X-Shield-Decode-Map` Removed):** Polymorphic endpoints never ship plaintext reverse key maps in HTTP headers. String values use a per-session HMAC-derived XOR cipher, and browser frontends receive a **single-use, session-bound compiled JS decoder closure** (`/api/shield/decoder.js?n=...` or `/__shield/decoder.js?n=...`) burned on first fetch.
- **Continuous, Trap-Aware Client Guard:** Replaces one-shot timers with a live `Object.defineProperty(window, '__re', ...)` setter trap, `MutationObserver` watching for RES's `#__re-out` offscreen `<article>` dumps, continuous prototype checks (`fetch`, `XHR.open/send`, `Response.json/text`, `WebSocket`), CDP/WebDriver checks, and WCAG-safe untrusted/zero-trajectory click sensors.
- **Composite Risk Binding:** Binds risk state across `ClientRiskProfile` keys (`IP subnet + TLS/JA3 + UA/Client Hints` and authenticated `Account/Authorization` identity) so rotating `X-Shield-Session` or clearing cookies cannot reset `risk_score` to `0`.
- **Real-Chrome / REA Behavioral Scoring:** Detects sequential ID/pagination enumeration (`/products/1..7`), direct JS bundle harvesting, robotic low-jitter polling, and broad route crawls—serving `200 OK` watermarked decoys and sandbox JS stubs to shadow sessions.
- **Universal Proxy Fidelity & Security:** Session-scoped target registration (admin-token gated for `scope="global"`), DNS-resolved SSRF checks at both registration and fetch/redirect time, root-relative URL rewriting across HTML and CSS, `Authorization`/upstream `Cookie` forwarding, and exact upstream HTTP status preservation on clean sessions.
- **Contract-Safe Middleware & SDUI Action Engine:** `NoCopyShieldMiddleware` defaults to `api_mode="compatible"` (zero breakage for unmodified frontends) with opt-in `api_mode="polymorphic"`. Proprietary pricing, entitlements, and workflows belong behind `SDUIEngine` (`POST /protected/api/sdui/action`), never inside client JS bundles.

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

- **Live Interactive Console:** `http://127.0.0.1:8000/`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **REA Recon CLI:** `.\.venv\Scripts\python.exe -m harness.rea_recon`

## Environment & Security Toggles

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./anti_rea.db` | Database connection URL (SQLite automatically enables WAL mode + 5s busy timeout) |
| `NOCOPY_SECRET_SALT` | `hackmas-2026-nocopy-salt` | HMAC signing secret for polymorphic seeds, value ciphers, watermarks, and SDUI tokens |
| `NOCOPY_ADMIN_TOKEN` | `""` | Admin token required in `X-Shield-Admin-Token` to modify the global default proxy target (`scope="global"`) |
| `NOCOPY_STRICT_ENTITLEMENTS` | `false` | Set `true` in production to reject query/header `?plan=pro` and require signed `X-Entitlement-Token` |
| `NOCOPY_ALLOW_PRIVATE_TARGETS` | `false` | Keep `false` to block SSRF to loopback, RFC1918, CGNAT, cloud metadata IPs, and DNS-rebinding hosts |
| `NOCOPY_TRUST_PROXY_HEADERS` | `true` | Honor leftmost `X-Forwarded-For` IP when deployed behind a reverse proxy (e.g., Render) |
| `NOCOPY_COMPOSITE_RISK_TTL` | `1800` | Seconds before composite client/account risk profiles decay |
| `NOCOPY_EXPOSE_DECODE_MAP_HEADER` | `false` | Keep `false` so `X-Shield-Decode-Map` is never leaked on HTTP API responses |
| `NOCOPY_CORS_ORIGINS` | `*` | Comma-separated allowed CORS origins (disables `allow_credentials` automatically when `*`) |
| `NOCOPY_BASE_URL` | `http://127.0.0.1:8000` | Target base URL for `harness/rea_recon.py` |

## License

`NoCopy` is licensed under the **Business Source License 1.1 (`BUSL-1.1`)** — see [LICENSE](LICENSE).

- **Allowed:** Inspect, audit, evaluate, contribute, and run NoCopy in production to protect your **own** applications and APIs.
- **Restricted:** You may **not** offer NoCopy (or derivative works) to third parties as a hosted, managed, or competing commercial product or service without a separate commercial license from **Team-Antimatr**.
- **Conversion:** Converts automatically to **Apache License 2.0** on **2030-12-30** (or 4 years after each version's publication).


