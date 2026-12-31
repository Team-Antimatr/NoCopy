# NoCopy 

> **Deterministic, zero-LLM runtime defense gateway protecting SaaS frontends, APIs, and paid workflows against AI-assisted reverse engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).**

---

## 1. Repo Description

Modern AI reverse-engineering frameworks (`REA`, `RES`) wire LLMs into browser automation and module unbundlers to harvest DOM selectors, hardcoded client configs, JSON API schemas, and client-side paywall rules in seconds—turning weeks of startup engineering into a 30-minute clone.

**NoCopy** sits in front of your web app and APIs as a fast, deterministic Python/FastAPI shield. Instead of alerting scrapers with `403 Forbidden` or slowing down real users with CAPTCHAs, it strips predictable DOM hooks, scrambles API contracts per session, locks paid logic server-side, and silently routes detected scrapers into watermarked `200 OK` **Shadow Deception**.

### Project Structure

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
│   ├── index.html             # Responsive Figma-matched landing UI & live FastAPI Attack Console
│   ├── styles.css             # Dark-mode design system (Google Sans Flex & Source Code Pro)
│   ├── app.js                 # Vanilla JS console controller & live Spectator Radar polling
│   └── assets/                # Custom architecture & showcase graphics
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
├── AGENTS.md                  # AI Coding Agent integration & Anti-REA security rules
├── LICENSE                    # Business Source License 1.1 (BUSL-1.1)
├── render.yaml                # One-click Render deployment blueprint
├── requirements.txt
└── README.md
```

---

## 2. Solution

Instead of making an impossible promise to stop all reverse engineering, **NoCopy** acts as a fast, deterministic runtime shield and deception proxy built around **four simple pillars** (see [docs/Anti-REA-Shield-Architecture.pdf](docs/Anti-REA-Shield-Architecture.pdf)):

1. **GhostDOM & Honeypot Gate:** Places invisible buttons and links in your HTML that real human users never see or click, but AI scrapers reading raw code inevitably trigger—immediately flagging the session and removing predictable QA tags (`data-testid`, `data-cy`).
2. **Polymorphic API (Stops Network Sniffers):** Scrambles JSON response keys per session, shuffles key order, mixes in harmless fake fields, and masks values—so automated API schema mappers break while real user browsers decode everything seamlessly.
3. **Server-Driven UI (SDUI) Paywall Gate:** Eliminates client-side `if (user.plan === "pro")` checks. Paid features and business rules stay strictly on the server so inspecting the frontend JS bundle reveals zero unlocked Pro logic.
4. **Hidden Spectator & Altered Signals (Silent Deception):** Watches for scraping behavior passively in the background without slowing down real users. When a scraper is caught, NoCopy does **not** show a `403` error—it silently returns realistic fake fallback data (`200 OK`) with invisible watermarks so bots never know they were poisoned.

---

## 3. Availability

NoCopy is available in **3 ways**:

### A. Live Cloud Service (Render)
- **Live Demo & Console:** [https://nocopy-hkqt.onrender.com/](https://nocopy-hkqt.onrender.com/)
- **Interactive Swagger API Docs:** [https://nocopy-hkqt.onrender.com/docs](https://nocopy-hkqt.onrender.com/docs)
- **Universal Proxy:** Register any target via `POST /api/targets/register` and test through `/proxy/target`
- **Live Telemetry:** `GET /api/spectator/radar` & `GET /api/logs`

### B. Open-Source Self-Host & Drop-in Middleware
Run locally or deploy to Render via `render.yaml`:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Or add 1-line protection to any existing Python/FastAPI backend:
```python
from backend.middleware import NoCopyShieldMiddleware
app.add_middleware(NoCopyShieldMiddleware, exclude_paths={"/health", "/docs", "/openapi.json"})
```

#### Environment & Security Toggles
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./anti_rea.db` | Database URL (SQLite auto-enables WAL mode + 5s busy timeout; NeonDB PostgreSQL supported) |
| `NOCOPY_SECRET_SALT` | `hackmas-2026-nocopy-salt` | HMAC signing secret for polymorphic seeds, value ciphers, watermarks, and SDUI tokens |
| `NOCOPY_ADMIN_TOKEN` | `""` | Admin token required in `X-Shield-Admin-Token` to modify the global proxy target (`scope="global"`) |
| `NOCOPY_STRICT_ENTITLEMENTS` | `false` | Set `true` in production to reject `?plan=pro` and require signed `X-Entitlement-Token` |
| `NOCOPY_ALLOW_PRIVATE_TARGETS` | `false` | Keep `false` to block SSRF to loopback, RFC1918, CGNAT, metadata IPs, and DNS-rebinding hosts |
| `NOCOPY_TRUST_PROXY_HEADERS` | `true` | Honor leftmost `X-Forwarded-For` IP behind reverse proxies (e.g., Render) |
| `NOCOPY_COMPOSITE_RISK_TTL` | `1800` | Seconds before composite client/account risk profiles decay |
| `NOCOPY_EXPOSE_DECODE_MAP_HEADER` | `false` | Keep `false` so `X-Shield-Decode-Map` is never leaked on HTTP API responses |
| `NOCOPY_CORS_ORIGINS` | `*` | Comma-separated allowed CORS origins |
| `NOCOPY_BASE_URL` | `http://127.0.0.1:8000` | Target base URL for `harness/rea_recon.py` |

### C. AI-Native Coding Agent Guide (`AGENTS.md`)
Drop [AGENTS.md](AGENTS.md) into any startup repository so AI coding agents (Cursor, Claude Code, Codex, Antigravity) automatically follow Anti-REA rules and wire NoCopy into the project.

---

## 4. License Information

`NoCopy` is licensed under the **Business Source License 1.1 (`BUSL-1.1`)** — see [LICENSE](LICENSE).

- **Licensor:** Team-Antimatr
- **Allowed:** Inspect, audit, modify, evaluate, and run NoCopy in production solely to protect your **own** applications and APIs.
- **Restricted:** You may **not** offer NoCopy (or modified/derivative works) to third parties as a hosted, managed, or competing commercial product or service without a separate commercial license from **Team-Antimatr**.
- **Change Date & Conversion:** Converts automatically to **Apache License 2.0** on **2030-12-30** (or 4 years after each version's publication).
