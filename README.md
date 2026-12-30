# NoCopy — Anti-REA Shield (GhostDOM & Polymorphic API Gateway)

Deterministic, zero-LLM runtime defense gateway protecting SaaS frontends and APIs against AI-assisted reverse engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

## Project Structure

```text
NoCopy/
├── backend/
│   ├── config.py              # Settings (DATABASE_URL, security toggles, salts, target URLs)
│   ├── database.py            # SQLAlchemy engine (SQLite WAL + busy_timeout) & session lifecycle
│   ├── models.py              # SessionRecord, TraceLog, PolymorphicMapping
│   ├── orchestrator.py        # Deterministic Request -> Analyser -> Blocking triad & HMAC entitlements
│   ├── main.py                # FastAPI app, in-process attack demo, tamper signal & watermark APIs
│   ├── middleware.py          # Drop-in NoCopyShieldMiddleware preserving upstream headers & cookies
│   ├── modules/
│   │   ├── ghostdom.py        # Module 1: GhostDOM (WCAG-safe), Pre-Load RES Guard & Honeypot Gate
│   │   ├── polymorphic.py     # Module 2: HMAC Polymorphic API Transformer & Shadow Decoys
│   │   ├── sdui.py            # Module 3: Server-Driven UI Paywall Gate
│   │   └── spectator.py       # Phase 2: Hidden Spectator Engine & Trap-Street Watermarking
│   ├── fixtures/
│   │   └── snipy.py           # Local Snipy Pro mock (/unprotected/* vs /protected/*)
│   └── gateway/
│       ├── snipy_proxy.py     # Snipy-specific reverse-proxy wrapper (/proxy/snipy/*)
│       └── universal_proxy.py # SSRF-hardened reverse-proxy for any URL (/proxy/target/*)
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
│   └── test_security_and_improvements.py # XSS, SSRF, asset passthrough, RES signal & watermark tests
├── docs/
│   ├── Anti-REA-Shield-Architecture.pdf
│   └── architecture-diagram.png
├── requirements.txt
├── render.yaml
├── AGENTS.md                  # AI Coding Agent integration & Anti-REA security rules
└── README.md
```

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
| `NOCOPY_SECRET_SALT` | `hackmas-2026-nocopy-salt` | HMAC signing secret for polymorphic seeds, Trap-Street watermarks, and entitlement tokens |
| `NOCOPY_STRICT_ENTITLEMENTS` | `false` | Set `true` in production to reject query/header `?plan=pro` and require signed `X-Entitlement-Token` |
| `NOCOPY_ALLOW_PRIVATE_TARGETS` | `false` | Keep `false` to block SSRF to loopback, RFC1918, and cloud metadata IPs (`169.254.169.254`) |
| `NOCOPY_CORS_ORIGINS` | `*` | Comma-separated allowed CORS origins (disables `allow_credentials` automatically when `*`) |
| `NOCOPY_BASE_URL` | `http://127.0.0.1:8000` | Target base URL for `harness/rea_recon.py` |

## License

`NoCopy` is licensed under the **Business Source License 1.1 (`BUSL-1.1`)** — see [LICENSE](LICENSE).

- **Allowed:** Inspect, audit, evaluate, contribute, and run NoCopy in production to protect your **own** applications and APIs.
- **Restricted:** You may **not** offer NoCopy (or derivative works) to third parties as a hosted, managed, or competing commercial product or service without a separate commercial license from **Team-Antimatr**.
- **Conversion:** Converts automatically to **Apache License 2.0** on **2030-12-30** (or 4 years after each version's publication).

