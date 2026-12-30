# NoCopy — Anti-REA Shield (GhostDOM & Polymorphic API Gateway)

Deterministic, zero-LLM runtime defense gateway protecting SaaS frontends and APIs against AI-assisted reverse engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

## Project Structure

```text
NoCopy/
├── backend/
│   ├── config.py              # Settings (DATABASE_URL, session headers, salts)
│   ├── database.py            # SQLAlchemy engine & session lifecycle
│   ├── models.py              # SessionRecord, TraceLog, PolymorphicMapping
│   ├── orchestrator.py        # Deterministic Request -> Analyser -> Blocking triad
│   ├── main.py                # FastAPI app, visual attack API & audit endpoints
│   ├── middleware.py          # Drop-in NoCopyShieldMiddleware for any FastAPI app
│   ├── modules/
│   │   ├── ghostdom.py        # Module 1: GhostDOM & Honeypot Gate (Plane A)
│   │   ├── polymorphic.py     # Module 2: Polymorphic API Transformer (Plane B)
│   │   ├── sdui.py            # Module 3: Server-Driven UI Paywall Gate (Plane B)
│   │   └── spectator.py       # Phase 2: Hidden Spectator & Shadow Deception
│   ├── fixtures/
│   │   └── snipy.py           # Local Snipy Pro mock (/unprotected/* vs /protected/*)
│   └── gateway/
│       ├── snipy_proxy.py     # Snipy-specific reverse-proxy wrapper (/proxy/snipy/*)
│       └── universal_proxy.py # Generic reverse-proxy for any URL (/proxy/target/*)
├── frontend/
│   └── index.html             # Live Before vs. After REA Attack & Defense Console
├── harness/
│   └── rea_recon.py           # Automated REA-style recon & .txt report generator
├── tests/
│   └── test_backend_mvp.py    # Automated pytest suite for all defense planes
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
.\.venv\Scripts\python.exe -m pytest tests/test_backend_mvp.py -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

- **Live Visual Console:** `http://127.0.0.1:8000/`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **REA Recon CLI:** `.\.venv\Scripts\python.exe -m harness.rea_recon`
