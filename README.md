# NoCopy — Anti-REA Shield (GhostDOM & Polymorphic API Gateway)

Deterministic, zero-LLM runtime defense gateway protecting SaaS frontends and APIs against AI-assisted reverse engineering (`morluto/rea`, `alextnetto/res`, DOM/API scrapers).

## Core Architecture
- **Defense Orchestrator (`backend/orchestrator.py`)**: Deterministic `Request -> Analyser -> Blocking` triad unifying Plane A (DOM) and Plane B (API/SDUI) with shared session & risk state (`backend/database.py`, `backend/models.py`).
- **Module 1 — GhostDOM & Honeypot Gate (`backend/modules/ghostdom.py`)**: Strips `data-testid` / `data-cy` / `data-qa` attributes and injects invisible CSS-hidden honeypot traps (`/__trap/*`).
- **Module 2 — Polymorphic API Transformer (`backend/modules/polymorphic.py`)**: Session-bound JSON key renaming, key-order shuffling, decoy/chaff key injection, and value encoding—switching to altered decoy payloads when a session is flagged.
- **Module 3 — SDUI Paywall Gate (`backend/modules/sdui.py`)**: Server-side evaluation of `free` vs `pro` entitlements with zero client-side Pro business logic.
- **Snipy Reverse-Proxy Gateway (`backend/gateway/snipy_proxy.py`)**: Wraps live Snipy (`aws2-frontend.vercel.app`) through NoCopy, stripping exposed client configs/origins and poisoning automated recon.
- **Live Visual Attack & Defense Console (`frontend/index.html`)**: Side-by-side Before vs. After REA attack visualizer + append-only trace log viewer (`/api/logs`).

## Quickstart
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest tests/test_backend_mvp.py -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000/` for the visual Before vs. After console, or `http://127.0.0.1:8000/docs` for Swagger API docs.
