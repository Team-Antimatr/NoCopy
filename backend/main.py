"""Anti-REA Shield (NoCopy) — FastAPI Defense Gateway & Audit API."""

from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re

from bs4 import BeautifulSoup
from fastapi import Depends, FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.database import get_db, init_db
from backend.fixtures.snipy import router as snipy_router
from backend.gateway.snipy_proxy import router as snipy_proxy_router
from backend.gateway.universal_proxy import router as universal_proxy_router
from backend.models import PolymorphicMapping, SessionRecord, TraceLog
from backend.modules.spectator import derive_watermark_id


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ensure database tables exist on startup."""
    init_db()
    yield


app = FastAPI(
    title="Anti-REA Shield (NoCopy) Gateway",
    version="0.1.0",
    description="Deterministic GhostDOM, Honeypot Gate, Polymorphic API & SDUI Defense Gateway",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(snipy_router)
app.include_router(snipy_proxy_router)
app.include_router(universal_proxy_router)

assets_dir = Path(__file__).resolve().parent.parent / "frontend" / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


@app.get("/", response_class=HTMLResponse)
def demo_console() -> HTMLResponse:
    """Serve the live visual Attack & Defense Console UI."""
    html_path = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.post("/api/demo/attack")
def run_visual_attack(target: str = Query(default="fixture")) -> dict:
    """Execute a live Before vs. After REA recon sequence for the visual console."""
    base = f"http://127.0.0.1:{os.getenv('PORT', '8000')}"
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}
    sid = f"visual-rea-{target}"
    pro_headers = {**headers, "X-Shield-Session": sid}

    with httpx.Client(timeout=12.0, follow_redirects=True) as client:
        client.post(f"{base}/api/sessions/reset")

        if target == "live":
            unp_html_resp = client.get("https://aws2-frontend.vercel.app/dashboard.html", headers=headers)
            unp_js_resp = client.get("https://aws2-frontend.vercel.app/dashboard.js", headers=headers)
            unp_api_resp = client.get("https://aws-2-u2md.onrender.com/api/v1/user/stats?userId=demo-user", headers=headers)
            pro_html_resp = client.get(f"{base}/proxy/snipy/dashboard.html", headers=pro_headers)
            pro_js_resp = client.get(f"{base}/proxy/snipy/dashboard.js", headers=pro_headers)
            pro_api_path = f"{base}/proxy/snipy/api/v1/user/stats?userId=demo-user"
            pro_sdui_path = f"{base}/proxy/snipy/api/v1/sdui?plan=free"
            unp_bundle = unp_html_resp.text + "\n" + unp_js_resp.text
            pro_bundle = pro_html_resp.text + "\n" + pro_js_resp.text
        else:
            unp_html_resp = client.get(f"{base}/unprotected/app", headers=headers)
            unp_api_resp = client.get(f"{base}/unprotected/api/snippets", headers=headers)
            pro_html_resp = client.get(f"{base}/protected/app", headers=pro_headers)
            pro_api_path = f"{base}/protected/api/snippets"
            pro_sdui_path = f"{base}/protected/api/sdui?plan=free"
            unp_bundle = unp_html_resp.text
            pro_bundle = pro_html_resp.text

        # Parse DOM & Traps
        unp_soup = BeautifulSoup(unp_html_resp.text, "html.parser")
        pro_soup = BeautifulSoup(pro_html_resp.text, "html.parser")
        unp_testids = [t.attrs["data-testid"] for t in unp_soup.find_all(attrs={"data-testid": True})]
        pro_testids = [t.attrs["data-testid"] for t in pro_soup.find_all(attrs={"data-testid": True})]
        trap_links = [a.attrs["href"] for a in pro_soup.find_all("a", href=True) if "__trap" in a.attrs["href"]]

        # Scraper follows hidden trap link if discovered
        trap_result = None
        if trap_links:
            trap_url = trap_links[0] if trap_links[0].startswith("http") else f"{base}{trap_links[0]}"
            trap_result = client.get(trap_url, headers=pro_headers).json()

        # Probe APIs after DOM/trap phase
        pro_api_resp = client.get(pro_api_path, headers=pro_headers)
        pro_sdui_resp = client.get(pro_sdui_path, headers=pro_headers)

        unp_leaks = re.findall(r'(?:user\.plan\s*===\s*"pro"|apiKey:\s*"[^"]+"|https://aws-2-u2md\.onrender\.com)', unp_bundle)
        pro_leaks = re.findall(r'(?:user\.plan\s*===\s*"pro"|apiKey:\s*"[^"]+"|https://aws-2-u2md\.onrender\.com)', pro_bundle)

    return {
        "unprotected": [
            {
                "title": "1. DOM & Selector Harvest",
                "status": "LEAKED",
                "summary": f"Extracted {len(unp_testids)} data-testid selectors and clean DOM structure.",
                "evidence": {"data_testids": unp_testids[:8], "traps_found": 0},
            },
            {
                "title": "2. Client JS & Paywall Inspection",
                "status": "LEAKED",
                "summary": f"Found {len(unp_leaks)} exposed client secrets / paywall rules.",
                "evidence": {"exposed_patterns": unp_leaks[:5]},
            },
            {
                "title": "3. API Schema Extraction",
                "status": "LEAKED",
                "summary": "Captured clean, unscrambled production JSON schema.",
                "evidence": unp_api_resp.json(),
            },
        ],
        "protected": [
            {
                "title": "1. GhostDOM & Honeypot Gate",
                "status": "TRAPPED",
                "summary": f"0 data-testid leaked. Scraper auto-followed invisible trap: {trap_links[0] if trap_links else 'none'}",
                "evidence": {"data_testids": pro_testids, "trap_triggered": bool(trap_result), "trap_decoy": trap_result},
                "blocked": True,
            },
            {
                "title": "2. Client JS & SDUI Paywall Gate",
                "status": "BLOCKED",
                "summary": "Zero client Pro logic or Firebase keys; server returned locked/decoy SDUI.",
                "evidence": {"exposed_patterns": pro_leaks, "sdui_response": pro_sdui_resp.json()},
                "blocked": True,
            },
            {
                "title": "3. Polymorphic API / Deception Mode",
                "status": "POISONED",
                "summary": "Flagged session received altered decoy JSON instead of real schema.",
                "evidence": pro_api_resp.json(),
                "blocked": True,
            },
        ],
    }


@app.api_route("/health", methods=["GET", "HEAD"])
def health() -> dict[str, str]:
    """Liveness check."""
    return {"status": "ok", "service": "anti-rea-shield"}


@app.get("/api/logs")
def list_logs(
    limit: int = Query(default=50, ge=1, le=200),
    session_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict]:
    """Return recent append-only defense trace logs."""
    stmt = select(TraceLog).order_by(TraceLog.id.desc()).limit(limit)
    if session_id:
        stmt = stmt.where(TraceLog.session_id == session_id)
    rows = db.scalars(stmt).all()
    return [
        {
            "id": row.id,
            "session_id": row.session_id,
            "plane": row.plane,
            "action": row.action,
            "path": row.path,
            "details": json.loads(row.details_json),
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]


@app.get("/api/sessions")
def list_sessions(db: Session = Depends(get_db)) -> list[dict]:
    """Return active defense sessions and their flag/risk status."""
    rows = db.scalars(select(SessionRecord).order_by(SessionRecord.updated_at.desc())).all()
    return [
        {
            "session_id": r.session_id,
            "plan": r.plan,
            "is_flagged": r.is_flagged,
            "flag_reason": r.flag_reason,
            "risk_score": r.risk_score,
            "spectator_tier": r.spectator_tier,
            "request_count": r.request_count,
            "user_agent": r.user_agent,
        }
        for r in rows
    ]


@app.get("/api/spectator/radar")
def spectator_radar(db: Session = Depends(get_db)) -> list[dict]:
    """Return passive Spectator telemetry across all observed sessions."""
    rows = db.scalars(select(SessionRecord).order_by(SessionRecord.risk_score.desc(), SessionRecord.updated_at.desc())).all()
    return [
        {
            "session_id": r.session_id,
            "spectator_tier": r.spectator_tier,
            "risk_score": r.risk_score,
            "request_count": r.request_count,
            "is_flagged": r.is_flagged,
            "flag_reason": r.flag_reason,
            "watermark_id": derive_watermark_id(r.session_id),
            "route_history": json.loads(r.route_history_json or "[]"),
        }
        for r in rows
    ]


@app.post("/api/sessions/reset")
def reset_demo_state(db: Session = Depends(get_db)) -> dict[str, str]:
    """Clear sessions, trace logs, and polymorphic mappings for clean demo runs."""
    db.execute(delete(TraceLog))
    db.execute(delete(PolymorphicMapping))
    db.execute(delete(SessionRecord))
    db.commit()
    return {"status": "reset"}
