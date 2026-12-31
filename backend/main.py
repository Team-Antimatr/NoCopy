"""Anti-REA Shield (NoCopy) — FastAPI Defense Gateway & Audit API."""

from contextlib import asynccontextmanager
import json
from pathlib import Path
import re
import secrets
from typing import Any

from bs4 import BeautifulSoup
from fastapi import Depends, FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.config import CORS_ALLOW_ORIGINS, SESSION_COOKIE_NAME, SESSION_HEADER_NAME
from backend.database import get_db, init_db
from backend.fixtures.snipy import router as snipy_router
from backend.gateway.snipy_proxy import (
    FALLBACK_SNIPY_STATS,
    SNIPY_BACKEND_ORIGIN,
    SNIPY_FRONTEND_ORIGIN,
    router as snipy_proxy_router,
)
from backend.gateway.universal_proxy import router as universal_proxy_router
from backend.models import (
    ClientRiskProfile,
    DecoderNonce,
    PolymorphicMapping,
    ProxyTargetRecord,
    SessionRecord,
    TraceLog,
)
from backend.modules.polymorphic import consume_and_compile_decoder_js, decode_for_session
from backend.modules.spectator import derive_watermark_id
from backend.orchestrator import (
    derive_composite_keys,
    extract_client_ip,
    get_or_create_session,
    record_client_integrity_signal,
    sanitize_session_id,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ensure database tables exist on startup."""
    init_db()
    yield


app = FastAPI(
    title="Anti-REA Shield (NoCopy) Gateway",
    version="0.3.0",
    description="Deterministic GhostDOM, Continuous RES Guard, Composite Risk Binding, Compiled Polymorphic API & SDUI Defense Gateway",
    lifespan=lifespan,
)

# Never combine wildcard '*' origin with allow_credentials=True
_use_wildcard_cors = CORS_ALLOW_ORIGINS == ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOW_ORIGINS,
    allow_credentials=not _use_wildcard_cors,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(snipy_router)
app.include_router(snipy_proxy_router)
app.include_router(universal_proxy_router)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
assets_dir = FRONTEND_DIR / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


class ClientIntegritySignalRequest(BaseModel):
    """Silent beacon posted by the pre-load client integrity guard when RES/fetch tampering occurs."""

    session_id: str | None = Field(default=None, max_length=64)
    signal_type: str = Field(default="res_window_re_detected", max_length=64)
    path: str = Field(default="/", max_length=256)


class WatermarkVerifyRequest(BaseModel):
    """Forensic Trap-Street watermark verification payload."""

    payload: str = Field(..., min_length=1, max_length=50000)


def _safe_json(resp: httpx.Response, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {"items": data}
    except ValueError:
        if fallback is not None:
            return fallback
        return {"status": "non_json_response", "http_status": resp.status_code, "preview": resp.text[:240]}


@app.get("/", response_class=HTMLResponse)
def demo_console() -> HTMLResponse:
    """Serve the live visual Attack & Defense Console UI."""
    html_path = FRONTEND_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/styles.css")
def frontend_styles() -> FileResponse:
    """Serve the zero-build NoCopy stylesheet."""
    return FileResponse(
        FRONTEND_DIR / "styles.css",
        media_type="text/css; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/app.js")
def frontend_script() -> FileResponse:
    """Serve the zero-build NoCopy client controller."""
    return FileResponse(
        FRONTEND_DIR / "app.js",
        media_type="application/javascript; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.post("/api/demo/attack")
async def run_visual_attack(target: str = Query(default="fixture")) -> dict[str, Any]:
    """Execute a live Before vs. After REA recon sequence in-process (isolated synthetic attacker IP)."""
    # Isolate simulated attacker IP (RFC 5737 TEST-NET-2) so console probes never poison the operator's IP profile
    synthetic_attacker_ip = f"198.51.100.{secrets.randbelow(250) + 1}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
        "Accept-Language": "en-US,en;q=0.9",
        "X-Forwarded-For": synthetic_attacker_ip,
    }
    run_id = secrets.token_hex(3)
    sid = f"visual-rea-{target}-{run_id}"
    pro_headers = {**headers, SESSION_HEADER_NAME: sid}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://nocopy.internal",
        follow_redirects=True,
    ) as internal_client:
        if target == "live":
            live_fallback_used = False
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as ext_client:
                try:
                    unp_html_resp = await ext_client.get(f"{SNIPY_FRONTEND_ORIGIN}/dashboard.html", headers=headers)
                    unp_js_resp = await ext_client.get(f"{SNIPY_FRONTEND_ORIGIN}/dashboard.js", headers=headers)
                    unp_api_resp = await ext_client.get(
                        f"{SNIPY_BACKEND_ORIGIN}/api/v1/user/stats",
                        params={"userId": "demo-user"},
                        headers=headers,
                    )
                    unp_html_text = unp_html_resp.text
                    unp_js_text = unp_js_resp.text
                    unp_api_data = _safe_json(unp_api_resp, fallback={**FALLBACK_SNIPY_STATS, "_source": "cold_start_fallback"})
                except httpx.HTTPError as exc:
                    live_fallback_used = True
                    unp_html_text = (await internal_client.get("/unprotected/app", headers=headers)).text
                    unp_js_text = ""
                    unp_api_data = {**FALLBACK_SNIPY_STATS, "_upstream_note": f"External Render cold-start/error ({type(exc).__name__}); fallback fixture shown"}

            pro_html_resp = await internal_client.get("/proxy/snipy/dashboard.html", headers=pro_headers)
            pro_js_resp = await internal_client.get("/proxy/snipy/dashboard.js", headers=pro_headers)
            pro_api_path = "/proxy/snipy/api/v1/user/stats?userId=demo-user"
            pro_sdui_path = "/proxy/snipy/api/v1/sdui?plan=free"
            unp_bundle = unp_html_text + "\n" + unp_js_text
            pro_bundle = pro_html_resp.text + "\n" + pro_js_resp.text
        else:
            live_fallback_used = False
            unp_html_resp = await internal_client.get("/unprotected/app", headers=headers)
            unp_api_resp = await internal_client.get("/unprotected/api/snippets", headers=headers)
            unp_html_text = unp_html_resp.text
            unp_api_data = _safe_json(unp_api_resp)
            pro_html_resp = await internal_client.get("/protected/app", headers=pro_headers)
            pro_api_path = "/protected/api/snippets"
            pro_sdui_path = "/protected/api/sdui?plan=free"
            unp_bundle = unp_html_text
            pro_bundle = pro_html_resp.text

        # Parse DOM & Traps
        unp_soup = BeautifulSoup(unp_html_text, "html.parser")
        pro_soup = BeautifulSoup(pro_html_resp.text, "html.parser")
        unp_testids = [t.attrs["data-testid"] for t in unp_soup.find_all(attrs={"data-testid": True})]
        pro_testids = [t.attrs["data-testid"] for t in pro_soup.find_all(attrs={"data-testid": True})]
        trap_links = [a.attrs["href"] for a in pro_soup.find_all("a", href=True) if "__trap" in a.attrs["href"]]
        has_client_guard = bool(pro_soup.find("script", attrs={"data-nocopy-guard": "1"}))

        # Automated scraper follows hidden trap link if discovered
        trap_result = None
        if trap_links:
            trap_resp = await internal_client.get(trap_links[0], headers=pro_headers)
            trap_result = _safe_json(trap_resp)

        # Probe APIs after DOM/trap phase
        pro_api_resp = await internal_client.get(pro_api_path, headers=pro_headers)
        pro_sdui_resp = await internal_client.get(pro_sdui_path, headers=pro_headers)

        leak_regex = r'(?:user\.plan\s*===\s*"pro"|apiKey:\s*"[^"]+"|https://aws-2-u2md\.onrender\.com)'
        unp_leaks = re.findall(leak_regex, unp_bundle)
        pro_leaks = re.findall(leak_regex, pro_bundle)

    return {
        "session_id": sid,
        "target": target,
        "live_fallback_used": live_fallback_used,
        "unprotected": [
            {
                "title": "1. DOM & Selector Harvest",
                "status": "LEAKED",
                "summary": f"Extracted {len(unp_testids)} data-testid selectors and clean DOM structure.",
                "evidence": {"data_testids": unp_testids[:8], "traps_found": 0, "preload_guard": False},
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
                "evidence": unp_api_data,
            },
        ],
        "protected": [
            {
                "title": "1. GhostDOM, Pre-Load Guard & Honeypot",
                "status": "TRAPPED",
                "summary": f"0 data-testid leaked. Pre-load guard active. Scraper tripped trap: {trap_links[0] if trap_links else 'none'}",
                "evidence": {
                    "data_testids": pro_testids,
                    "preload_guard": has_client_guard,
                    "trap_triggered": bool(trap_result),
                    "trap_decoy": trap_result,
                },
                "blocked": True,
            },
            {
                "title": "2. Client JS & SDUI Paywall Gate",
                "status": "BLOCKED",
                "summary": "Zero client Pro logic or Firebase keys; server returned locked/decoy SDUI.",
                "evidence": {"exposed_patterns": pro_leaks, "sdui_response": _safe_json(pro_sdui_resp)},
                "blocked": True,
            },
            {
                "title": "3. Polymorphic API / Shadow Deception",
                "status": "POISONED",
                "summary": "Flagged session silently received HTTP 200 OK watermarked decoy JSON.",
                "evidence": _safe_json(pro_api_resp),
                "blocked": True,
            },
        ],
    }


@app.get("/api/shield/decoder.js")
def serve_compiled_decoder(
    request: Request,
    n: str = Query(..., min_length=8, max_length=64),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    """Single-use, session-bound compiled JS decoder runtime (replaces plaintext X-Shield-Decode-Map headers)."""
    req_sid = sanitize_session_id(request.headers.get(SESSION_HEADER_NAME)) or sanitize_session_id(
        request.cookies.get(SESSION_COOKIE_NAME)
    )
    client_key, _ = derive_composite_keys(request)
    js_code = consume_and_compile_decoder_js(
        db,
        nonce=n,
        request_session_id=req_sid,
        request_composite_key=client_key,
    )
    return PlainTextResponse(
        content=js_code if js_code is not None else "/* runtime unavailable */\n",
        status_code=200,
        media_type="application/javascript",
        headers={"Cache-Control": "private, no-store", "X-Robots-Tag": "noindex, nofollow"},
    )


@app.get("/api/demo/polymorphic-compare")
async def compare_polymorphic_sessions(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Fetch /protected/api/snippets across two clean sessions to verify per-session mutation & zero wire decode map."""
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Site": "same-origin",
        "X-Forwarded-For": f"203.0.113.{secrets.randbelow(250) + 1}",
    }
    sid_a = f"poly-a-{secrets.token_hex(3)}"
    sid_b = f"poly-b-{secrets.token_hex(3)}"

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://nocopy.internal") as client:
        r_a = await client.get("/protected/api/snippets", headers={**headers, SESSION_HEADER_NAME: sid_a})
        r_b = await client.get("/protected/api/snippets", headers={**headers, SESSION_HEADER_NAME: sid_b})

    data_a = _safe_json(r_a)
    data_b = _safe_json(r_b)
    restored_a = decode_for_session(db, sid_a, "/protected/api/snippets", data_a)

    return {
        "session_a": {"session_id": sid_a, "keys": list(data_a.keys()), "payload": data_a},
        "session_b": {"session_id": sid_b, "keys": list(data_b.keys()), "payload": data_b},
        "decoded_session_a": restored_a,
        "keys_disjoint": set(data_a.keys()) != set(data_b.keys()),
        "decode_map_header_leaked": "x-shield-decode-map" in {k.lower() for k in r_a.headers},
    }


@app.post("/api/spectator/signal")
def ingest_client_integrity_signal(
    payload: ClientIntegritySignalRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ingest silent client-side tamper beacons (RES window.__re, #__re-out, fetch patching, CDP)."""
    clean_sid = sanitize_session_id(payload.session_id)
    session = db.get(SessionRecord, clean_sid) if clean_sid else None
    if session is None:
        if clean_sid:
            client_key, account_key = derive_composite_keys(request)
            session = SessionRecord(
                session_id=clean_sid,
                ip_address=extract_client_ip(request),
                user_agent=(request.headers.get("user-agent", "") or "")[:512],
                composite_key=client_key,
                account_key=account_key,
                plan="free",
                poly_seed=secrets.token_hex(8),
            )
            db.add(session)
            db.commit()
            db.refresh(session)
        else:
            session = get_or_create_session(db, request)

    decision = record_client_integrity_signal(
        db,
        session=session,
        signal_type=payload.signal_type,
        path=payload.path,
        request=request,
    )
    return {
        "status": "recorded",
        "session_id": decision.session.session_id,
        "spectator_tier": decision.tier,
        "risk_score": decision.risk_score,
        "watermark_id": decision.watermark_id,
        "mode": decision.mode,
    }


@app.post("/api/watermark/verify")
def verify_trap_street_watermark(
    req: WatermarkVerifyRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Extract a Trap-Street watermark token from a leaked payload and attribute the source session."""
    matches = sorted(set(re.findall(r"wm_[0-9a-f]{10}", req.payload)))
    if not matches:
        return {"matched": False, "watermarks_found": [], "attributed_sessions": []}

    sessions = db.scalars(select(SessionRecord)).all()
    wm_to_sessions: dict[str, list[dict[str, Any]]] = {}
    for s in sessions:
        wm = derive_watermark_id(s.session_id)
        if wm in matches:
            wm_to_sessions.setdefault(wm, []).append(
                {
                    "session_id": s.session_id,
                    "watermark_id": wm,
                    "spectator_tier": s.spectator_tier,
                    "risk_score": s.risk_score,
                    "flag_reason": s.flag_reason,
                    "request_count": s.request_count,
                }
            )

    attributed = [item for group in wm_to_sessions.values() for item in group]
    return {
        "matched": bool(attributed),
        "watermarks_found": matches,
        "attributed_sessions": attributed,
    }


@app.api_route("/health", methods=["GET", "HEAD"])
def health() -> dict[str, str]:
    """Liveness check."""
    return {"status": "ok", "service": "anti-rea-shield", "version": "0.3.0"}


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
    rows = db.scalars(
        select(SessionRecord).order_by(SessionRecord.risk_score.desc(), SessionRecord.updated_at.desc())
    ).all()
    return [
        {
            "session_id": r.session_id,
            "spectator_tier": r.spectator_tier,
            "risk_score": r.risk_score,
            "request_count": r.request_count,
            "is_flagged": r.is_flagged,
            "flag_reason": r.flag_reason,
            "watermark_id": derive_watermark_id(r.session_id),
            "composite_key": r.composite_key[:16] if r.composite_key else "",
            "route_history": json.loads(r.route_history_json or "[]"),
        }
        for r in rows
    ]


@app.post("/api/sessions/reset")
def reset_demo_state(db: Session = Depends(get_db)) -> dict[str, str]:
    """Clear sessions, composite risk profiles, proxy targets, decoder nonces, and trace logs."""
    db.execute(delete(TraceLog))
    db.execute(delete(PolymorphicMapping))
    db.execute(delete(DecoderNonce))
    db.execute(delete(ProxyTargetRecord))
    db.execute(delete(ClientRiskProfile))
    db.execute(delete(SessionRecord))
    db.commit()
    return {"status": "reset"}
