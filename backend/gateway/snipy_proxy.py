"""NoCopy Reverse-Proxy Gateway wrapping live/local Snipy (aws_2)."""

import json
import re

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
import httpx
from sqlalchemy.orm import Session

from backend.config import (
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
    TARGET_BACKEND_URL,
    TARGET_FRONTEND_URL,
)
from backend.database import get_db
from backend.models import SessionRecord
from backend.modules.ghostdom import transform_html, trigger_honeypot
from backend.modules.polymorphic import transform_payload
from backend.modules.sdui import build_sdui_payload
from backend.orchestrator import (
    evaluate_request,
    get_or_create_session,
    log_trace,
    sanitize_session_id,
)

router = APIRouter(prefix="/proxy/snipy", tags=["Snipy Gateway"])

SNIPY_FRONTEND_ORIGIN = TARGET_FRONTEND_URL.rstrip("/")
SNIPY_BACKEND_ORIGIN = TARGET_BACKEND_URL.rstrip("/")

FALLBACK_SNIPY_STATS = {
    "success": True,
    "data": {
        "total_fixes": 42,
        "fixes_pct": 68,
        "mistakes_pct": 18,
        "syntax_pct": 14,
        "usage_pct": 42,
        "max_limit": 100,
        "remaining_reviews": 58,
        "is_rate_limited": False,
        "recent_optimizations": [
            {"id": 1, "language": "python", "status": "accepted"},
        ],
    },
}

FALLBACK_SNIPY_TOKENS = {
    "success": True,
    "data": {
        "tokens_remaining": 10,
        "max_tokens": 10,
        "resets_today": False,
    },
}


def _sanitize_client_leaks(html_or_js: str) -> str:
    """Strip inline Firebase/backend URL leaks, sourceMappingURL comments, and client origin leaks."""
    cleaned = re.sub(
        r"const\s+firebaseConfig\s*=\s*\{[\s\S]*?\};",
        "/* [NoCopy] Client config moved server-side */",
        html_or_js,
    )
    cleaned = re.sub(r"//[#@]\s*sourceMappingURL=.*$", "", cleaned, flags=re.MULTILINE)
    cleaned = cleaned.replace(SNIPY_BACKEND_ORIGIN, "/proxy/snipy")
    return cleaned


def _fetch_upstream_html(path: str) -> str:
    url = f"{SNIPY_FRONTEND_ORIGIN}{path}"
    try:
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            resp = client.get(url)
            if resp.status_code == 200:
                return resp.text
    except httpx.HTTPError:
        pass
    return "<html><body><h1>Snipy Proxy Fallback</h1></body></html>"


def _fetch_upstream_json(path: str, params: dict[str, str], fallback: dict) -> dict:
    url = f"{SNIPY_BACKEND_ORIGIN}{path}"
    try:
        with httpx.Client(timeout=6.0) as client:
            resp = client.get(url, params=params)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    return data
    except (httpx.HTTPError, ValueError):
        pass
    return fallback


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse)
@router.get("/dashboard.html", response_class=HTMLResponse)
def proxy_snipy_page(
    request: Request,
    plan: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Proxy Snipy frontend HTML through GhostDOM & Honeypot Gate."""
    decision = evaluate_request(db, request, plane="A_DOM", requested_plan=plan)
    upstream_path = "/dashboard.html" if "dashboard" in request.url.path else "/"
    raw_html = _fetch_upstream_html(upstream_path)
    sanitized = _sanitize_client_leaks(raw_html)
    hardened_html, stripped_count = transform_html(
        sanitized,
        session_id=decision.session.session_id,
        trap_prefix="/proxy/snipy/__trap",
        is_decoy=(decision.mode == "deception"),
    )
    log_trace(
        db,
        session_id=decision.session.session_id,
        plane="A_DOM",
        action="STRIP_TESTID",
        path=str(request.url.path),
        details={"stripped_attrs": stripped_count, "mode": decision.mode, "upstream": upstream_path},
    )
    resp = HTMLResponse(content=hardened_html)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    resp.headers[SESSION_HEADER_NAME] = decision.session.session_id
    return resp


@router.get("/dashboard.js")
def proxy_snipy_js(request: Request, db: Session = Depends(get_db)) -> PlainTextResponse:
    """Proxy Snipy dashboard.js with client secrets, source maps, and backend origin sanitized."""
    decision = evaluate_request(db, request, plane="A_DOM")
    raw_js = _fetch_upstream_html("/dashboard.js")
    sanitized_js = _sanitize_client_leaks(raw_js)
    resp = PlainTextResponse(
        content=sanitized_js,
        media_type="application/javascript",
        headers={SESSION_HEADER_NAME: decision.session.session_id},
    )
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/api/v1/user/stats")
def proxy_snipy_stats(
    request: Request,
    userId: str = Query(default="demo-user", max_length=128),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Proxy Snipy /api/v1/user/stats through Polymorphic API Transformer."""
    decision = evaluate_request(db, request, plane="B_API")
    is_decoy = decision.mode == "deception"
    raw_data = _fetch_upstream_json("/api/v1/user/stats", {"userId": userId}, FALLBACK_SNIPY_STATS)
    transformed, reverse_mapping = transform_payload(
        db,
        session_id=decision.session.session_id,
        poly_seed=decision.session.poly_seed,
        endpoint=str(request.url.path),
        payload=raw_data,
        is_decoy=is_decoy,
        watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
    )
    headers = {SESSION_HEADER_NAME: decision.session.session_id}
    if not is_decoy and reverse_mapping:
        headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
    resp = JSONResponse(content=transformed, headers=headers)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/api/v1/user/tokens")
def proxy_snipy_tokens(
    request: Request,
    userId: str = Query(default="demo-user", max_length=128),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Proxy Snipy /api/v1/user/tokens through Polymorphic API Transformer."""
    decision = evaluate_request(db, request, plane="B_API")
    is_decoy = decision.mode == "deception"
    raw_data = _fetch_upstream_json("/api/v1/user/tokens", {"userId": userId}, FALLBACK_SNIPY_TOKENS)
    transformed, reverse_mapping = transform_payload(
        db,
        session_id=decision.session.session_id,
        poly_seed=decision.session.poly_seed,
        endpoint=str(request.url.path),
        payload=raw_data,
        is_decoy=is_decoy,
        watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
    )
    headers = {SESSION_HEADER_NAME: decision.session.session_id}
    if not is_decoy and reverse_mapping:
        headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
    resp = JSONResponse(content=transformed, headers=headers)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/api/v1/sdui")
def proxy_snipy_sdui(
    request: Request,
    plan: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Server-Driven UI gate for Snipy Pro/token capabilities."""
    decision = evaluate_request(db, request, plane="SDUI", requested_plan=plan)
    sdui_payload = build_sdui_payload(
        db,
        session_id=decision.session.session_id,
        plan=decision.session.plan,
        path=str(request.url.path),
        is_decoy=(decision.mode == "deception"),
    )
    resp = JSONResponse(
        content=sdui_payload,
        headers={SESSION_HEADER_NAME: decision.session.session_id},
    )
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/__trap/{trap_name}")
def proxy_snipy_trap(
    trap_name: str,
    request: Request,
    sid: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """GhostDOM honeypot trap for the Snipy proxy."""
    clean_sid = sanitize_session_id(sid)
    session = db.get(SessionRecord, clean_sid) if clean_sid else None
    if session is None:
        session = get_or_create_session(db, request)
    decoy = trigger_honeypot(db, session=session, trap_name=trap_name, path=str(request.url.path))
    return JSONResponse(content=decoy, headers={SESSION_HEADER_NAME: session.session_id})
