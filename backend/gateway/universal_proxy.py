"""Universal Reverse-Proxy Gateway: protect any deployed frontend & API URL."""

import json
import re
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
import httpx
from pydantic import BaseModel, HttpUrl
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
from backend.orchestrator import evaluate_request, get_or_create_session, log_trace

router = APIRouter(tags=["Universal Proxy"])

_ACTIVE_TARGET: dict[str, str] = {
    "frontend_url": TARGET_FRONTEND_URL.rstrip("/"),
    "backend_url": TARGET_BACKEND_URL.rstrip("/"),
}


class TargetConfigRequest(BaseModel):
    """Runtime target registration payload."""

    frontend_url: HttpUrl
    backend_url: HttpUrl | None = None


def _sanitize_upstream_text(text: str, backend_url: str, proxy_prefix: str = "/proxy/target") -> str:
    cleaned = re.sub(
        r"const\s+firebaseConfig\s*=\s*\{[\s\S]*?\};",
        "/* [NoCopy] Client config moved server-side */",
        text,
    )
    if backend_url:
        cleaned = cleaned.replace(backend_url.rstrip("/"), proxy_prefix)
    return cleaned


def _fetch_upstream(url: str, method: str = "GET", body: bytes | None = None) -> httpx.Response | None:
    try:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            return client.request(method, url, content=body)
    except httpx.HTTPError:
        return None


@router.get("/api/targets/current")
def get_current_target() -> dict[str, str]:
    """Return the currently configured upstream target URLs."""
    return dict(_ACTIVE_TARGET)


@router.post("/api/targets/register")
def register_target(cfg: TargetConfigRequest) -> dict[str, str]:
    """Point NoCopy's Universal Proxy at any deployed frontend & backend URL."""
    frontend = str(cfg.frontend_url).rstrip("/")
    backend = str(cfg.backend_url).rstrip("/") if cfg.backend_url else frontend
    _ACTIVE_TARGET["frontend_url"] = frontend
    _ACTIVE_TARGET["backend_url"] = backend
    return {"status": "registered", **_ACTIVE_TARGET}


@router.get("/proxy/target/__trap/{trap_name}")
def universal_trap(
    trap_name: str,
    request: Request,
    sid: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """GhostDOM honeypot trap for any proxied target."""
    session = db.get(SessionRecord, sid) if sid else None
    if session is None:
        session = get_or_create_session(db, request)
    decoy = trigger_honeypot(db, session=session, trap_name=trap_name, path=str(request.url.path))
    return JSONResponse(content=decoy, headers={SESSION_HEADER_NAME: session.session_id})


@router.api_route("/proxy/target", methods=["GET"])
@router.api_route("/proxy/target/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def universal_proxy(
    request: Request,
    full_path: str = "",
    db: Session = Depends(get_db),
) -> Response:
    """Proxy any upstream HTML, JS, or JSON API through NoCopy's defense planes."""
    rel_path = f"/{full_path}" if full_path else "/"
    query = f"?{request.url.query}" if request.url.query else ""
    is_api = rel_path.startswith("/api/")

    upstream_base = _ACTIVE_TARGET["backend_url"] if is_api else _ACTIVE_TARGET["frontend_url"]
    upstream_url = f"{upstream_base}{rel_path}{query}"

    plane = "B_API" if is_api else "A_DOM"
    decision = evaluate_request(db, request, plane=plane)
    body_bytes = await request.body() if request.method in ("POST", "PUT") else None

    upstream_resp = _fetch_upstream(upstream_url, method=request.method, body=body_bytes)
    if upstream_resp is None:
        return JSONResponse(
            status_code=200,
            content={"status": "upstream_unreachable", "target": urlparse(upstream_url).netloc},
            headers={SESSION_HEADER_NAME: decision.session.session_id},
        )

    content_type = upstream_resp.headers.get("content-type", "").lower()
    headers = {SESSION_HEADER_NAME: decision.session.session_id}

    if "application/json" in content_type or is_api:
        try:
            raw_json = upstream_resp.json()
        except ValueError:
            raw_json = {"raw": upstream_resp.text[:500]}

        if not isinstance(raw_json, dict):
            raw_json = {"items": raw_json}

        is_decoy = decision.mode == "deception"
        transformed, reverse_mapping = transform_payload(
            db,
            session_id=decision.session.session_id,
            poly_seed=decision.session.poly_seed,
            endpoint=rel_path,
            payload=raw_json,
            is_decoy=is_decoy,
            watermark_id=decision.watermark_id if decision.tier == "watch" else None,
        )
        if not is_decoy and reverse_mapping:
            headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
        resp = JSONResponse(content=transformed, headers=headers)
        resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
        return resp

    if "javascript" in content_type or rel_path.endswith(".js"):
        sanitized_js = _sanitize_upstream_text(upstream_resp.text, _ACTIVE_TARGET["backend_url"])
        return PlainTextResponse(content=sanitized_js, media_type="application/javascript", headers=headers)

    # HTML / DOM response
    sanitized_html = _sanitize_upstream_text(upstream_resp.text, _ACTIVE_TARGET["backend_url"])
    hardened_html, stripped_count = transform_html(
        sanitized_html,
        session_id=decision.session.session_id,
        trap_prefix="/proxy/target/__trap",
        is_decoy=(decision.mode == "deception"),
    )
    log_trace(
        db,
        session_id=decision.session.session_id,
        plane="A_DOM",
        action="STRIP_TESTID",
        path=str(request.url.path),
        details={"stripped_attrs": stripped_count, "mode": decision.mode, "target": upstream_base},
    )
    resp = HTMLResponse(content=hardened_html, headers=headers)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp
