"""Snipy Pro Mock: Unprotected ('Before') vs. Anti-REA Shield Protected ('After')."""

import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.config import EXPOSE_DECODE_MAP_HEADER, SESSION_COOKIE_NAME, SESSION_HEADER_NAME
from backend.database import get_db
from backend.models import SessionRecord
from backend.modules.ghostdom import transform_html, trigger_honeypot
from backend.modules.polymorphic import (
    extract_schema_keys,
    issue_decoder_nonce,
    transform_payload,
)
from backend.modules.sdui import build_sdui_payload, default_sdui_engine
from backend.orchestrator import (
    evaluate_request,
    get_or_create_session,
    log_trace,
    sanitize_session_id,
)

router = APIRouter()


class SDUIActionRequest(BaseModel):
    """Server-side SDUI action invocation payload (zero proprietary logic on client)."""

    action_token: str = Field(..., min_length=6, max_length=128)
    inputs: dict[str, Any] = Field(default_factory=dict)


SNIPY_DATA = {
    "app": "Snipy Pro",
    "plan": "free",
    "snippets": [
        {
            "id": "snip-101",
            "title": "FastAPI JWT Dependency",
            "language": "python",
            "code": "def get_current_user(token: str = Depends(oauth2)): ...",
            "pro_only": False,
        },
        {
            "id": "snip-202",
            "title": "AES-256 Vault Sync Rule",
            "language": "python",
            "code": "cipher = AESGCM(key).encrypt(nonce, payload, aad)",
            "pro_only": True,
        },
    ],
    "limits": {"max_snippets": 5, "ai_refactor": False},
}

_SNIPY_KNOWN_KEYS = extract_schema_keys(SNIPY_DATA)

UNPROTECTED_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Snipy Pro (Unprotected)</title></head>
<body>
  <header data-testid="snipy-header"><h1>Snipy Code Vault</h1></header>
  <main data-testid="snipy-workspace">
    <button data-testid="upgrade-pro-btn" id="upgrade-btn">Unlock Pro</button>
    <div data-testid="pro-vault-panel" id="pro-panel" style="display:none;">
      <p>Pro AI Refactor &amp; AES-256 Team Vault Rules</p>
    </div>
  </main>
  <script>
    const user = { plan: "free", role: "trial" };
    // Leaky client-side paywall check (easily bypassed or cloned by REA/RES)
    if (user.plan === "pro") {
      document.getElementById("pro-panel").style.display = "block";
    }
    fetch("/unprotected/api/snippets").then(r => r.json()).then(console.log);
  </script>
</body>
</html>
"""

PROTECTED_HTML_BASE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Snipy Pro (Anti-REA Protected)</title></head>
<body>
  <header data-testid="snipy-header"><h1>Snipy Code Vault</h1></header>
  <main data-testid="snipy-workspace">
    <div data-testid="sdui-mount" id="sdui-root">Loading server-driven UI...</div>
  </main>
  <script>
    // Zero client-side Pro logic; UI and data come from SDUI & Polymorphic endpoints
    fetch("/protected/api/sdui").then(r => r.json()).then(console.log);
  </script>
</body>
</html>
"""


@router.get("/unprotected/app", response_class=HTMLResponse)
def unprotected_app() -> HTMLResponse:
    """Serve leaky SaaS HTML with data-testid and client-side Pro paywall check."""
    return HTMLResponse(content=UNPROTECTED_HTML)


@router.get("/unprotected/api/snippets")
def unprotected_snippets() -> JSONResponse:
    """Serve raw, static JSON schema without polymorphic protection."""
    return JSONResponse(content=SNIPY_DATA)


@router.get("/protected/app", response_class=HTMLResponse)
def protected_app(
    request: Request,
    plan: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Serve GhostDOM-hardened HTML with stripped testids, continuous guard, compiled decoder & honeypots."""
    decision = evaluate_request(db, request, plane="A_DOM", requested_plan=plan)
    decoder_url: str | None = None
    if decision.mode != "deception":
        nonce = issue_decoder_nonce(
            db,
            session_id=decision.session.session_id,
            composite_key=decision.session.composite_key,
            known_keys=_SNIPY_KNOWN_KEYS,
            api_prefix="/protected/api/",
        )
        decoder_url = f"/api/shield/decoder.js?n={nonce}"

    hardened_html, stripped_count = transform_html(
        PROTECTED_HTML_BASE,
        session_id=decision.session.session_id,
        is_decoy=(decision.mode == "deception"),
        decoder_script_url=decoder_url,
    )
    log_trace(
        db,
        session_id=decision.session.session_id,
        plane="A_DOM",
        action="STRIP_TESTID",
        path=str(request.url.path),
        details={"stripped_attrs": stripped_count, "mode": decision.mode},
    )
    resp = HTMLResponse(content=hardened_html)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    resp.headers[SESSION_HEADER_NAME] = decision.session.session_id
    return resp


@router.get("/protected/api/snippets")
def protected_snippets(
    request: Request,
    plan: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Serve Polymorphic API JSON (zero X-Shield-Decode-Map header; watermarked decoy when flagged)."""
    decision = evaluate_request(db, request, plane="B_API", requested_plan=plan)
    is_decoy = decision.mode == "deception"
    payload, reverse_mapping = transform_payload(
        db,
        session_id=decision.session.session_id,
        poly_seed=decision.session.poly_seed,
        endpoint=str(request.url.path),
        payload=SNIPY_DATA,
        is_decoy=is_decoy,
        watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
    )
    headers = {SESSION_HEADER_NAME: decision.session.session_id, "Cache-Control": "private, no-store"}
    if not is_decoy:
        headers["X-Shield-Poly"] = "1"
        if EXPOSE_DECODE_MAP_HEADER and reverse_mapping:
            headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
    resp = JSONResponse(content=payload, headers=headers)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/protected/api/sdui")
def protected_sdui(
    request: Request,
    plan: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Serve Server-Driven UI instructions gated strictly by server-side plan."""
    decision = evaluate_request(db, request, plane="SDUI", requested_plan=plan)
    sdui_payload = build_sdui_payload(
        db,
        session_id=decision.session.session_id,
        plan=decision.session.plan,
        path=str(request.url.path),
        is_decoy=(decision.mode == "deception"),
        watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
    )
    resp = JSONResponse(
        content=sdui_payload,
        headers={SESSION_HEADER_NAME: decision.session.session_id},
    )
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.post("/protected/api/sdui/action")
def protected_sdui_action(
    body: SDUIActionRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Execute proprietary pricing/entitlement/Pro workflows strictly on the server."""
    decision = evaluate_request(db, request, plane="SDUI")
    result = default_sdui_engine.execute(
        db,
        session=decision.session,
        action_token=body.action_token,
        inputs=body.inputs,
        path=str(request.url.path),
        is_decoy=(decision.mode == "deception"),
        watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
    )
    resp = JSONResponse(
        content=result,
        headers={SESSION_HEADER_NAME: decision.session.session_id},
    )
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/protected/__trap/{trap_name}")
def honeypot_trap(
    trap_name: str,
    request: Request,
    sid: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Invisible honeypot endpoint: flags the session & composite profile across Plane A & Plane B."""
    clean_sid = sanitize_session_id(sid)
    session = db.get(SessionRecord, clean_sid) if clean_sid else None
    if session is None:
        session = get_or_create_session(db, request)

    decoy = trigger_honeypot(
        db,
        session=session,
        trap_name=trap_name,
        path=str(request.url.path),
        request=request,
    )
    return JSONResponse(
        content=decoy,
        headers={SESSION_HEADER_NAME: session.session_id},
    )
