"""Deterministic Defense Orchestrator (Request -> Analyser -> Blocking triad)."""

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
from typing import Literal

from fastapi import Request
from sqlalchemy.orm import Session

from backend.config import (
    SECRET_SALT,
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
    STRICT_ENTITLEMENTS,
)
from backend.models import SessionRecord, TraceLog
from backend.modules.spectator import SpectatorTier, assess_behavior, flag_client_tamper

AUTOMATION_UA_MARKERS = (
    "playwright",
    "puppeteer",
    "selenium",
    "headless",
    "python-httpx",
    "curl/",
    "scrapy",
    "__re",
)

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


@dataclass(frozen=True)
class DefenseDecision:
    """Output of the deterministic Request -> Analyser -> Blocking pipeline."""

    session: SessionRecord
    mode: Literal["normal", "deception"]
    tier: SpectatorTier
    risk_score: int
    watermark_id: str
    reason: str | None = None


def sanitize_session_id(raw_id: str | None) -> str | None:
    """Allow only safe alphanumeric/dash/underscore session IDs to prevent XSS & header injection."""
    if not raw_id:
        return None
    candidate = raw_id.strip()
    if _SAFE_SESSION_ID_RE.match(candidate):
        return candidate
    return None


def sign_entitlement_token(session_id: str, plan: str) -> str:
    """Create a deterministic HMAC-SHA256 entitlement token binding plan to session_id."""
    normalized_plan = "pro" if plan == "pro" else "free"
    sig = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"entitlement:{session_id}:{normalized_plan}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]
    return f"{normalized_plan}.{sig}"


def verify_entitlement_token(token: str | None, session_id: str) -> str | None:
    """Verify an HMAC-signed server entitlement token and return the verified plan or None."""
    if not token or "." not in token:
        return None
    plan_part, sig_part = token.split(".", 1)
    if plan_part not in ("free", "pro"):
        return None
    expected = sign_entitlement_token(session_id, plan_part).split(".", 1)[1]
    if hmac.compare_digest(sig_part, expected):
        return plan_part
    return None


def log_trace(
    db: Session,
    session_id: str,
    plane: str,
    action: str,
    path: str,
    details: dict | None = None,
) -> TraceLog:
    """Append an immutable trace entry to the audit log."""
    entry = TraceLog(
        session_id=session_id,
        plane=plane,
        action=action,
        path=path,
        details_json=json.dumps(details or {}),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def _derive_poly_seed(session_id: str) -> str:
    return hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"poly:{session_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]


def get_or_create_session(
    db: Session,
    request: Request,
    requested_plan: str | None = None,
) -> SessionRecord:
    """Resolve or initialize a unified session record from sanitized header or cookie."""
    session_id = (
        sanitize_session_id(request.headers.get(SESSION_HEADER_NAME))
        or sanitize_session_id(request.cookies.get(SESSION_COOKIE_NAME))
        or secrets.token_hex(12)
    )

    verified_plan = verify_entitlement_token(
        request.headers.get("X-Entitlement-Token"),
        session_id,
    )
    if verified_plan is not None:
        plan = verified_plan
    elif STRICT_ENTITLEMENTS:
        plan = "free"
    else:
        raw_plan = (requested_plan or request.headers.get("X-User-Plan") or "free").lower()
        plan = raw_plan if raw_plan in ("free", "pro") else "free"

    record = db.get(SessionRecord, session_id)
    if record is None:
        client_ip = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("user-agent", "")
        record = SessionRecord(
            session_id=session_id,
            ip_address=client_ip,
            user_agent=user_agent[:512],
            plan=plan,
            poly_seed=_derive_poly_seed(session_id),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
    elif (verified_plan is not None or (requested_plan and not STRICT_ENTITLEMENTS)) and record.plan != plan:
        record.plan = plan
        db.commit()
        db.refresh(record)

    return record


def record_client_integrity_signal(
    db: Session,
    session: SessionRecord,
    signal_type: str,
    path: str = "/api/spectator/signal",
    details: dict | None = None,
) -> DefenseDecision:
    """Process silent telemetry from the pre-load client integrity guard (e.g. RES window.__re)."""
    assessment = flag_client_tamper(session, signal_type)
    db.commit()
    db.refresh(session)

    log_trace(
        db,
        session_id=session.session_id,
        plane="A_DOM",
        action="CLIENT_TAMPER_DETECTED",
        path=path,
        details={
            "signal_type": signal_type,
            "risk_score": session.risk_score,
            "tier": assessment.tier,
            "watermark_id": assessment.watermark_id,
            **(details or {}),
        },
    )

    return DefenseDecision(
        session=session,
        mode="deception" if assessment.tier == "shadow" else "normal",
        tier=assessment.tier,
        risk_score=session.risk_score,
        watermark_id=assessment.watermark_id,
        reason=session.flag_reason,
    )


def evaluate_request(
    db: Session,
    request: Request,
    plane: str,
    requested_plan: str | None = None,
) -> DefenseDecision:
    """Run deterministic Request -> Analyser -> Blocking triad."""
    # 1. Request stage
    session = get_or_create_session(db, request, requested_plan=requested_plan)
    ua_lower = (request.headers.get("user-agent", "") or "").lower()

    # 2. Analyser stage (deterministic heuristics + Hidden Spectator behavioral scoring)
    risk_delta = 0
    reasons: list[str] = []

    if session.is_flagged:
        reasons.append(session.flag_reason or "session_already_flagged")

    if any(marker in ua_lower for marker in AUTOMATION_UA_MARKERS):
        risk_delta += 40
        reasons.append("automation_user_agent")

    if request.headers.get("X-RE-Probe") == "1":
        risk_delta += 60
        reasons.append("explicit_re_probe_header")

    if risk_delta > 0:
        session.risk_score = min(100, session.risk_score + risk_delta)
        if session.risk_score >= 70 and not session.is_flagged:
            session.is_flagged = True
            session.flag_reason = ";".join(reasons)

    assessment = assess_behavior(session, request)
    reasons.extend(assessment.signals)
    db.commit()
    db.refresh(session)

    # 3. Blocking / Shadow Deception stage (never returns 403; keeps scraper unaware)
    if assessment.tier == "shadow":
        reason = session.flag_reason or ";".join(reasons) or "flagged_session"
        log_trace(
            db,
            session_id=session.session_id,
            plane=plane,
            action="DECOY_SERVED",
            path=str(request.url.path),
            details={"risk_score": session.risk_score, "tier": "shadow", "reason": reason},
        )
        return DefenseDecision(
            session=session,
            mode="deception",
            tier="shadow",
            risk_score=session.risk_score,
            watermark_id=assessment.watermark_id,
            reason=reason,
        )

    if assessment.tier == "watch":
        log_trace(
            db,
            session_id=session.session_id,
            plane=plane,
            action="SPECTATOR_WATCH",
            path=str(request.url.path),
            details={
                "risk_score": session.risk_score,
                "tier": "watch",
                "watermark_id": assessment.watermark_id,
                "signals": assessment.signals,
            },
        )

    return DefenseDecision(
        session=session,
        mode="normal",
        tier=assessment.tier,
        risk_score=session.risk_score,
        watermark_id=assessment.watermark_id,
        reason=";".join(reasons) if reasons else None,
    )
