"""Phase 2: Hidden Spectator Engine (Passive Behavioral Detection & Shadow Deception).

Observes request cadence, recon route sequences, and missing browser signals
without blocking or alerting either human users or scrapers (always 200 OK).
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Literal

from fastapi import Request

from backend.config import SECRET_SALT
from backend.models import SessionRecord

SpectatorTier = Literal["clean", "watch", "shadow"]

RECON_PROBE_PATHS = (".map", "/__trap", "/dashboard.js", "/api/v1/user/stats", "/api/v1/user/tokens", "/api/v1/sdui")


@dataclass(frozen=True)
class SpectatorAssessment:
    """Result of passive spectator analysis for a single request."""

    tier: SpectatorTier
    risk_score: int
    signals: list[str]
    watermark_id: str


def derive_watermark_id(session_id: str) -> str:
    """Generate a deterministic per-session Trap-Street watermark token."""
    return "wm_" + hashlib.sha256(f"{SECRET_SALT}:wm:{session_id}".encode("utf-8")).hexdigest()[:10]


def _tier_for_score(score: int, is_flagged: bool) -> SpectatorTier:
    if is_flagged or score >= 70:
        return "shadow"
    if score >= 40:
        return "watch"
    return "clean"


def assess_behavior(session: SessionRecord, request: Request) -> SpectatorAssessment:
    """Passively score session behavior without introducing user friction."""
    now = datetime.now(timezone.utc)
    path = str(request.url.path)
    signals: list[str] = []
    risk_delta = 0

    try:
        history: list[str] = json.loads(session.route_history_json or "[]")
    except ValueError:
        history = []

    # 1. Request cadence (burst detection: < 250ms between distinct requests)
    if session.updated_at is not None and session.request_count > 0:
        last_ts = session.updated_at
        if last_ts.tzinfo is None:
            last_ts = last_ts.replace(tzinfo=timezone.utc)
        delta_ms = (now - last_ts).total_seconds() * 1000.0
        if delta_ms < 250.0 and len(history) > 0 and history[-1] != path:
            risk_delta += 25
            signals.append(f"burst_cadence:{int(delta_ms)}ms")

    # 2. Systematic recon graph (sweeping multiple distinct API/JS endpoints)
    history.append(path)
    if len(history) > 30:
        history = history[-30:]
    distinct_recon_hits = {p for p in history if any(marker in p for marker in RECON_PROBE_PATHS)}
    if len(distinct_recon_hits) >= 3:
        risk_delta += 25
        signals.append(f"recon_sweep:{len(distinct_recon_hits)}_endpoints")

    # 3. Missing browser signals (e.g., programmatic client without Accept-Language)
    if not request.headers.get("accept-language") and "/api/" in path:
        risk_delta += 15
        signals.append("missing_accept_language")

    # 4. Source-map or hidden-artifact probing
    if path.endswith(".map") or "/.env" in path:
        risk_delta += 50
        signals.append("artifact_probe")

    session.request_count += 1
    session.route_history_json = json.dumps(history)
    session.updated_at = now

    if risk_delta > 0:
        session.risk_score = min(100, session.risk_score + risk_delta)

    tier = _tier_for_score(session.risk_score, session.is_flagged)
    session.spectator_tier = tier

    if tier == "shadow" and not session.is_flagged:
        session.is_flagged = True
        session.flag_reason = ";".join(signals) if signals else "spectator_shadow_threshold"

    return SpectatorAssessment(
        tier=tier,
        risk_score=session.risk_score,
        signals=signals,
        watermark_id=derive_watermark_id(session.session_id),
    )
