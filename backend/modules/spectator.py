"""Phase 2+: Hidden Spectator Engine (Passive Behavioral Detection & Shadow Deception).

Observes request cadence, recon route sequences, sequential resource enumeration,
JS bundle harvesting, client integrity beacons, and cross-session composite profiles
without blocking or alerting scrapers (always 200 OK deception on shadow tier).
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import re
from typing import Literal
from urllib.parse import parse_qs

from fastapi import Request

from backend.config import SECRET_SALT
from backend.models import ClientRiskProfile, SessionRecord

SpectatorTier = Literal["clean", "watch", "shadow"]

RECON_PROBE_PATHS = (
    ".map",
    "/__trap",
    "/dashboard.js",
    "/openapi.json",
    "/swagger",
    "/graphql",
    "/.env",
    "/.git",
    "/api/v1/user/stats",
    "/api/v1/user/tokens",
    "/api/v1/sdui",
)

_STATIC_ASSET_EXTS = (
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
)

_NUMERIC_SEGMENT_RE = re.compile(r"/(\d+)(?=/|$)")
_ENUM_QUERY_KEYS = ("id", "page", "offset", "cursor", "limit", "skip", "item", "product")

_HIGH_CONFIDENCE_TAMPER_SIGNALS = {
    "res_window_re_detected",
    "res_window_re_setter",
    "res_dom_out_article",
    "res_dom_artifact_mutated",
    "fetch_monkey_patched",
    "xhr_monkey_patched",
    "response_proto_patched",
    "websocket_patched",
    "cdp_webdriver_detected",
}

_BEHAVIORAL_CLIENT_SIGNALS = {
    "synthetic_untrusted_events": 35,
    "zero_trajectory_clicks": 35,
}


@dataclass(frozen=True)
class SpectatorAssessment:
    """Result of passive spectator analysis for a single request."""

    tier: SpectatorTier
    risk_score: int
    signals: list[str]
    watermark_id: str


def derive_watermark_id(session_id: str) -> str:
    """Generate a deterministic HMAC per-session Trap-Street watermark token."""
    digest = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"wm:{session_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:10]
    return f"wm_{digest}"


def _tier_for_score(score: int, is_flagged: bool) -> SpectatorTier:
    if is_flagged or score >= 70:
        return "shadow"
    if score >= 40:
        return "watch"
    return "clean"


def _is_static_asset(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in _STATIC_ASSET_EXTS)


def _extract_enum_signature(path: str, query: str) -> tuple[str, str] | None:
    """Identify numeric path/query resource enumeration templates like /products/{n} or ?page={n}."""
    if _is_static_asset(path) or path.lower().endswith((".js", ".mjs")):
        return None

    matches = _NUMERIC_SEGMENT_RE.findall(path)
    if matches:
        template = _NUMERIC_SEGMENT_RE.sub("/{n}", path)
        return template, "/".join(matches)

    if query:
        params = parse_qs(query, keep_blank_values=False)
        for key in _ENUM_QUERY_KEYS:
            vals = params.get(key)
            if vals and vals[0].isdigit():
                return f"{path}?{key}={{n}}", vals[0]

    return None


def flag_client_tamper(session: SessionRecord, signal_type: str) -> SpectatorAssessment:
    """Score silent telemetry from the continuous client guard (RES, #__re-out, CDP, synthetic clicks)."""
    clean_signal = (signal_type or "client_integrity_tamper").strip()[:64]
    now = datetime.now(timezone.utc)

    if clean_signal in _BEHAVIORAL_CLIENT_SIGNALS:
        delta = _BEHAVIORAL_CLIENT_SIGNALS[clean_signal]
        session.risk_score = min(100, session.risk_score + delta)
        tier = _tier_for_score(session.risk_score, session.is_flagged)
        session.spectator_tier = tier
        if tier == "shadow" and not session.is_flagged:
            session.is_flagged = True
            session.flag_reason = f"client_behavior:{clean_signal}"
        session.updated_at = now
        return SpectatorAssessment(
            tier=tier,
            risk_score=session.risk_score,
            signals=[f"client_behavior:{clean_signal}"],
            watermark_id=derive_watermark_id(session.session_id),
        )

    # High-confidence RES / prototype tamper / #__re-out / CDP detection escalates immediately
    floor_score = 90 if clean_signal in _HIGH_CONFIDENCE_TAMPER_SIGNALS else 85
    session.risk_score = min(100, max(session.risk_score, floor_score))
    session.is_flagged = True
    session.flag_reason = f"client_tamper:{clean_signal}"
    session.spectator_tier = "shadow"
    session.updated_at = now

    return SpectatorAssessment(
        tier="shadow",
        risk_score=session.risk_score,
        signals=[f"client_tamper:{clean_signal}"],
        watermark_id=derive_watermark_id(session.session_id),
    )


def assess_composite_behavior(
    profile: ClientRiskProfile,
    path: str,
    query: str,
    now: datetime,
) -> tuple[int, list[str]]:
    """Evaluate cross-session enumeration, sustained rate sweeps, and robotic cadence on a composite profile."""
    try:
        events: list[dict] = json.loads(profile.recent_events_json or "[]")
    except ValueError:
        events = []

    now_ts = now.timestamp()
    # Keep rolling 120-second window (max 40 events)
    events = [ev for ev in events if isinstance(ev, dict) and (now_ts - float(ev.get("ts", 0))) <= 120.0]
    events.append({"ts": round(now_ts, 3), "p": path[:200], "q": query[:200]})
    if len(events) > 40:
        events = events[-40:]
    profile.recent_events_json = json.dumps(events)

    risk_delta = 0
    signals: list[str] = []

    # 1. Sequential resource / pagination enumeration across sessions (catches human-paced Chrome RES crawlers)
    enum_buckets: dict[str, set[str]] = {}
    for ev in events:
        sig = _extract_enum_signature(str(ev.get("p", "")), str(ev.get("q", "")))
        if sig:
            tmpl, token = sig
            enum_buckets.setdefault(tmpl, set()).add(token)

    current_sig = _extract_enum_signature(path, query)
    if current_sig:
        tmpl, _ = current_sig
        distinct_ids = len(enum_buckets.get(tmpl, set()))
        if distinct_ids >= 7:
            risk_delta += 70
            signals.append(f"sequential_enumeration:{tmpl}:{distinct_ids}")
        elif distinct_ids >= 4:
            risk_delta += 40
            signals.append(f"sequential_enumeration:{tmpl}:{distinct_ids}")

    # 2. Sustained non-static request volume in the last 60s across rotated sessions
    recent_non_static = [
        ev for ev in events if (now_ts - float(ev.get("ts", 0))) <= 60.0 and not _is_static_asset(str(ev.get("p", "")))
    ]
    if len(recent_non_static) >= 25:
        risk_delta += 30
        signals.append(f"sustained_rate_sweep:{len(recent_non_static)}_in_60s")

    # 3. Robotic steady-cadence polling (low inter-arrival jitter across >= 6 paced requests)
    if len(recent_non_static) >= 6:
        tail = recent_non_static[-6:]
        deltas_ms = [
            (float(tail[i]["ts"]) - float(tail[i - 1]["ts"])) * 1000.0
            for i in range(1, len(tail))
        ]
        if all(400.0 <= d <= 5000.0 for d in deltas_ms):
            mean = sum(deltas_ms) / len(deltas_ms)
            variance = sum((d - mean) ** 2 for d in deltas_ms) / len(deltas_ms)
            stddev = math.sqrt(variance)
            if stddev < 45.0:
                risk_delta += 30
                signals.append(f"robotic_cadence_low_jitter:{int(stddev)}ms")

    return risk_delta, signals


def assess_behavior(session: SessionRecord, request: Request) -> SpectatorAssessment:
    """Passively score session behavior without introducing legitimate-user friction."""
    now = datetime.now(timezone.utc)
    path = str(request.url.path)
    lower_path = path.lower()
    signals: list[str] = []
    risk_delta = 0

    try:
        history: list[str] = json.loads(session.route_history_json or "[]")
    except ValueError:
        history = []

    has_accept_lang = bool(request.headers.get("accept-language"))
    is_same_origin_browser = request.headers.get("sec-fetch-site") == "same-origin"
    sec_fetch_dest = (request.headers.get("sec-fetch-dest") or "").strip().lower()
    sec_ch_ua = (request.headers.get("sec-ch-ua") or "").lower()

    # 1. Headless Chrome client hint detection
    if "headless" in sec_ch_ua:
        risk_delta += 60
        signals.append("headless_client_hint")

    # 2. Request cadence (burst detection: < 250ms between distinct requests)
    # Real browsers firing parallel initial page subresources send Accept-Language + Sec-Fetch-Site.
    if session.updated_at is not None and session.request_count > 0:
        last_ts = session.updated_at
        if last_ts.tzinfo is None:
            last_ts = last_ts.replace(tzinfo=timezone.utc)
        delta_ms = (now - last_ts).total_seconds() * 1000.0
        if delta_ms < 250.0 and len(history) > 0 and history[-1] != path:
            if not (has_accept_lang and is_same_origin_browser and session.request_count <= 3):
                risk_delta += 25
                signals.append(f"burst_cadence:{int(delta_ms)}ms")

    # 3. Systematic recon graph (sweeping multiple distinct API/JS/meta endpoints)
    history.append(path)
    if len(history) > 30:
        history = history[-30:]
    distinct_recon_hits = {p for p in history if any(marker in p for marker in RECON_PROBE_PATHS)}
    if len(distinct_recon_hits) >= 3:
        risk_delta += 25
        signals.append(f"recon_sweep:{len(distinct_recon_hits)}_endpoints")

    # 4. Missing browser signals (e.g., programmatic client without Accept-Language)
    if not has_accept_lang and "/api/" in path:
        risk_delta += 15
        signals.append("missing_accept_language")

    # 5. Source-map or hidden-artifact probing
    if lower_path.endswith(".map") or "/.env" in lower_path or "/.git" in lower_path:
        risk_delta += 50
        signals.append("artifact_probe")

    # 6. JS bundle harvesting (morluto/rea static bundle sweeps)
    if lower_path.endswith((".js", ".mjs")):
        if sec_fetch_dest and sec_fetch_dest != "script":
            risk_delta += 35
            signals.append(f"direct_js_bundle_fetch:{sec_fetch_dest}")
        distinct_js = {p for p in history if p.lower().endswith((".js", ".mjs"))}
        if len(distinct_js) >= 4:
            risk_delta += 30
            signals.append(f"js_bundle_sweep:{len(distinct_js)}_chunks")

    # 7. Broad non-asset route crawl within a single session (catches real-Chrome RES spiders)
    distinct_content_routes = {p for p in history if not _is_static_asset(p) and not p.lower().endswith((".js", ".mjs"))}
    if len(distinct_content_routes) >= 10:
        risk_delta += 40
        signals.append(f"broad_route_crawl:{len(distinct_content_routes)}_routes")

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
