"""Deterministic Defense Orchestrator (Request -> Analyser -> Blocking triad) with Composite Risk Binding."""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from typing import Literal

from fastapi import Request
from sqlalchemy.orm import Session

from backend.config import (
    COMPOSITE_RISK_TTL_SECONDS,
    ENTITLEMENT_TOKEN_TTL_SECONDS,
    SECRET_SALT,
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
    STRICT_ENTITLEMENTS,
    TRUST_PROXY_HEADERS,
)
from backend.models import ClientRiskProfile, SessionRecord, TraceLog
from backend.modules.spectator import (
    SpectatorTier,
    assess_behavior,
    assess_composite_behavior,
    derive_watermark_id,
    flag_client_tamper,
)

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
_AUTH_COOKIE_HINT_KEYS = ("session", "sessionid", "auth", "token", "jwt", "access_token")
_RATE_LIMIT_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def check_sliding_rate_limit(bucket: str, key: str, limit_per_minute: int) -> tuple[bool, int]:
    """In-memory 60-second sliding-window limiter for public demo & target-registration routes."""
    if limit_per_minute <= 0:
        return True, 0
    now_ts = time.monotonic()
    cutoff = now_ts - 60.0
    dq = _RATE_LIMIT_BUCKETS[f"{bucket}:{key}"]
    while dq and dq[0] <= cutoff:
        dq.popleft()
    if len(dq) >= limit_per_minute:
        retry_after = max(1, int(60.0 - (now_ts - dq[0])))
        return False, retry_after
    dq.append(now_ts)
    return True, 0


def reset_rate_limits() -> None:
    """Clear in-memory rate-limit windows (used on operator reset and test cleanup)."""
    _RATE_LIMIT_BUCKETS.clear()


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


def extract_client_ip(request: Request) -> str:
    """Extract client IP honoring X-Forwarded-For when behind a trusted reverse proxy."""
    if TRUST_PROXY_HEADERS:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            first_hop = xff.split(",")[0].strip()
            if first_hop:
                return first_hop[:64]
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip[:64]
    return (request.client.host if request.client else "unknown")[:64]


def _normalize_subnet(ip_str: str) -> str:
    """Map IPv4 to /24 and IPv6 to /48 so same-subnet rotation shares composite risk."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{ip_obj}/24", strict=False))
        return str(ipaddress.ip_network(f"{ip_obj}/48", strict=False))
    except ValueError:
        return ip_str or "unknown"


def derive_composite_keys(request: Request) -> tuple[str, str | None]:
    """Derive composite client key (IP subnet + TLS/JA3 + UA) and optional account/auth key."""
    ip_str = extract_client_ip(request)
    subnet = _normalize_subnet(ip_str)

    ja3 = (
        request.headers.get("x-ja3-fingerprint")
        or request.headers.get("cf-ja3")
        or request.headers.get("x-tls-fingerprint")
        or ""
    ).strip().lower()[:128]
    sec_ch_ua = (request.headers.get("sec-ch-ua") or "").strip().lower()[:160]
    sec_ch_plat = (request.headers.get("sec-ch-ua-platform") or "").strip().lower()[:64]
    ua = (request.headers.get("user-agent") or "").strip().lower()[:256]

    client_raw = f"subnet={subnet}|ja3={ja3}|ch={sec_ch_ua}|plat={sec_ch_plat}|ua={ua}"
    client_digest = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"client_fp:{client_raw}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    client_key = f"client:{client_digest}"

    # Optional authenticated account / user identity binding (survives IP + cookie rotation)
    auth_material: str | None = None
    auth_header = (request.headers.get("authorization") or "").strip()
    user_id_header = (
        request.headers.get("x-user-id")
        or request.headers.get("x-account-id")
        or ""
    ).strip()

    if auth_header:
        auth_material = f"auth:{auth_header}"
    elif user_id_header:
        auth_material = f"uid:{user_id_header}"
    else:
        for cookie_name, cookie_val in request.cookies.items():
            if cookie_name == SESSION_COOKIE_NAME or not cookie_val:
                continue
            if any(hint in cookie_name.lower() for hint in _AUTH_COOKIE_HINT_KEYS):
                auth_material = f"cookie:{cookie_name}={cookie_val}"
                break

    account_key: str | None = None
    if auth_material:
        acct_digest = hmac.new(
            SECRET_SALT.encode("utf-8"),
            f"acct_fp:{auth_material}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        account_key = f"acct:{acct_digest}"

    return client_key, account_key


def _get_or_create_profile(
    db: Session,
    profile_key: str,
    profile_type: str,
    now: datetime,
) -> ClientRiskProfile:
    profile = db.get(ClientRiskProfile, profile_key)
    if profile is None:
        profile = ClientRiskProfile(
            profile_key=profile_key,
            profile_type=profile_type,
            risk_score=0,
            is_flagged=False,
            recent_events_json="[]",
            created_at=now,
            updated_at=now,
        )
        db.add(profile)
        db.flush()
        return profile

    # Expire stale composite risk beyond TTL window so old NAT/subnet entries decay cleanly
    last_ts = profile.updated_at
    if last_ts is not None:
        if last_ts.tzinfo is None:
            last_ts = last_ts.replace(tzinfo=timezone.utc)
        if (now - last_ts).total_seconds() > COMPOSITE_RISK_TTL_SECONDS:
            profile.risk_score = 0
            profile.is_flagged = False
            profile.flag_reason = None
            profile.flagged_sessions_count = 0
            profile.recent_events_json = "[]"
            profile.updated_at = now
    return profile


def sync_composite_risk(
    db: Session,
    session: SessionRecord,
    request: Request | None = None,
    newly_flagged: bool = False,
) -> None:
    """Propagate a session's elevated risk/flag state to its composite client & account profiles."""
    now = datetime.now(timezone.utc)
    client_key = session.composite_key
    account_key = session.account_key

    if request is not None:
        derived_client, derived_acct = derive_composite_keys(request)
        if not client_key:
            client_key = derived_client
            session.composite_key = client_key
        if derived_acct and not account_key:
            account_key = derived_acct
            session.account_key = account_key

    keys: list[tuple[str, str]] = []
    if client_key:
        keys.append((client_key, "client"))
    if account_key:
        keys.append((account_key, "account"))

    for key, ptype in keys:
        profile = _get_or_create_profile(db, key, ptype, now)
        if session.risk_score > profile.risk_score:
            profile.risk_score = session.risk_score
        if session.is_flagged:
            if not profile.is_flagged or newly_flagged:
                profile.flagged_sessions_count += 1
            profile.is_flagged = True
            if session.flag_reason:
                profile.flag_reason = session.flag_reason
        profile.updated_at = now


def sign_entitlement_token(
    session_id: str,
    plan: str,
    ttl_seconds: int = ENTITLEMENT_TOKEN_TTL_SECONDS,
    now_ts: int | None = None,
) -> str:
    """Create an expiring HMAC-SHA256 entitlement token binding plan to session_id."""
    normalized_plan = "pro" if plan == "pro" else "free"
    base_ts = int(time.time()) if now_ts is None else int(now_ts)
    exp_ts = base_ts + max(1, int(ttl_seconds))
    sig = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"entitlement:{session_id}:{normalized_plan}:{exp_ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]
    return f"{normalized_plan}.{exp_ts}.{sig}"


def verify_entitlement_token(
    token: str | None,
    session_id: str,
    now_ts: int | None = None,
) -> str | None:
    """Verify an expiring HMAC-signed server entitlement token and return the verified plan or None."""
    if not token or token.count(".") != 2:
        return None
    plan_part, exp_raw, sig_part = token.split(".", 2)
    if plan_part not in ("free", "pro") or not exp_raw.isdigit():
        return None
    exp_ts = int(exp_raw)
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if current_ts > exp_ts:
        return None
    expected = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"entitlement:{session_id}:{plan_part}:{exp_ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]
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
    """Resolve or initialize a unified session record bound to composite client/account keys."""
    session_id = (
        sanitize_session_id(request.headers.get(SESSION_HEADER_NAME))
        or sanitize_session_id(request.cookies.get(SESSION_COOKIE_NAME))
        or secrets.token_hex(12)
    )
    client_key, account_key = derive_composite_keys(request)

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
        client_ip = extract_client_ip(request)
        user_agent = request.headers.get("user-agent", "")
        record = SessionRecord(
            session_id=session_id,
            ip_address=client_ip,
            user_agent=user_agent[:512],
            composite_key=client_key,
            account_key=account_key,
            plan=plan,
            poly_seed=_derive_poly_seed(session_id),
            watermark_id=derive_watermark_id(session_id),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
    else:
        changed = False
        if not record.composite_key:
            record.composite_key = client_key
            changed = True
        if not record.watermark_id:
            record.watermark_id = derive_watermark_id(session_id)
            changed = True
        if account_key and record.account_key != account_key:
            record.account_key = account_key
            changed = True
        if (verified_plan is not None or (requested_plan and not STRICT_ENTITLEMENTS)) and record.plan != plan:
            record.plan = plan
            changed = True
        if changed:
            db.commit()
            db.refresh(record)

    return record


def record_client_integrity_signal(
    db: Session,
    session: SessionRecord,
    signal_type: str,
    path: str = "/api/spectator/signal",
    details: dict | None = None,
    request: Request | None = None,
) -> DefenseDecision:
    """Process silent telemetry from the continuous client guard and propagate to composite risk."""
    was_flagged = session.is_flagged
    assessment = flag_client_tamper(session, signal_type)
    sync_composite_risk(
        db,
        session=session,
        request=request,
        newly_flagged=(session.is_flagged and not was_flagged),
    )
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
            "composite_key": session.composite_key[:18] if session.composite_key else "",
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
    """Evaluate request risk with cross-session composite binding and decide normal vs. deception mode."""
    now = datetime.now(timezone.utc)
    session = get_or_create_session(db, request, requested_plan=requested_plan)
    was_flagged = session.is_flagged
    client_key, account_key = derive_composite_keys(request)
    session.composite_key = client_key
    if account_key:
        session.account_key = account_key

    ua_lower = (request.headers.get("user-agent", "") or "").lower()

    # Inherit risk from composite profiles so cookie/header rotation or IP hopping on one account cannot reset score.
    # For authenticated users behind shared corporate/campus /24 NATs, cap subnet-only inheritance to 'watch' (55)
    # so one anonymous scraper cannot poison unrelated logged-in accounts on the same NAT.
    reasons: list[str] = []
    client_profile = _get_or_create_profile(db, client_key, "client", now)
    account_profile = _get_or_create_profile(db, account_key, "account", now) if account_key else None
    profiles: list[ClientRiskProfile] = [client_profile]
    if account_profile is not None:
        profiles.append(account_profile)

    if account_profile is not None:
        if account_profile.risk_score > session.risk_score:
            session.risk_score = account_profile.risk_score
        if account_profile.is_flagged and not session.is_flagged:
            session.is_flagged = True
            inherited_reason = f"composite_risk_inherited:{account_profile.flag_reason or 'account'}"
            session.flag_reason = inherited_reason
            reasons.append(inherited_reason)
        if not account_profile.is_flagged and (client_profile.risk_score > 0 or client_profile.is_flagged):
            nat_watch_cap = min(55, client_profile.risk_score)
            if nat_watch_cap > session.risk_score:
                session.risk_score = nat_watch_cap
                reasons.append("shared_nat_subnet_watch")
    else:
        if client_profile.risk_score > session.risk_score:
            session.risk_score = client_profile.risk_score
        if client_profile.is_flagged and not session.is_flagged:
            session.is_flagged = True
            inherited_reason = f"composite_risk_inherited:{client_profile.flag_reason or 'client'}"
            session.flag_reason = inherited_reason
            reasons.append(inherited_reason)

    # Score cross-session behavioral sweeps on the authenticated account profile when present,
    # otherwise on the client subnet/UA profile, preventing shared /24 NAT false positives.
    behavior_profiles = [account_profile] if account_profile is not None else [client_profile]
    comp_delta = 0
    for profile in behavior_profiles:
        p_delta, p_signals = assess_composite_behavior(
            profile,
            path=str(request.url.path),
            query=str(request.url.query or ""),
            now=now,
        )
        if p_delta > comp_delta:
            comp_delta = p_delta
        reasons.extend(p_signals)

    risk_delta = comp_delta

    if session.is_flagged and not reasons:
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

    sync_composite_risk(
        db,
        session=session,
        request=request,
        newly_flagged=(session.is_flagged and not was_flagged),
    )
    db.commit()
    db.refresh(session)

    # Shadow deception returns 200 OK decoys rather than 403/429 so scrapers do not rotate immediately.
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
                "signals": reasons,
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
