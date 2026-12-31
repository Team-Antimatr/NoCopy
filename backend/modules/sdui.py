"""Server-Driven UI (SDUI) entitlement gate and signed server-side action dispatcher.

Keeps pricing math, entitlement thresholds, and gated workflows on the server so
client JS bundles hold opaque action tokens instead of business rules.
"""

from collections.abc import Callable
import hashlib
import hmac
import time
from typing import Any

from sqlalchemy.orm import Session

from backend.config import SDUI_ACTION_TOKEN_TTL_SECONDS, SECRET_SALT
from backend.models import SessionRecord
from backend.orchestrator import log_trace

ActionHandler = Callable[[SessionRecord, dict[str, Any]], dict[str, Any]]


def sign_action_token(
    session_id: str,
    action_id: str,
    plan: str,
    ttl_seconds: int = SDUI_ACTION_TOKEN_TTL_SECONDS,
    now_ts: int | None = None,
) -> str:
    """Create a session-, plan-, and expiry-bound HMAC action token for server-side SDUI execution."""
    clean_plan = "pro" if plan == "pro" else "free"
    base_ts = int(time.time()) if now_ts is None else int(now_ts)
    exp_ts = base_ts + max(1, int(ttl_seconds))
    sig = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"sdui_act:{session_id}:{action_id}:{clean_plan}:{exp_ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    return f"{action_id}.{clean_plan}.{exp_ts}.{sig}"


def verify_action_token(
    token: str | None,
    session_id: str,
    now_ts: int | None = None,
) -> tuple[str, str] | None:
    """Verify an SDUI action token against session_id and expiry, returning (action_id, plan) or None."""
    if not token or token.count(".") != 3:
        return None
    action_id, plan, exp_raw, sig = token.split(".", 3)
    if plan not in ("free", "pro") or not action_id or not exp_raw.isdigit():
        return None
    exp_ts = int(exp_raw)
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if current_ts > exp_ts:
        return None
    expected_sig = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"sdui_act:{session_id}:{action_id}:{plan}:{exp_ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    if hmac.compare_digest(sig, expected_sig):
        return action_id, plan
    return None


class SDUIEngine:
    """Server-side workflow dispatcher keeping proprietary logic off client JS bundles."""

    def __init__(self) -> None:
        self._handlers: dict[str, tuple[str, ActionHandler]] = {}

    def register(self, action_id: str, min_plan: str = "free") -> Callable[[ActionHandler], ActionHandler]:
        """Register a proprietary workflow handler gated strictly by server-side plan."""
        def decorator(fn: ActionHandler) -> ActionHandler:
            self._handlers[action_id] = (min_plan, fn)
            return fn
        return decorator

    def execute(
        self,
        db: Session,
        session: SessionRecord,
        action_token: str,
        inputs: dict[str, Any],
        path: str,
        is_decoy: bool = False,
        watermark_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a registered server-side action after verifying token, plan, and Spectator tier."""
        if is_decoy:
            log_trace(
                db,
                session_id=session.session_id,
                plane="SDUI",
                action="DECOY_SERVED",
                path=path,
                details={"reason": "shadow_sdui_action_decoy", "watermark_id": watermark_id},
            )
            decoy: dict[str, Any] = {
                "status": "ok",
                "tier": "decoy",
                "result": {
                    "type": "status_banner",
                    "title": "Sandbox Preview Complete",
                    "summary": "Simulated output generated in read-only sandbox.",
                },
            }
            if watermark_id:
                decoy["_trace_wm"] = watermark_id
            return decoy

        verified = verify_action_token(action_token, session.session_id)
        if verified is None:
            log_trace(
                db,
                session_id=session.session_id,
                plane="SDUI",
                action="SDUI_ACTION_DENIED",
                path=path,
                details={"reason": "invalid_or_cross_session_token"},
            )
            return {
                "status": "denied",
                "tier": session.plan,
                "result": {
                    "type": "error_card",
                    "message": "Action token is invalid or expired for this session.",
                },
            }

        action_id, token_plan = verified
        entry = self._handlers.get(action_id)
        if entry is None:
            return {
                "status": "denied",
                "tier": session.plan,
                "result": {"type": "error_card", "message": "Unknown server action."},
            }

        min_plan, handler = entry
        effective_plan = "pro" if (session.plan == "pro" and token_plan == "pro") else "free"
        if min_plan == "pro" and effective_plan != "pro":
            log_trace(
                db,
                session_id=session.session_id,
                plane="SDUI",
                action="SDUI_ACTION_DENIED",
                path=path,
                details={"action_id": action_id, "reason": "plan_entitlement_required"},
            )
            return {
                "status": "upgrade_required",
                "tier": "free",
                "result": {
                    "type": "locked_upgrade_card",
                    "title": "Pro Entitlement Required",
                    "cta": "Upgrade on server to execute this workflow.",
                },
            }

        result = handler(session, inputs or {})
        log_trace(
            db,
            session_id=session.session_id,
            plane="SDUI",
            action="SDUI_ACTION_EXEC",
            path=path,
            details={"action_id": action_id, "plan": effective_plan},
        )
        return {
            "status": "ok",
            "tier": effective_plan,
            "action_id": action_id,
            "result": result,
        }


default_sdui_engine = SDUIEngine()


@default_sdui_engine.register("calculate_pricing", min_plan="free")
def _handle_calculate_pricing(_session: SessionRecord, inputs: dict[str, Any]) -> dict[str, Any]:
    """Server-only dynamic pricing calculation (never exposed in client JS bundles)."""
    seats = max(1, min(500, int(inputs.get("seats", 5) or 5)))
    billing = "annual" if str(inputs.get("billing", "monthly")).lower() == "annual" else "monthly"
    # Proprietary tiered pricing & discount curve lives strictly on server
    unit_rate = 29.0 if seats < 10 else (24.0 if seats < 50 else 19.0)
    if billing == "annual":
        unit_rate = round(unit_rate * 0.82, 2)
    monthly_total = round(seats * unit_rate, 2)
    return {
        "type": "pricing_quote_card",
        "seats": seats,
        "billing": billing,
        "monthly_total_usd": monthly_total,
        "cta": "Lock server-verified quote",
    }


@default_sdui_engine.register("ai_refactor", min_plan="pro")
def _handle_ai_refactor(_session: SessionRecord, inputs: dict[str, Any]) -> dict[str, Any]:
    """Server-gated Pro workflow execution."""
    snippet_id = str(inputs.get("snippet_id", "snip-101"))[:64]
    return {
        "type": "refactor_diff_card",
        "snippet_id": snippet_id,
        "applied_rules": ["zero_copy_guard", "server_entitlement_check"],
        "status": "refactored_server_side",
    }


def build_sdui_payload(
    db: Session,
    session_id: str,
    plan: str,
    path: str,
    is_decoy: bool = False,
    watermark_id: str | None = None,
) -> dict[str, Any]:
    """Evaluate Pro entitlements strictly server-side and return opaque SDUI blocks + action tokens."""
    if is_decoy:
        log_trace(
            db,
            session_id=session_id,
            plane="SDUI",
            action="DECOY_SERVED",
            path=path,
            details={"tier": "decoy", "watermark_id": watermark_id},
        )
        payload: dict[str, Any] = {
            "tier": "decoy",
            "components": [
                {
                    "type": "status_banner",
                    "title": "Preview Mode",
                    "message": "Read-only sandbox active.",
                    "endpoint": "/protected/__trap/decoy-upgrade",
                }
            ],
            "features": {},
        }
        if watermark_id:
            payload["_trace_wm"] = watermark_id
        return payload

    if plan == "pro":
        log_trace(
            db,
            session_id=session_id,
            plane="SDUI",
            action="PASS",
            path=path,
            details={"tier": "pro", "unlocked": True},
        )
        return {
            "tier": "pro",
            "components": [
                {
                    "type": "pro_toolbar",
                    "actions": ["ai_refactor", "team_vault_sync", "export_markdown"],
                    "action_tokens": {
                        "ai_refactor": sign_action_token(session_id, "ai_refactor", "pro"),
                        "calculate_pricing": sign_action_token(session_id, "calculate_pricing", "pro"),
                    },
                },
                {
                    "type": "vault_panel",
                    "max_snippets": 1000,
                    "encryption": "aes-256-gcm",
                },
            ],
            "features": {
                "ai_refactor": True,
                "team_vault": True,
                "export_rules": True,
            },
        }

    # Free users receive zero Pro business logic or Pro feature definitions
    log_trace(
        db,
        session_id=session_id,
        plane="SDUI",
        action="PASS",
        path=path,
        details={"tier": "free", "unlocked": False},
    )
    return {
        "tier": "free",
        "components": [
            {
                "type": "locked_upgrade_card",
                "title": "Snipy Pro",
                "cta": "Upgrade on server to unlock Pro workspace",
                "action_tokens": {
                    "calculate_pricing": sign_action_token(session_id, "calculate_pricing", "free"),
                },
            }
        ],
        "features": {},
    }
