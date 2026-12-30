"""Module 3: Server-Driven UI (SDUI) Paywall Gate (Plane B — Paywall Shield)."""

from typing import Any

from sqlalchemy.orm import Session

from backend.orchestrator import log_trace


def build_sdui_payload(
    db: Session,
    session_id: str,
    plan: str,
    path: str,
    is_decoy: bool = False,
) -> dict[str, Any]:
    """Evaluate Pro entitlements strictly server-side and return opaque SDUI blocks."""
    if is_decoy:
        log_trace(
            db,
            session_id=session_id,
            plane="SDUI",
            action="DECOY_SERVED",
            path=path,
            details={"tier": "decoy"},
        )
        return {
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
            }
        ],
        "features": {},
    }
