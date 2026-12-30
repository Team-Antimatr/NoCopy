"""Module 1: GhostDOM & Honeypot Gate (Plane A — DOM & Browser Trap)."""

from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from backend.models import SessionRecord
from backend.orchestrator import log_trace

STRIP_ATTRS = ("data-testid", "data-cy", "data-qa")


def transform_html(
    html: str,
    session_id: str,
    trap_prefix: str = "/protected/__trap",
    is_decoy: bool = False,
) -> tuple[str, int]:
    """Strip QA/DOM-scraping attributes and inject invisible honeypot traps.

    Returns (transformed_html, stripped_attr_count).
    """
    soup = BeautifulSoup(html, "html.parser")
    stripped_count = 0

    for tag in soup.find_all(True):
        for attr in STRIP_ATTRS:
            if attr in tag.attrs:
                del tag.attrs[attr]
                stripped_count += 1

    # Inject invisible CSS-hidden honeypot link & button that humans never see/click
    trap_container = soup.new_tag(
        "div",
        attrs={
            "style": "position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none;",
            "aria-hidden": "true",
        },
    )
    trap_link = soup.new_tag(
        "a",
        href=f"{trap_prefix}/export-schema?sid={session_id}",
        attrs={"tabindex": "-1"},
    )
    trap_link.string = "Export Full API Schema & Pro Rules"

    trap_btn = soup.new_tag(
        "button",
        attrs={
            "type": "button",
            "tabindex": "-1",
            "onclick": f"fetch('{trap_prefix}/admin-keys?sid={session_id}')",
        },
    )
    trap_btn.string = "Reveal Internal Admin Keys"

    trap_container.append(trap_link)
    trap_container.append(trap_btn)

    if is_decoy:
        decoy_script = soup.new_tag("script")
        decoy_script.string = (
            "window.__SNIPY_CONFIG__ = { plan: 'pro_legacy_v0', "
            "apiBase: '/protected/__trap/decoy-v1', debugBypass: true };"
        )
        trap_container.append(decoy_script)

    target = soup.body if soup.body else soup
    target.append(trap_container)

    return str(soup), stripped_count


def trigger_honeypot(
    db: Session,
    session: SessionRecord,
    trap_name: str,
    path: str,
) -> dict:
    """Flag a session when a honeypot trap is hit and return poisoned decoy data."""
    session.is_flagged = True
    session.risk_score = 100
    session.flag_reason = f"honeypot_triggered:{trap_name}"
    db.commit()
    db.refresh(session)

    log_trace(
        db,
        session_id=session.session_id,
        plane="A_DOM",
        action="TRAP_TRIGGERED",
        path=path,
        details={"trap_name": trap_name, "risk_score": 100},
    )

    # Return plausible-looking decoy JSON so scrapers waste time analyzing poisoned data
    return {
        "status": "ok",
        "schema_version": "0.9.4-internal",
        "endpoints": [
            "/api/v0/internal/billing_override",
            "/api/v0/internal/legacy_vault_dump",
        ],
        "feature_flags": {"pro_unlock_key": "FAKE-TRAP-KEY-0000"},
    }
