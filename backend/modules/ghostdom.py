"""Module 1: GhostDOM & Honeypot Gate (Plane A — DOM & Browser Trap)."""

import json
import re
from urllib.parse import quote

from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from backend.models import SessionRecord
from backend.orchestrator import log_trace

# Expanded against alextnetto/res inventory.js selectors while preserving 100% WCAG aria-* attributes
STRIP_ATTRS = (
    "data-testid",
    "data-test",
    "data-cy",
    "data-qa",
    "data-pendo-id",
    "data-sentry-component",
    "data-sentry-source-file",
    "data-component",
)

_SAFE_SID_RE = re.compile(r"[^A-Za-z0-9_-]")


def _safe_sid(session_id: str) -> str:
    cleaned = _SAFE_SID_RE.sub("", session_id or "")[:64]
    return cleaned or "anon"


def _build_preload_integrity_script(session_id: str, signal_endpoint: str) -> str:
    """Tiny, zero-friction, WCAG/SEO-safe pre-load guard countering RES window.__re & fetch patching.

    Never uses debugger loops or DevTools blocking. Silently notifies the Spectator Engine
    via the cached native fetch reference if runtime prototypes are monkey-patched.
    """
    sid_json = json.dumps(session_id)
    ep_json = json.dumps(signal_endpoint)
    return (
        "(function(){"
        "try{"
        "var nativeFetch=window.fetch?window.fetch.bind(window):null;"
        "var nativeXhrOpen=window.XMLHttpRequest&&window.XMLHttpRequest.prototype.open;"
        "var sent=false;"
        "function report(kind){"
        "if(sent||!nativeFetch)return;sent=true;"
        "nativeFetch(" + ep_json + ",{method:'POST',headers:{'Content-Type':'application/json',"
        "'X-Shield-Session':" + sid_json + "},body:JSON.stringify({session_id:" + sid_json + ","
        "signal_type:kind,path:location.pathname})}).catch(function(){});"
        "}"
        "setTimeout(function(){"
        "if(window.__re){report('res_window_re_detected');return;}"
        "if(window.fetch&&String(window.fetch).indexOf('[native code]')===-1){report('fetch_monkey_patched');return;}"
        "if(nativeXhrOpen&&window.XMLHttpRequest&&window.XMLHttpRequest.prototype.open!==nativeXhrOpen){"
        "report('xhr_monkey_patched');}"
        "},1200);"
        "}catch(_){}"
        "})();"
    )


def transform_html(
    html: str,
    session_id: str,
    trap_prefix: str = "/protected/__trap",
    is_decoy: bool = False,
    signal_endpoint: str = "/api/spectator/signal",
    inject_client_guard: bool = True,
) -> tuple[str, int]:
    """Strip QA/DOM-scraping attributes, inject pre-load integrity guard & invisible honeypots.

    Returns (transformed_html, stripped_attr_count).
    """
    soup = BeautifulSoup(html, "html.parser")
    stripped_count = 0

    for tag in soup.find_all(True):
        for attr in STRIP_ATTRS:
            if attr in tag.attrs:
                del tag.attrs[attr]
                stripped_count += 1

    safe_sid = _safe_sid(session_id)
    encoded_sid = quote(safe_sid, safe="")
    clean_prefix = trap_prefix.rstrip("/")

    # Pre-load native binding integrity guard (inserted at top of <head> when present)
    if inject_client_guard:
        guard_tag = soup.new_tag("script", attrs={"data-nocopy-guard": "1"})
        guard_tag.string = _build_preload_integrity_script(safe_sid, signal_endpoint)
        if soup.head:
            soup.head.insert(0, guard_tag)
        elif soup.body:
            soup.body.insert(0, guard_tag)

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
        href=f"{clean_prefix}/export-schema?sid={encoded_sid}",
        attrs={"tabindex": "-1", "rel": "nofollow noopener"},
    )
    trap_link.string = "Export Full API Schema & Pro Rules"

    # Keep trap button safe against XSS via JSON-encoded trap URL
    trap_btn_url = json.dumps(f"{clean_prefix}/admin-keys?sid={encoded_sid}")
    trap_btn = soup.new_tag(
        "button",
        attrs={
            "type": "button",
            "tabindex": "-1",
            "data-trap-endpoint": f"{clean_prefix}/admin-keys?sid={encoded_sid}",
            "onclick": f"fetch({trap_btn_url})",
        },
    )
    trap_btn.string = "Reveal Internal Admin Keys"

    trap_container.append(trap_link)
    trap_container.append(trap_btn)

    if is_decoy:
        decoy_script = soup.new_tag("script")
        decoy_cfg = json.dumps(
            {
                "plan": "pro_legacy_v0",
                "apiBase": f"{clean_prefix}/decoy-v1",
                "debugBypass": True,
            }
        )
        decoy_script.string = f"window.__APP_RUNTIME_CONFIG__ = {decoy_cfg};"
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
    safe_trap = _SAFE_SID_RE.sub("", trap_name or "")[:64] or "unknown"
    session.is_flagged = True
    session.risk_score = 100
    session.spectator_tier = "shadow"
    session.flag_reason = f"honeypot_triggered:{safe_trap}"
    db.commit()
    db.refresh(session)

    log_trace(
        db,
        session_id=session.session_id,
        plane="A_DOM",
        action="TRAP_TRIGGERED",
        path=path,
        details={"trap_name": safe_trap, "risk_score": 100},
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
