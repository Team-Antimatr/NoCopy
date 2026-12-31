"""Module 1: GhostDOM & Honeypot Gate (Plane A — DOM & Browser Trap)."""

import json
import re
from urllib.parse import quote

from bs4 import BeautifulSoup
from fastapi import Request
from sqlalchemy.orm import Session

from backend.models import SessionRecord
from backend.orchestrator import log_trace, sync_composite_risk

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
    """Continuous, WCAG/SEO-safe pre-load guard countering RES, #__re-out dumps, and CDP hooks.

    Never uses debugger loops or DevTools blocking. Combines:
      1. Live Object.defineProperty setter trap on window.__re (fires regardless of injection timing)
      2. Continuous MutationObserver watching for #__re-out offscreen <article> dumps & __re* nodes
      3. Periodic prototype integrity checks (fetch, XHR.open/send, Response.json/text, WebSocket)
      4. CDP / Playwright / WebDriver global probes
      5. Passive untrusted & zero-trajectory pointer click telemetry (WCAG keyboard-safe)
    """
    sid_json = json.dumps(session_id)
    ep_json = json.dumps(signal_endpoint)
    return (
        "(function(){"
        "try{"
        "var nativeFetch=window.fetch?window.fetch.bind(window):null;"
        "var nativeXhrOpen=window.XMLHttpRequest&&window.XMLHttpRequest.prototype.open;"
        "var nativeXhrSend=window.XMLHttpRequest&&window.XMLHttpRequest.prototype.send;"
        "var nativeRespJson=window.Response&&window.Response.prototype&&window.Response.prototype.json;"
        "var nativeRespText=window.Response&&window.Response.prototype&&window.Response.prototype.text;"
        "var nativeWS=window.WebSocket;"
        "var fetchSym=typeof Symbol==='function'?Symbol.for('nocopy.fetch'):null;"
        "var sent=Object.create(null);"
        "function report(kind){"
        "if(!kind||sent[kind])return;sent[kind]=true;"
        "var payload=JSON.stringify({session_id:" + sid_json + ",signal_type:kind,path:location.pathname});"
        "if(nativeFetch){"
        "nativeFetch(" + ep_json + ",{method:'POST',keepalive:true,headers:{'Content-Type':'application/json',"
        "'X-Shield-Session':" + sid_json + "},body:payload}).catch(function(){});"
        "}else if(navigator.sendBeacon){"
        "try{navigator.sendBeacon(" + ep_json + ",new Blob([payload],{type:'application/json'}));}catch(_){}"
        "}"
        "}"
        "var reBacking=undefined;"
        "if('__re' in window){"
        "if(window.__re)report('res_window_re_detected');"
        "}else{"
        "try{"
        "Object.defineProperty(window,'__re',{"
        "configurable:true,enumerable:false,"
        "get:function(){return reBacking;},"
        "set:function(v){reBacking=v;if(v)report('res_window_re_setter');}"
        "});"
        "}catch(_){}"
        "}"
        "function inspectEl(el){"
        "if(!el||el.nodeType!==1)return;"
        "if(el.getAttribute&&el.getAttribute('data-nocopy-trap')==='1')return;"
        "var id=String(el.id||'');"
        "if(id==='__re-out'){report('res_dom_out_article');return;}"
        "if(/^__re/i.test(id)||(el.hasAttribute&&(el.hasAttribute('data-res-id')||el.hasAttribute('data-re-id')))){"
        "report('res_dom_artifact_mutated');return;"
        "}"
        "var cls=typeof el.className==='string'?el.className:'';"
        "if(cls.indexOf('__re-')!==-1){report('res_dom_artifact_mutated');return;}"
        "if(el.tagName==='ARTICLE'){"
        "var st=String(el.getAttribute('style')||'');"
        "if((st.indexOf('-9999')!==-1||st.indexOf('clip:rect(0')!==-1)&&(el.textContent||'').length>400){"
        "report('res_dom_out_article');"
        "}"
        "}"
        "}"
        "function scan(){"
        "try{"
        "if(window.__re)report('res_window_re_detected');"
        "if(document.getElementById('__re-out'))report('res_dom_out_article');"
        "var isNoCopyFetch=Boolean(fetchSym&&window.fetch&&window.fetch[fetchSym]===true);"
        "if(window.fetch&&!isNoCopyFetch&&String(window.fetch).indexOf('[native code]')===-1){"
        "report('fetch_monkey_patched');"
        "}"
        "if(window.XMLHttpRequest&&((nativeXhrOpen&&window.XMLHttpRequest.prototype.open!==nativeXhrOpen)||"
        "(nativeXhrSend&&window.XMLHttpRequest.prototype.send!==nativeXhrSend))){"
        "report('xhr_monkey_patched');"
        "}"
        "if(window.Response&&window.Response.prototype&&((nativeRespJson&&window.Response.prototype.json!==nativeRespJson)||"
        "(nativeRespText&&window.Response.prototype.text!==nativeRespText))){"
        "report('response_proto_patched');"
        "}"
        "if(nativeWS&&window.WebSocket&&window.WebSocket!==nativeWS){report('websocket_patched');}"
        "if(navigator.webdriver===true||window.__playwright||window.__pw_manual||window.__PUPPETEER_WORLD__){"
        "report('cdp_webdriver_detected');"
        "}else{"
        "var wks=Object.keys(window);"
        "for(var i=0;i<wks.length;i++){"
        "if(/^(?:cdc_|__webdriver|__playwright|__fxdriver)/.test(wks[i])){report('cdp_webdriver_detected');break;}"
        "}"
        "}"
        "}catch(_){}"
        "}"
        "if(typeof MutationObserver==='function'){"
        "var mo=new MutationObserver(function(muts){"
        "for(var i=0;i<muts.length;i++){"
        "var m=muts[i];"
        "if(m.type==='attributes'){inspectEl(m.target);continue;}"
        "for(var j=0;j<m.addedNodes.length;j++){"
        "var n=m.addedNodes[j];inspectEl(n);"
        "if(n&&n.querySelector){var hit=n.querySelector('#__re-out,[id^=\"__re\"],[data-res-id]');if(hit)inspectEl(hit);}"
        "}"
        "}"
        "});"
        "mo.observe(document.documentElement,{childList:true,subtree:true,attributes:true,"
        "attributeFilter:['id','class','style','data-res-id','data-re-id']});"
        "}"
        "var ptrMoves=0,touches=0,keyDowns=0,untrustedClicks=0,zeroTrajClicks=0;"
        "document.addEventListener('pointermove',function(){ptrMoves++;},{capture:true,passive:true});"
        "document.addEventListener('touchstart',function(){touches++;},{capture:true,passive:true});"
        "document.addEventListener('keydown',function(){keyDowns++;},{capture:true,passive:true});"
        "document.addEventListener('click',function(e){"
        "if(e&&e.isTrusted===false){if(++untrustedClicks>=2)report('synthetic_untrusted_events');return;}"
        "if(e&&e.detail>=1&&ptrMoves===0&&touches===0&&keyDowns===0){"
        "if(++zeroTrajClicks>=3)report('zero_trajectory_clicks');"
        "}"
        "},{capture:true,passive:true});"
        "setTimeout(scan,200);"
        "setInterval(scan,1500);"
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
    decoder_script_url: str | None = None,
) -> tuple[str, int]:
    """Strip QA/DOM-scraping attributes, inject continuous integrity guard, optional decoder & honeypots.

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

    head_or_body = soup.head if soup.head else soup.body
    insert_idx = 0

    # Pre-load continuous integrity guard (inserted at top of <head> when present)
    if inject_client_guard and head_or_body is not None:
        guard_tag = soup.new_tag("script", attrs={"data-nocopy-guard": "1"})
        guard_tag.string = _build_preload_integrity_script(safe_sid, signal_endpoint)
        head_or_body.insert(insert_idx, guard_tag)
        insert_idx += 1

    # Single-use compiled per-session polymorphic decoder runtime (never leaks plaintext key headers)
    if decoder_script_url and head_or_body is not None:
        dec_tag = soup.new_tag("script", attrs={"src": decoder_script_url, "data-nocopy-decoder": "1"})
        head_or_body.insert(insert_idx, dec_tag)

    # Inject invisible CSS-hidden honeypot link & button that humans never see/click
    trap_container = soup.new_tag(
        "div",
        attrs={
            "data-nocopy-trap": "1",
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
    request: Request | None = None,
) -> dict:
    """Flag a session and its composite client/account profile when a honeypot trap is hit."""
    safe_trap = _SAFE_SID_RE.sub("", trap_name or "")[:64] or "unknown"
    was_flagged = session.is_flagged
    session.is_flagged = True
    session.risk_score = 100
    session.spectator_tier = "shadow"
    session.flag_reason = f"honeypot_triggered:{safe_trap}"
    sync_composite_risk(
        db,
        session=session,
        request=request,
        newly_flagged=not was_flagged,
    )
    db.commit()
    db.refresh(session)

    log_trace(
        db,
        session_id=session.session_id,
        plane="A_DOM",
        action="TRAP_TRIGGERED",
        path=path,
        details={
            "trap_name": safe_trap,
            "risk_score": 100,
            "composite_key": session.composite_key[:18] if session.composite_key else "",
        },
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
