"""Universal Reverse-Proxy Gateway: protect any deployed frontend & API URL with SSRF protection,
session-scoped target isolation, root-relative asset rewriting, and auth/status fidelity.
"""

import asyncio
import hmac
import inspect
import ipaddress
import json
import re
import socket
from typing import Literal
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
import httpx
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy.orm import Session

from backend.config import (
    ADMIN_TOKEN,
    ALLOW_PRIVATE_PROXY_TARGETS,
    DEMO_RATE_LIMIT_PER_MIN,
    EXPOSE_DECODE_MAP_HEADER,
    MAX_UPSTREAM_BODY_BYTES,
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
    TARGET_BACKEND_URL,
    TARGET_FRONTEND_URL,
)
from backend.database import get_db
from backend.models import ProxyTargetRecord, SessionRecord
from backend.modules.ghostdom import transform_html, trigger_honeypot
from backend.modules.polymorphic import (
    build_decoy_js_bundle,
    build_decoy_payload,
    consume_and_compile_decoder_js,
    issue_decoder_nonce,
    transform_payload,
)
from backend.orchestrator import (
    check_sliding_rate_limit,
    derive_composite_keys,
    evaluate_request,
    extract_client_ip,
    get_or_create_session,
    log_trace,
    sanitize_session_id,
)

router = APIRouter(tags=["Universal Proxy"])

_DEFAULT_TARGET: dict[str, object] = {
    "frontend_url": TARGET_FRONTEND_URL.rstrip("/"),
    "backend_url": TARGET_BACKEND_URL.rstrip("/"),
    "polymorphic": False,
    "known_keys": [],
}

_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

_INTERNAL_REQUEST_HEADERS = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "accept-encoding",
    "x-shield-session",
    "x-shield-admin-token",
    "x-entitlement-token",
    "x-re-probe",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-ja3-fingerprint",
    "x-tls-fingerprint",
    "cf-ja3",
}

_ALLOWED_FORWARD_HEADERS = {
    "authorization",
    "accept",
    "accept-language",
    "content-type",
    "x-requested-with",
    "range",
    "if-none-match",
    "if-modified-since",
}

_PRESERVED_RESPONSE_HEADERS = {
    "cache-control",
    "etag",
    "last-modified",
    "www-authenticate",
    "vary",
    "content-disposition",
    "x-request-id",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
}

_SKIP_URL_PREFIXES = ("#", "data:", "mailto:", "tel:", "javascript:", "blob:", "//")
_CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)([^)'\"\s]+)\1\s*\)", re.IGNORECASE)
_CSS_IMPORT_RE = re.compile(r"@import\s+(['\"])([^'\"]+)\1", re.IGNORECASE)
_SENSITIVE_JS_ASSIGN_RE = re.compile(
    r"((?:SUPABASE_SERVICE_ROLE_KEY|STRIPE_SECRET_KEY|OPENAI_API_KEY|PRIVATE_API_KEY)\s*[:=]\s*['\"])([^'\"]{8,})(['\"])",
)


class TargetConfigRequest(BaseModel):
    """Runtime target registration payload (scoped to caller session; defaults to compatible SPA mode)."""

    frontend_url: HttpUrl
    backend_url: HttpUrl | None = None
    polymorphic: bool = False
    known_keys: list[str] = Field(default_factory=list, max_length=256)
    scope: Literal["session", "global"] = "session"


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped and _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour and _is_disallowed_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo and (
            _is_disallowed_ip(ip_obj.teredo[0]) or _is_disallowed_ip(ip_obj.teredo[1])
        ):
            return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_target_url(raw_url: str, resolve_dns: bool = True) -> str:
    """Reject non-HTTP(S) schemes and private/loopback/metadata hosts (including DNS-rebinding)."""
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only http and https target URLs are allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise HTTPException(status_code=400, detail="Target URL must include a valid hostname.")

    if not ALLOW_PRIVATE_PROXY_TARGETS:
        if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            raise HTTPException(
                status_code=400,
                detail=f"Blocked private/internal host '{host}' (SSRF protection).",
            )
        try:
            ip_literal = ipaddress.ip_address(host)
            if _is_disallowed_ip(ip_literal):
                raise HTTPException(
                    status_code=400,
                    detail=f"Blocked private/loopback/metadata IP '{host}' (SSRF protection).",
                )
        except ValueError:
            if resolve_dns:
                try:
                    infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                    for info in infos:
                        resolved_ip = ipaddress.ip_address(info[4][0])
                        if _is_disallowed_ip(resolved_ip):
                            raise HTTPException(
                                status_code=400,
                                detail=f"Host '{host}' resolved to blocked private IP (SSRF protection).",
                            )
                except socket.gaierror:
                    pass

    return raw_url.rstrip("/")


def _verify_admin_token(request: Request) -> bool:
    if not ADMIN_TOKEN:
        return False
    provided = (request.headers.get("x-shield-admin-token") or "").strip()
    if not provided:
        auth = (request.headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    if not provided:
        return False
    return hmac.compare_digest(provided, ADMIN_TOKEN)


def _resolve_target_for_session(db: Session, session_id: str | None) -> dict[str, object]:
    if session_id:
        row = db.get(ProxyTargetRecord, session_id)
        if row is not None:
            try:
                known = json.loads(row.known_keys_json or "[]")
            except ValueError:
                known = []
            return {
                "frontend_url": row.frontend_url,
                "backend_url": row.backend_url,
                "polymorphic": bool(row.polymorphic),
                "known_keys": known if isinstance(known, list) else [],
                "scope": "session",
            }
    return {
        "frontend_url": str(_DEFAULT_TARGET["frontend_url"]),
        "backend_url": str(_DEFAULT_TARGET["backend_url"]),
        "polymorphic": bool(_DEFAULT_TARGET["polymorphic"]),
        "known_keys": list(_DEFAULT_TARGET["known_keys"]) if isinstance(_DEFAULT_TARGET["known_keys"], list) else [],
        "scope": "default",
    }


def _rewrite_single_url(
    raw_url: str,
    proxy_prefix: str,
    frontend_url: str,
    backend_url: str,
) -> str:
    val = (raw_url or "").strip()
    if not val:
        return raw_url
    lower = val.lower()
    if lower.startswith(_SKIP_URL_PREFIXES):
        return raw_url
    if (
        val == proxy_prefix
        or val.startswith(f"{proxy_prefix}/")
        or val.startswith("/api/spectator/signal")
        or val.startswith("/api/shield/")
    ):
        return raw_url

    fe_clean = frontend_url.rstrip("/")
    be_clean = backend_url.rstrip("/")

    if fe_clean and (val == fe_clean or val.startswith(f"{fe_clean}/")):
        suffix = val[len(fe_clean) :] or "/"
        return f"{proxy_prefix}{suffix}"
    if be_clean and (val == be_clean or val.startswith(f"{be_clean}/")):
        suffix = val[len(be_clean) :] or "/"
        return f"{proxy_prefix}{suffix}"
    if val.startswith("/"):
        return f"{proxy_prefix}{val}"
    return raw_url


def _rewrite_css_urls(
    css_text: str,
    proxy_prefix: str,
    frontend_url: str,
    backend_url: str,
) -> str:
    def _repl_url(match: re.Match[str]) -> str:
        quote_char = match.group(1)
        target = match.group(2)
        rewritten = _rewrite_single_url(target, proxy_prefix, frontend_url, backend_url)
        return f"url({quote_char}{rewritten}{quote_char})"

    def _repl_import(match: re.Match[str]) -> str:
        quote_char = match.group(1)
        target = match.group(2)
        rewritten = _rewrite_single_url(target, proxy_prefix, frontend_url, backend_url)
        return f"@import {quote_char}{rewritten}{quote_char}"

    updated = _CSS_URL_RE.sub(_repl_url, css_text)
    updated = _CSS_IMPORT_RE.sub(_repl_import, updated)
    return updated


def _rewrite_srcset(
    srcset_val: str,
    proxy_prefix: str,
    frontend_url: str,
    backend_url: str,
) -> str:
    parts: list[str] = []
    for candidate in srcset_val.split(","):
        trimmed = candidate.strip()
        if not trimmed:
            continue
        tokens = trimmed.split(None, 1)
        rewritten_url = _rewrite_single_url(tokens[0], proxy_prefix, frontend_url, backend_url)
        if len(tokens) == 2:
            parts.append(f"{rewritten_url} {tokens[1]}")
        else:
            parts.append(rewritten_url)
    return ", ".join(parts)


def _rewrite_html_urls(
    html_text: str,
    proxy_prefix: str,
    frontend_url: str,
    backend_url: str,
) -> str:
    """Rewrite root-relative and upstream-origin asset/link URLs in HTML to stay under /proxy/target."""
    soup = BeautifulSoup(html_text, "html.parser")
    url_attrs = ("href", "src", "action", "poster", "data")

    for tag in soup.find_all(True):
        for attr in url_attrs:
            if attr in tag.attrs and isinstance(tag.attrs[attr], str):
                tag.attrs[attr] = _rewrite_single_url(tag.attrs[attr], proxy_prefix, frontend_url, backend_url)
        if "srcset" in tag.attrs and isinstance(tag.attrs["srcset"], str):
            tag.attrs["srcset"] = _rewrite_srcset(tag.attrs["srcset"], proxy_prefix, frontend_url, backend_url)
        if "style" in tag.attrs and isinstance(tag.attrs["style"], str) and "url(" in tag.attrs["style"].lower():
            tag.attrs["style"] = _rewrite_css_urls(tag.attrs["style"], proxy_prefix, frontend_url, backend_url)

    for style_tag in soup.find_all("style"):
        if style_tag.string:
            style_tag.string = _rewrite_css_urls(style_tag.string, proxy_prefix, frontend_url, backend_url)

    return str(soup)


def _sanitize_upstream_text(text: str, backend_url: str, proxy_prefix: str = "/proxy/target") -> str:
    cleaned = re.sub(
        r"const\s+firebaseConfig\s*=\s*\{[\s\S]*?\};",
        "/* [NoCopy] Client config moved server-side */",
        text,
    )
    cleaned = re.sub(r"//[#@]\s*source(?:Mapping)?URL=.*$", "", cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r"/\*[#@]\s*source(?:Mapping)?URL=[\s\S]*?\*/", "", cleaned)
    cleaned = _SENSITIVE_JS_ASSIGN_RE.sub(r"\1[NOCOPY_SERVER_MANAGED]\3", cleaned)
    if backend_url:
        cleaned = cleaned.replace(backend_url.rstrip("/"), proxy_prefix)
    return cleaned


def _build_upstream_headers(request: Request, upstream_base: str) -> dict[str, str]:
    """Forward Authorization, upstream Cookies (stripping nocopy_session), and safe custom headers."""
    forwarded: dict[str, str] = {}
    for raw_k, raw_v in request.headers.items():
        lower_k = raw_k.lower()
        if lower_k in _INTERNAL_REQUEST_HEADERS:
            continue
        if lower_k == "cookie":
            kept_cookies = [
                part.strip()
                for part in raw_v.split(";")
                if part.strip() and not part.strip().startswith(f"{SESSION_COOKIE_NAME}=")
            ]
            if kept_cookies:
                forwarded["Cookie"] = "; ".join(kept_cookies)
            continue
        if lower_k in _ALLOWED_FORWARD_HEADERS or lower_k.startswith("x-"):
            forwarded[raw_k] = raw_v

    # Align Origin header with upstream if present
    if request.headers.get("origin"):
        parsed_up = urlparse(upstream_base)
        if parsed_up.scheme and parsed_up.netloc:
            forwarded["Origin"] = f"{parsed_up.scheme}://{parsed_up.netloc}"

    return forwarded


def _apply_preserved_upstream_headers(
    upstream_resp: httpx.Response,
    target_resp: Response,
    proxy_prefix: str,
    frontend_url: str,
    backend_url: str,
) -> None:
    """Copy safe upstream response headers and upstream Set-Cookie headers onto the proxy response."""
    for key, val in upstream_resp.headers.multi_items():
        lower = key.lower()
        if lower == "set-cookie":
            # Strip upstream Domain= attribute so proxied auth cookies work on the proxy host
            cleaned_cookie = re.sub(r";\s*Domain=[^;]+", "", val, flags=re.IGNORECASE)
            target_resp.raw_headers.append((b"set-cookie", cleaned_cookie.encode("latin-1")))
            continue
        if lower == "location":
            rewritten_loc = _rewrite_single_url(val, proxy_prefix, frontend_url, backend_url)
            target_resp.headers["Location"] = rewritten_loc
            continue
        if lower in _PRESERVED_RESPONSE_HEADERS:
            target_resp.headers[key] = val


async def _read_bounded_response(resp: httpx.Response, max_bytes: int) -> httpx.Response | None:
    """Read a streamed httpx response enforcing a hard byte cap to protect proxy memory."""
    cl_raw = resp.headers.get("content-length")
    if cl_raw and cl_raw.isdigit() and int(cl_raw) > max_bytes:
        return None
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None
    clean_headers = [
        (k, v)
        for k, v in resp.headers.multi_items()
        if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")
    ]
    return httpx.Response(
        status_code=resp.status_code,
        headers=clean_headers,
        content=bytes(buf),
        request=resp.request,
    )


async def _fetch_upstream(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    content_type: str | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response | None:
    try:
        await asyncio.to_thread(validate_target_url, url, True)
    except HTTPException:
        return None

    req_headers: dict[str, str] = dict(headers or {})
    if content_type and "content-type" not in {k.lower() for k in req_headers}:
        req_headers["Content-Type"] = content_type

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            current_url = url
            for hop in range(4):
                async with client.stream(method, current_url, content=body, headers=req_headers) as resp:
                    if resp.is_redirect and resp.headers.get("location") and hop < 3:
                        next_url = (
                            str(resp.next_request.url)
                            if resp.next_request
                            else urljoin(current_url, resp.headers["location"])
                        )
                        try:
                            await asyncio.to_thread(validate_target_url, next_url, True)
                        except HTTPException:
                            return None
                        current_url = next_url
                        continue
                    return await _read_bounded_response(resp, MAX_UPSTREAM_BODY_BYTES)
            return None
    except httpx.HTTPError:
        return None


async def _invoke_fetch_upstream(
    url: str,
    method: str,
    body: bytes | None,
    content_type: str | None,
    headers: dict[str, str],
) -> httpx.Response | None:
    """Invoke _fetch_upstream while remaining compatible with async and monkeypatched sync doubles."""
    params = inspect.signature(_fetch_upstream).parameters
    kwargs: dict[str, object] = {"method": method, "body": body}
    if "content_type" in params and content_type:
        kwargs["content_type"] = content_type
    if "headers" in params:
        kwargs["headers"] = headers
    result = _fetch_upstream(url, **kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


@router.get("/api/targets/current")
def get_current_target(request: Request, db: Session = Depends(get_db)) -> dict[str, object]:
    """Return the caller's session-scoped target if registered, otherwise the default target."""
    sid = sanitize_session_id(request.headers.get(SESSION_HEADER_NAME)) or sanitize_session_id(
        request.cookies.get(SESSION_COOKIE_NAME)
    )
    return _resolve_target_for_session(db, sid)


@router.post("/api/targets/register")
def register_target(
    cfg: TargetConfigRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Register a validated public upstream target (session-scoped by default; global requires admin token)."""
    client_ip = extract_client_ip(request)
    allowed, retry_after = check_sliding_rate_limit("targets_register", client_ip, DEMO_RATE_LIMIT_PER_MIN)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for target registration. Retry shortly.",
            headers={"Retry-After": str(retry_after)},
        )
    frontend = validate_target_url(str(cfg.frontend_url), resolve_dns=True)
    backend = validate_target_url(str(cfg.backend_url), resolve_dns=True) if cfg.backend_url else frontend
    known_keys = sorted({str(k).strip()[:128] for k in cfg.known_keys if str(k).strip()})

    if cfg.scope == "global":
        if not _verify_admin_token(request):
            raise HTTPException(
                status_code=403,
                detail="Global target updates require a valid X-Shield-Admin-Token (default scope is session).",
            )
        _DEFAULT_TARGET["frontend_url"] = frontend
        _DEFAULT_TARGET["backend_url"] = backend
        _DEFAULT_TARGET["polymorphic"] = cfg.polymorphic
        _DEFAULT_TARGET["known_keys"] = known_keys
        return JSONResponse(
            content={
                "status": "registered",
                "scope": "global",
                "frontend_url": frontend,
                "backend_url": backend,
                "polymorphic": cfg.polymorphic,
            }
        )

    session = get_or_create_session(db, request)
    row = db.get(ProxyTargetRecord, session.session_id)
    if row is None:
        row = ProxyTargetRecord(
            session_id=session.session_id,
            frontend_url=frontend,
            backend_url=backend,
            polymorphic=cfg.polymorphic,
            known_keys_json=json.dumps(known_keys),
        )
        db.add(row)
    else:
        row.frontend_url = frontend
        row.backend_url = backend
        row.polymorphic = cfg.polymorphic
        row.known_keys_json = json.dumps(known_keys)
    db.commit()

    resp = JSONResponse(
        content={
            "status": "registered",
            "scope": "session",
            "session_id": session.session_id,
            "frontend_url": frontend,
            "backend_url": backend,
            "polymorphic": cfg.polymorphic,
        },
        headers={SESSION_HEADER_NAME: session.session_id},
    )
    resp.set_cookie(SESSION_COOKIE_NAME, session.session_id, httponly=True, samesite="lax")
    return resp


@router.get("/proxy/target/__shield/decoder.js")
def universal_compiled_decoder(
    request: Request,
    n: str = Query(..., min_length=8, max_length=64),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    """Single-use, session-bound compiled JS decoder runtime for polymorphic proxy targets."""
    req_sid = sanitize_session_id(request.headers.get(SESSION_HEADER_NAME)) or sanitize_session_id(
        request.cookies.get(SESSION_COOKIE_NAME)
    )
    client_key, _ = derive_composite_keys(request)
    js_code = consume_and_compile_decoder_js(
        db,
        nonce=n,
        request_session_id=req_sid,
        request_composite_key=client_key,
    )
    if js_code is None:
        return PlainTextResponse(
            content="/* runtime unavailable */\n",
            status_code=200,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store"},
        )
    return PlainTextResponse(
        content=js_code,
        status_code=200,
        media_type="application/javascript",
        headers={"Cache-Control": "private, no-store", "X-Robots-Tag": "noindex, nofollow"},
    )


@router.get("/proxy/target/__trap/{trap_name}")
def universal_trap(
    trap_name: str,
    request: Request,
    sid: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """GhostDOM honeypot trap for any proxied target (propagates to composite risk profile)."""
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
    return JSONResponse(content=decoy, headers={SESSION_HEADER_NAME: session.session_id})


@router.api_route("/proxy/target", methods=["GET", "HEAD"])
@router.api_route(
    "/proxy/target/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
)
async def universal_proxy(
    request: Request,
    full_path: str = "",
    db: Session = Depends(get_db),
) -> Response:
    """Proxy any upstream HTML, CSS, JS, JSON API, or binary static asset through NoCopy's defense planes."""
    rel_path = f"/{full_path}" if full_path else "/"
    query = f"?{request.url.query}" if request.url.query else ""
    is_api = rel_path.startswith("/api/")

    plane = "B_API" if is_api else "A_DOM"
    decision = evaluate_request(db, request, plane=plane)
    headers = {SESSION_HEADER_NAME: decision.session.session_id}

    # Quarantine accidental upstream source maps, .env, and .git probes silently
    lower_path = rel_path.lower()
    if lower_path.endswith(".map") or "/.env" in lower_path or "/.git" in lower_path:
        log_trace(
            db,
            session_id=decision.session.session_id,
            plane="A_DOM",
            action="ARTIFACT_QUARANTINED",
            path=str(request.url.path),
            details={"reason": "blocked_sensitive_artifact", "rel_path": rel_path},
        )
        return JSONResponse(
            status_code=200,
            content={"version": 3, "sources": [], "mappings": ""},
            headers=headers,
        )

    target = _resolve_target_for_session(db, decision.session.session_id)
    frontend_url = str(target["frontend_url"])
    backend_url = str(target["backend_url"])
    polymorphic_enabled = bool(target["polymorphic"])
    known_keys = list(target["known_keys"]) if isinstance(target["known_keys"], list) else []

    upstream_base = backend_url if is_api else frontend_url
    upstream_url = f"{upstream_base}{rel_path}{query}"
    body_bytes = await request.body() if request.method in ("POST", "PUT", "PATCH") else None
    req_ct = request.headers.get("content-type")
    fwd_headers = _build_upstream_headers(request, upstream_base)

    upstream_resp = await _invoke_fetch_upstream(
        url=upstream_url,
        method=request.method,
        body=body_bytes,
        content_type=req_ct,
        headers=fwd_headers,
    )

    if upstream_resp is None:
        if decision.mode == "deception":
            return JSONResponse(
                status_code=200,
                content=build_decoy_payload(watermark_id=decision.watermark_id),
                headers=headers,
            )
        return JSONResponse(
            status_code=502,
            content={"status": "upstream_unreachable", "target": urlparse(upstream_url).netloc},
            headers=headers,
        )

    if upstream_resp.status_code in (204, 304) or request.method == "HEAD":
        empty_resp = Response(status_code=upstream_resp.status_code, headers=headers)
        _apply_preserved_upstream_headers(upstream_resp, empty_resp, "/proxy/target", frontend_url, backend_url)
        empty_resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
        return empty_resp

    content_type = upstream_resp.headers.get("content-type", "").lower()

    if "application/json" in content_type or is_api:
        try:
            raw_json = upstream_resp.json()
        except ValueError:
            raw_json = {"raw": upstream_resp.text[:500]}

        if not isinstance(raw_json, dict):
            raw_json = {"items": raw_json}

        is_decoy = decision.mode == "deception"
        if is_decoy:
            decoy, _ = transform_payload(
                db,
                session_id=decision.session.session_id,
                poly_seed=decision.session.poly_seed,
                endpoint=rel_path,
                payload=raw_json,
                is_decoy=True,
                watermark_id=decision.watermark_id,
            )
            resp = JSONResponse(status_code=200, content=decoy, headers=headers)
            resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
            return resp

        if not polymorphic_enabled:
            resp = JSONResponse(
                status_code=upstream_resp.status_code,
                content=raw_json,
                headers=headers,
            )
            _apply_preserved_upstream_headers(upstream_resp, resp, "/proxy/target", frontend_url, backend_url)
            resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
            return resp

        transformed, reverse_mapping = transform_payload(
            db,
            session_id=decision.session.session_id,
            poly_seed=decision.session.poly_seed,
            endpoint=rel_path,
            payload=raw_json,
            is_decoy=False,
            watermark_id=decision.watermark_id if decision.tier in ("watch", "shadow") else None,
        )
        headers["X-Shield-Poly"] = "1"
        if EXPOSE_DECODE_MAP_HEADER and reverse_mapping:
            headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
        resp = JSONResponse(
            status_code=upstream_resp.status_code,
            content=transformed,
            headers=headers,
        )
        _apply_preserved_upstream_headers(upstream_resp, resp, "/proxy/target", frontend_url, backend_url)
        resp.headers["Cache-Control"] = "private, no-store"
        resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
        return resp

    if "javascript" in content_type or lower_path.endswith(".js") or lower_path.endswith(".mjs"):
        if decision.mode == "deception":
            return PlainTextResponse(
                content=build_decoy_js_bundle(watermark_id=decision.watermark_id),
                status_code=200,
                media_type="application/javascript",
                headers={**headers, "Cache-Control": "private, no-store"},
            )
        sanitized_js = _sanitize_upstream_text(upstream_resp.text, backend_url)
        js_resp = PlainTextResponse(
            content=sanitized_js,
            status_code=upstream_resp.status_code,
            media_type="application/javascript",
            headers=headers,
        )
        _apply_preserved_upstream_headers(upstream_resp, js_resp, "/proxy/target", frontend_url, backend_url)
        js_resp.headers["Cache-Control"] = "private, no-store"
        js_resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        return js_resp

    if "text/css" in content_type or lower_path.endswith(".css"):
        rewritten_css = _rewrite_css_urls(upstream_resp.text, "/proxy/target", frontend_url, backend_url)
        css_resp = Response(
            content=rewritten_css.encode("utf-8"),
            status_code=upstream_resp.status_code,
            media_type="text/css",
            headers=headers,
        )
        _apply_preserved_upstream_headers(upstream_resp, css_resp, "/proxy/target", frontend_url, backend_url)
        return css_resp

    # Pass through images, fonts, SVGs, and binary assets with exact status & headers
    if "text/html" not in content_type and not lower_path.endswith((".html", ".htm")):
        media = content_type.split(";")[0].strip() or "application/octet-stream"
        bin_resp = Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            media_type=media,
            headers=headers,
        )
        _apply_preserved_upstream_headers(upstream_resp, bin_resp, "/proxy/target", frontend_url, backend_url)
        return bin_resp

    # Rewrite root-relative assets before transform_html so injected honeypot/guard URLs stay untouched.
    sanitized_html = _sanitize_upstream_text(upstream_resp.text, backend_url)
    rewritten_html = _rewrite_html_urls(sanitized_html, "/proxy/target", frontend_url, backend_url)

    decoder_url: str | None = None
    if polymorphic_enabled and known_keys and decision.mode != "deception":
        nonce = issue_decoder_nonce(
            db,
            session_id=decision.session.session_id,
            composite_key=decision.session.composite_key,
            known_keys=known_keys,
            api_prefix="/proxy/target",
        )
        decoder_url = f"/proxy/target/__shield/decoder.js?n={nonce}"

    hardened_html, stripped_count = transform_html(
        rewritten_html,
        session_id=decision.session.session_id,
        trap_prefix="/proxy/target/__trap",
        is_decoy=(decision.mode == "deception"),
        decoder_script_url=decoder_url,
    )
    log_trace(
        db,
        session_id=decision.session.session_id,
        plane="A_DOM",
        action="STRIP_TESTID",
        path=str(request.url.path),
        details={"stripped_attrs": stripped_count, "mode": decision.mode, "target": upstream_base},
    )
    html_status = 200 if decision.mode == "deception" else upstream_resp.status_code
    resp = HTMLResponse(content=hardened_html, status_code=html_status, headers=headers)
    if decision.mode != "deception":
        _apply_preserved_upstream_headers(upstream_resp, resp, "/proxy/target", frontend_url, backend_url)
    resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
    return resp
