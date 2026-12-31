"""Drop-in FastAPI/Starlette middleware for protecting any Python backend.

Supports two API modes:
  - api_mode="compatible" (default): preserves standard JSON contracts on clean/watch sessions so
    existing frontends work with zero code changes, while enforcing GhostDOM, continuous RES/CDP
    guards, composite risk binding, honeypots, and 200 OK watermarked shadow decoys.
  - api_mode="polymorphic": enables per-session HMAC key renaming + session-XOR value encoding
    with ZERO X-Shield-Decode-Map header leakage, serving a single-use compiled JS decoder
    closure at {shield_prefix}/decoder.js for browser frontends.
"""

from collections.abc import Iterable
import json
from typing import Literal

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from backend.config import (
    EXPOSE_DECODE_MAP_HEADER,
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
)
from backend.database import SessionLocal, init_db
from backend.models import SessionRecord
from backend.modules.ghostdom import transform_html, trigger_honeypot
from backend.modules.polymorphic import (
    consume_and_compile_decoder_js,
    extract_openapi_keys,
    issue_decoder_nonce,
    transform_payload,
)
from backend.orchestrator import (
    derive_composite_keys,
    evaluate_request,
    get_or_create_session,
    log_trace,
    record_client_integrity_signal,
    sanitize_session_id,
)

_HOP_BY_HOP_HEADERS = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
}


def _copy_preserved_headers(source: Response, target: Response) -> None:
    """Preserve all upstream headers (including multi-value Set-Cookie) except hop-by-hop ones."""
    for key, val in source.raw_headers:
        lower = key.decode("latin-1").lower()
        if lower in _HOP_BY_HOP_HEADERS:
            continue
        target.raw_headers.append((key, val))


def _discover_openapi_keys(asgi_app) -> set[str]:
    """Walk Starlette/FastAPI ASGI wrapper chain to extract Pydantic/OpenAPI field names."""
    cursor = asgi_app
    for _ in range(8):
        if cursor is None:
            break
        openapi_fn = getattr(cursor, "openapi", None)
        if callable(openapi_fn):
            try:
                schema = openapi_fn()
                if isinstance(schema, dict):
                    return extract_openapi_keys(schema)
            except Exception:
                return set()
        cursor = getattr(cursor, "app", None)
    return set()


class NoCopyShieldMiddleware(BaseHTTPMiddleware):
    """One-line Anti-REA Shield middleware for any FastAPI/Starlette application.

    Usage:
        from backend.middleware import NoCopyShieldMiddleware
        app.add_middleware(
            NoCopyShieldMiddleware,
            api_mode="compatible",  # or "polymorphic" with compiled per-session decoder
            exclude_paths={"/health", "/docs", "/openapi.json"},
        )
    """

    def __init__(
        self,
        app,
        exclude_paths: set[str] | None = None,
        trap_prefix: str = "/__trap",
        shield_prefix: str = "/__shield",
        api_mode: Literal["compatible", "polymorphic"] = "compatible",
        schema_keys: Iterable[str] | None = None,
    ) -> None:
        super().__init__(app)
        self.exclude_paths = exclude_paths or {"/health", "/docs", "/openapi.json", "/redoc"}
        self.trap_prefix = trap_prefix.rstrip("/")
        self.shield_prefix = shield_prefix.rstrip("/")
        self.api_mode: Literal["compatible", "polymorphic"] = api_mode
        self._explicit_schema_keys: set[str] = {str(k) for k in (schema_keys or ()) if k}
        self._cached_openapi_keys: set[str] | None = None
        init_db()

    def _get_known_schema_keys(self) -> set[str]:
        if self._cached_openapi_keys is None:
            self._cached_openapi_keys = _discover_openapi_keys(self.app)
        return self._cached_openapi_keys | self._explicit_schema_keys

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path in self.exclude_paths:
            return await call_next(request)

        # Self-contained built-in endpoints (trap, continuous guard signal beacon, compiled decoder)
        if path == f"{self.shield_prefix}/signal" and request.method == "POST":
            try:
                raw_body = await request.json()
            except ValueError:
                raw_body = {}
            payload = raw_body if isinstance(raw_body, dict) else {}
            signal_type = str(payload.get("signal_type") or "client_integrity_tamper")[:64]
            sig_path = str(payload.get("path") or path)[:256]
            with SessionLocal() as db:
                clean_sid = sanitize_session_id(payload.get("session_id"))
                session = db.get(SessionRecord, clean_sid) if clean_sid else None
                if session is None:
                    session = get_or_create_session(db, request)
                decision = record_client_integrity_signal(
                    db,
                    session=session,
                    signal_type=signal_type,
                    path=sig_path,
                    request=request,
                )
                return JSONResponse(
                    content={
                        "status": "recorded",
                        "session_id": decision.session.session_id,
                        "spectator_tier": decision.tier,
                        "risk_score": decision.risk_score,
                        "mode": decision.mode,
                    },
                    headers={SESSION_HEADER_NAME: decision.session.session_id},
                )

        if path == f"{self.shield_prefix}/decoder.js" and request.method == "GET":
            nonce = request.query_params.get("n", "")
            req_sid = sanitize_session_id(request.headers.get(SESSION_HEADER_NAME)) or sanitize_session_id(
                request.cookies.get(SESSION_COOKIE_NAME)
            )
            client_key, _ = derive_composite_keys(request)
            with SessionLocal() as db:
                js_code = consume_and_compile_decoder_js(
                    db,
                    nonce=nonce,
                    request_session_id=req_sid,
                    request_composite_key=client_key,
                )
            return PlainTextResponse(
                content=js_code if js_code is not None else "/* runtime unavailable */\n",
                status_code=200,
                media_type="application/javascript",
                headers={"Cache-Control": "private, no-store", "X-Robots-Tag": "noindex, nofollow"},
            )

        # Short-lived DB scope before downstream call (never held across slow upstream awaits)
        with SessionLocal() as db:
            if path.startswith(f"{self.trap_prefix}/"):
                trap_name = path[len(self.trap_prefix) + 1 :] or "unknown"
                sid = sanitize_session_id(request.query_params.get("sid"))
                session = db.get(SessionRecord, sid) if sid else None
                if session is None:
                    session = get_or_create_session(db, request)
                decoy = trigger_honeypot(
                    db,
                    session=session,
                    trap_name=trap_name,
                    path=path,
                    request=request,
                )
                return JSONResponse(
                    content=decoy,
                    headers={SESSION_HEADER_NAME: session.session_id},
                )

            plane = "B_API" if "/api/" in path else "A_DOM"
            decision = evaluate_request(db, request, plane=plane)
            session_id = decision.session.session_id
            composite_key = decision.session.composite_key
            poly_seed = decision.session.poly_seed
            mode = decision.mode
            tier = decision.tier
            watermark_id = decision.watermark_id

        response = await call_next(request)
        if response.status_code in (204, 304):
            response.headers[SESSION_HEADER_NAME] = session_id
            return response

        content_type = (response.headers.get("content-type") or "").lower()
        if "text/html" not in content_type and "application/json" not in content_type:
            response.headers[SESSION_HEADER_NAME] = session_id
            return response

        # Buffer response body for deterministic transformation
        body_chunks = [chunk async for chunk in response.body_iterator]
        raw_bytes = b"".join(body_chunks)

        if not raw_bytes:
            empty_resp = Response(content=b"", status_code=response.status_code, media_type=content_type)
            _copy_preserved_headers(response, empty_resp)
            empty_resp.headers[SESSION_HEADER_NAME] = session_id
            return empty_resp

        with SessionLocal() as db:
            if "text/html" in content_type:
                decoder_url: str | None = None
                if self.api_mode == "polymorphic" and mode != "deception":
                    known_keys = self._get_known_schema_keys()
                    nonce = issue_decoder_nonce(
                        db,
                        session_id=session_id,
                        composite_key=composite_key,
                        known_keys=known_keys,
                        api_prefix="/",
                    )
                    decoder_url = f"{self.shield_prefix}/decoder.js?n={nonce}"

                hardened_html, stripped_count = transform_html(
                    raw_bytes.decode("utf-8", errors="replace"),
                    session_id=session_id,
                    trap_prefix=self.trap_prefix,
                    is_decoy=(mode == "deception"),
                    signal_endpoint=f"{self.shield_prefix}/signal",
                    decoder_script_url=decoder_url,
                )
                log_trace(
                    db,
                    session_id=session_id,
                    plane="A_DOM",
                    action="STRIP_TESTID",
                    path=path,
                    details={"stripped_attrs": stripped_count, "mode": mode, "via": "middleware"},
                )
                resp = HTMLResponse(content=hardened_html, status_code=response.status_code)
                _copy_preserved_headers(response, resp)
                resp.headers[SESSION_HEADER_NAME] = session_id
                resp.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, samesite="lax")
                return resp

            # JSON API response
            try:
                raw_json = json.loads(raw_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                fallback = Response(
                    content=raw_bytes,
                    status_code=response.status_code,
                    media_type="application/json",
                )
                _copy_preserved_headers(response, fallback)
                fallback.headers[SESSION_HEADER_NAME] = session_id
                return fallback

            if not isinstance(raw_json, dict):
                raw_json = {"items": raw_json}

            is_decoy = mode == "deception"
            if is_decoy:
                decoy, _ = transform_payload(
                    db,
                    session_id=session_id,
                    poly_seed=poly_seed,
                    endpoint=path,
                    payload=raw_json,
                    is_decoy=True,
                    watermark_id=watermark_id,
                )
                resp = JSONResponse(content=decoy, status_code=200)
                resp.headers[SESSION_HEADER_NAME] = session_id
                resp.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, samesite="lax")
                return resp

            # Default compatible mode: preserve exact API contract on clean/watch sessions
            if self.api_mode == "compatible":
                resp = JSONResponse(content=raw_json, status_code=response.status_code)
                _copy_preserved_headers(response, resp)
                resp.headers[SESSION_HEADER_NAME] = session_id
                resp.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, samesite="lax")
                return resp

            # Opt-in polymorphic mode: scramble keys + session-XOR values without exposing decode map header
            transformed, reverse_mapping = transform_payload(
                db,
                session_id=session_id,
                poly_seed=poly_seed,
                endpoint=path,
                payload=raw_json,
                is_decoy=False,
                watermark_id=watermark_id if tier in ("watch", "shadow") else None,
            )
            resp = JSONResponse(content=transformed, status_code=response.status_code)
            _copy_preserved_headers(response, resp)
            resp.headers[SESSION_HEADER_NAME] = session_id
            resp.headers["X-Shield-Poly"] = "1"
            resp.headers["Cache-Control"] = "private, no-store"
            if EXPOSE_DECODE_MAP_HEADER and reverse_mapping:
                resp.headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
            resp.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, samesite="lax")
            return resp
