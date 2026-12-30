"""Drop-in FastAPI/Starlette middleware for protecting any Python backend."""

import json

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from backend.config import SESSION_COOKIE_NAME, SESSION_HEADER_NAME
from backend.database import SessionLocal, init_db
from backend.models import SessionRecord
from backend.modules.ghostdom import transform_html, trigger_honeypot
from backend.modules.polymorphic import transform_payload
from backend.orchestrator import evaluate_request, get_or_create_session, log_trace


class NoCopyShieldMiddleware(BaseHTTPMiddleware):
    """One-line Anti-REA Shield middleware for any FastAPI/Starlette application.

    Usage:
        from backend.middleware import NoCopyShieldMiddleware
        app.add_middleware(NoCopyShieldMiddleware, exclude_paths={"/health", "/docs", "/openapi.json"})
    """

    def __init__(
        self,
        app,
        exclude_paths: set[str] | None = None,
        trap_prefix: str = "/__trap",
    ) -> None:
        super().__init__(app)
        self.exclude_paths = exclude_paths or {"/health", "/docs", "/openapi.json", "/redoc"}
        self.trap_prefix = trap_prefix.rstrip("/")
        init_db()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path in self.exclude_paths:
            return await call_next(request)

        with SessionLocal() as db:
            # Handle GhostDOM honeypot trap hits automatically
            if path.startswith(f"{self.trap_prefix}/"):
                trap_name = path[len(self.trap_prefix) + 1 :] or "unknown"
                sid = request.query_params.get("sid")
                session = db.get(SessionRecord, sid) if sid else None
                if session is None:
                    session = get_or_create_session(db, request)
                decoy = trigger_honeypot(db, session=session, trap_name=trap_name, path=path)
                return JSONResponse(
                    content=decoy,
                    headers={SESSION_HEADER_NAME: session.session_id},
                )

            plane = "B_API" if "/api/" in path else "A_DOM"
            decision = evaluate_request(db, request, plane=plane)

            response = await call_next(request)
            content_type = (response.headers.get("content-type") or "").lower()

            if "text/html" not in content_type and "application/json" not in content_type:
                return response

            # Buffer response body for deterministic transformation
            body_chunks = [chunk async for chunk in response.body_iterator]
            raw_bytes = b"".join(body_chunks)
            headers = {SESSION_HEADER_NAME: decision.session.session_id}

            if "text/html" in content_type:
                hardened_html, stripped_count = transform_html(
                    raw_bytes.decode("utf-8", errors="replace"),
                    session_id=decision.session.session_id,
                    trap_prefix=self.trap_prefix,
                    is_decoy=(decision.mode == "deception"),
                )
                log_trace(
                    db,
                    session_id=decision.session.session_id,
                    plane="A_DOM",
                    action="STRIP_TESTID",
                    path=path,
                    details={"stripped_attrs": stripped_count, "mode": decision.mode, "via": "middleware"},
                )
                resp = HTMLResponse(content=hardened_html, status_code=response.status_code, headers=headers)
                resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
                return resp

            # JSON API response
            try:
                raw_json = json.loads(raw_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return Response(content=raw_bytes, status_code=response.status_code, media_type="application/json")

            if not isinstance(raw_json, dict):
                raw_json = {"items": raw_json}

            is_decoy = decision.mode == "deception"
            transformed, reverse_mapping = transform_payload(
                db,
                session_id=decision.session.session_id,
                poly_seed=decision.session.poly_seed,
                endpoint=path,
                payload=raw_json,
                is_decoy=is_decoy,
                watermark_id=decision.watermark_id if decision.tier == "watch" else None,
            )
            if not is_decoy and reverse_mapping:
                headers["X-Shield-Decode-Map"] = json.dumps(reverse_mapping)
            resp = JSONResponse(content=transformed, status_code=response.status_code, headers=headers)
            resp.set_cookie(SESSION_COOKIE_NAME, decision.session.session_id, httponly=True, samesite="lax")
            return resp
