"""Tests for Universal Reverse-Proxy Gateway & Drop-in NoCopyShieldMiddleware."""

import re

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.testclient import TestClient
import httpx
import pytest

from backend.database import SessionLocal, init_db
import backend.gateway.universal_proxy as uproxy
from backend.main import app
from backend.middleware import NoCopyShieldMiddleware
from backend.modules.polymorphic import decode_for_session

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    "Accept-Language": "en-US,en;q=0.9",
}


@pytest.fixture(autouse=True)
def _clean_state():
    init_db()
    with TestClient(app) as client:
        client.post("/api/sessions/reset")
        yield


def test_universal_proxy_protects_arbitrary_registered_target(monkeypatch):
    def fake_fetch(url: str, method: str = "GET", body: bytes | None = None) -> httpx.Response:
        if url.endswith("/api/v1/billing"):
            return httpx.Response(
                200,
                json={"plan": "pro", "secret_quota": 500},
                headers={"content-type": "application/json"},
            )
        if url.endswith("/app.js"):
            return httpx.Response(
                200,
                text='const API = "https://api.example-saas.com"; const firebaseConfig = { apiKey: "SECRET" };',
                headers={"content-type": "application/javascript"},
            )
        return httpx.Response(
            200,
            text='<html><body><div data-testid="billing-card">Pro</div></body></html>',
            headers={"content-type": "text/html"},
        )

    monkeypatch.setattr(uproxy, "_fetch_upstream", fake_fetch)

    with TestClient(app) as client:
        # Default registration stays in SPA-compatible mode (preserves JSON contracts out of the box)
        compat_headers = {**BROWSER_HEADERS, "X-Shield-Session": "uproxy-compat-1"}
        compat_reg = client.post(
            "/api/targets/register",
            headers=compat_headers,
            json={
                "frontend_url": "https://example-saas.vercel.app",
                "backend_url": "https://api.example-saas.com",
            },
        )
        assert compat_reg.status_code == 200
        assert compat_reg.json()["polymorphic"] is False
        compat_api = client.get("/proxy/target/api/v1/billing", headers=compat_headers)
        assert compat_api.status_code == 200
        assert "X-Shield-Poly" not in compat_api.headers
        assert compat_api.json() == {"plan": "pro", "secret_quota": 500}

        # Opt-in polymorphic mode scrambles keys & values without wire decode header
        headers = {**BROWSER_HEADERS, "X-Shield-Session": "uproxy-user-1"}
        reg = client.post(
            "/api/targets/register",
            headers=headers,
            json={
                "frontend_url": "https://example-saas.vercel.app",
                "backend_url": "https://api.example-saas.com",
                "polymorphic": True,
            },
        )
        assert reg.status_code == 200
        assert reg.json()["frontend_url"] == "https://example-saas.vercel.app"
        assert reg.json()["scope"] == "session"
        assert reg.json()["polymorphic"] is True

        html_resp = client.get("/proxy/target", headers=headers)
        assert html_resp.status_code == 200
        assert "data-testid" not in html_resp.text
        assert "/proxy/target/__trap/export-schema" in html_resp.text

        js_resp = client.get("/proxy/target/app.js", headers=headers)
        assert js_resp.status_code == 200
        assert "https://api.example-saas.com" not in js_resp.text
        assert "firebaseConfig" not in js_resp.text

        api_resp = client.get("/proxy/target/api/v1/billing", headers=headers)
        assert api_resp.status_code == 200
        assert "X-Shield-Decode-Map" not in api_resp.headers
        assert api_resp.headers.get("X-Shield-Poly") == "1"
        assert "secret_quota" not in api_resp.json()
        with SessionLocal() as db:
            restored = decode_for_session(db, "uproxy-user-1", "/api/v1/billing", api_resp.json())
        assert restored == {"plan": "pro", "secret_quota": 500}


def test_drop_in_middleware_compatible_mode_preserves_standard_frontend_contract():
    custom_app = FastAPI()
    custom_app.add_middleware(NoCopyShieldMiddleware)  # default api_mode="compatible"

    @custom_app.get("/page", response_class=HTMLResponse)
    def page():
        return '<html><head></head><body><button data-testid="secret-btn">Go</button></body></html>'

    @custom_app.get("/api/items")
    def items():
        return JSONResponse({"items": [{"id": 1, "name": "Internal Rule"}]})

    with TestClient(custom_app) as client:
        sid = "mw-compat-01"
        headers = {**BROWSER_HEADERS, "X-Shield-Session": sid}

        html_resp = client.get("/page", headers=headers)
        assert html_resp.status_code == 200
        assert "data-testid" not in html_resp.text
        assert "/__trap/export-schema" in html_resp.text
        assert "/__shield/signal" in html_resp.text

        # Clean JSON API contract stays 100% compatible with unmodified frontends
        api_resp = client.get("/api/items", headers=headers)
        assert api_resp.status_code == 200
        assert api_resp.json() == {"items": [{"id": 1, "name": "Internal Rule"}]}

        # Self-contained client tamper beacon (RES #__re-out) silently flips API to 200 OK shadow decoy
        sig_resp = client.post(
            "/__shield/signal",
            headers=headers,
            json={"session_id": sid, "signal_type": "res_dom_out_article", "path": "/page"},
        )
        assert sig_resp.status_code == 200
        assert sig_resp.json()["spectator_tier"] == "shadow"

        decoy_resp = client.get("/api/items", headers=headers)
        assert decoy_resp.status_code == 200
        assert decoy_resp.json()["plan"] == "enterprise_sandbox_decoy"


def test_drop_in_middleware_polymorphic_mode_uses_compiled_decoder_without_header():
    custom_app = FastAPI()
    custom_app.add_middleware(
        NoCopyShieldMiddleware,
        api_mode="polymorphic",
        schema_keys={"items", "id", "name"},
    )

    @custom_app.get("/page", response_class=HTMLResponse)
    def page():
        return '<html><head></head><body><button data-testid="secret-btn">Go</button></body></html>'

    @custom_app.get("/api/items")
    def items():
        return JSONResponse({"items": [{"id": 1, "name": "Internal Rule"}]})

    with TestClient(custom_app) as client:
        sid = "mw-poly-01"
        headers = {**BROWSER_HEADERS, "X-Shield-Session": sid}

        html_resp = client.get("/page", headers=headers)
        assert html_resp.status_code == 200
        m = re.search(r'src="(/__shield/decoder\.js\?n=[^"]+)"', html_resp.text)
        assert m is not None
        decoder_url = m.group(1)

        # Single-use compiled decoder works once and burns nonce on replay
        dec1 = client.get(decoder_url, headers=headers)
        assert dec1.status_code == 200
        assert "X-Shield-Poly" in dec1.text
        assert "Internal Rule" not in dec1.text

        dec2 = client.get(decoder_url, headers=headers)
        assert dec2.status_code == 200
        assert "runtime unavailable" in dec2.text

        api_resp = client.get("/api/items", headers=headers)
        assert api_resp.status_code == 200
        assert "X-Shield-Decode-Map" not in api_resp.headers
        assert api_resp.headers.get("X-Shield-Poly") == "1"
        assert "items" not in api_resp.json()

        with SessionLocal() as db:
            restored = decode_for_session(db, sid, "/api/items", api_resp.json())
        assert restored == {"items": [{"id": 1, "name": "Internal Rule"}]}

        # Trigger middleware honeypot -> Shadow Deception (still 200 OK, no 403)
        trap_resp = client.get(f"/__trap/export-schema?sid={sid}", headers=headers)
        assert trap_resp.status_code == 200
        decoy_resp = client.get("/api/items", headers=headers)
        assert decoy_resp.status_code == 200
        assert decoy_resp.json()["plan"] == "enterprise_sandbox_decoy"
