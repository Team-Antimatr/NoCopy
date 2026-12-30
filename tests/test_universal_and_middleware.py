"""Tests for Universal Reverse-Proxy Gateway & Drop-in NoCopyShieldMiddleware."""

import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.testclient import TestClient
import httpx
import pytest

from backend.database import init_db
import backend.gateway.universal_proxy as uproxy
from backend.main import app
from backend.middleware import NoCopyShieldMiddleware
from backend.modules.polymorphic import decode_payload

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
        reg = client.post(
            "/api/targets/register",
            json={
                "frontend_url": "https://example-saas.vercel.app",
                "backend_url": "https://api.example-saas.com",
            },
        )
        assert reg.status_code == 200
        assert reg.json()["frontend_url"] == "https://example-saas.vercel.app"

        headers = {**BROWSER_HEADERS, "X-Shield-Session": "uproxy-user-1"}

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
        assert "secret_quota" not in api_resp.json()
        mapping = json.loads(api_resp.headers["X-Shield-Decode-Map"])
        assert decode_payload(api_resp.json(), mapping) == {"plan": "pro", "secret_quota": 500}


def test_drop_in_middleware_protects_standalone_fastapi_app():
    custom_app = FastAPI()
    custom_app.add_middleware(NoCopyShieldMiddleware)

    @custom_app.get("/page", response_class=HTMLResponse)
    def page():
        return '<html><body><button data-testid="secret-btn">Go</button></body></html>'

    @custom_app.get("/api/items")
    def items():
        return JSONResponse({"items": [{"id": 1, "name": "Internal Rule"}]})

    with TestClient(custom_app) as client:
        sid = "mw-client-01"
        headers = {**BROWSER_HEADERS, "X-Shield-Session": sid}

        html_resp = client.get("/page", headers=headers)
        assert html_resp.status_code == 200
        assert "data-testid" not in html_resp.text
        assert "/__trap/export-schema" in html_resp.text

        api_resp = client.get("/api/items", headers=headers)
        assert api_resp.status_code == 200
        assert "items" not in api_resp.json()
        mapping = json.loads(api_resp.headers["X-Shield-Decode-Map"])
        assert decode_payload(api_resp.json(), mapping) == {"items": [{"id": 1, "name": "Internal Rule"}]}

        # Trigger middleware honeypot -> Shadow Deception (still 200 OK, no 403)
        trap_resp = client.get(f"/__trap/export-schema?sid={sid}", headers=headers)
        assert trap_resp.status_code == 200
        decoy_resp = client.get("/api/items", headers=headers)
        assert decoy_resp.status_code == 200
        assert decoy_resp.json()["plan"] == "enterprise_sandbox_decoy"
