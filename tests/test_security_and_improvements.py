"""Security hardening, regression, and Phase 2+ interactive API verification suite."""

import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.testclient import TestClient
import httpx
import pytest

from backend.database import init_db
import backend.gateway.universal_proxy as uproxy
from backend.main import app
from backend.middleware import NoCopyShieldMiddleware
from backend.modules.ghostdom import transform_html
from backend.modules.polymorphic import decode_payload
import backend.orchestrator as orch

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Site": "same-origin",
}


@pytest.fixture(autouse=True)
def _clean_state():
    init_db()
    with TestClient(app) as client:
        client.post("/api/sessions/reset")
        yield


def test_ghostdom_blocks_reflected_xss_and_strips_res_attributes():
    malicious_sid = "abc');alert(document.domain);//"
    raw_html = (
        '<html><head><title>App</title></head><body>'
        '<button data-testid="buy" data-pendo-id="p1" data-sentry-component="BuyBtn" '
        'aria-label="Purchase Pro" role="button">Buy</button>'
        "</body></html>"
    )
    hardened, stripped = transform_html(raw_html, session_id=malicious_sid, trap_prefix="/proxy/target/__trap")
    assert stripped == 3
    assert "data-testid" not in hardened
    assert "data-pendo-id" not in hardened
    assert "data-sentry-component" not in hardened
    # WCAG accessibility attributes must remain intact
    assert 'aria-label="Purchase Pro"' in hardened
    assert 'role="button"' in hardened
    # XSS payload must be completely stripped from sid
    assert "alert(document.domain)" not in hardened
    # Pre-load native binding integrity guard must be injected
    assert 'data-nocopy-guard="1"' in hardened


def test_universal_proxy_blocks_ssrf_targets():
    with TestClient(app) as client:
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://10.0.0.5/admin",
            "http://192.168.1.1/",
        ):
            resp = client.post("/api/targets/register", json={"frontend_url": bad_url})
            assert resp.status_code == 400, f"Expected SSRF block for {bad_url}"
            assert "SSRF" in resp.json()["detail"]


def test_universal_proxy_preserves_css_binary_assets_and_quarantines_sourcemaps(monkeypatch):
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfakebinary"

    def fake_fetch(url: str, method: str = "GET", body: bytes | None = None, content_type: str | None = None):
        if url.endswith("/styles.css"):
            return httpx.Response(200, content=b"body{color:#fff;}", headers={"content-type": "text/css"})
        if url.endswith("/logo.png"):
            return httpx.Response(200, content=png_bytes, headers={"content-type": "image/png"})
        return httpx.Response(200, text="<html><body>ok</body></html>", headers={"content-type": "text/html"})

    monkeypatch.setattr(uproxy, "_fetch_upstream", fake_fetch)

    with TestClient(app) as client:
        client.post("/api/targets/register", json={"frontend_url": "https://safe-demo-saas.example"})

        css_resp = client.get("/proxy/target/styles.css", headers=BROWSER_HEADERS)
        assert css_resp.status_code == 200
        assert css_resp.headers["content-type"].startswith("text/css")
        assert css_resp.content == b"body{color:#fff;}"

        img_resp = client.get("/proxy/target/logo.png", headers=BROWSER_HEADERS)
        assert img_resp.status_code == 200
        assert img_resp.headers["content-type"].startswith("image/png")
        assert img_resp.content == png_bytes

        # Source map probe must be quarantined silently
        map_resp = client.get(
            "/proxy/target/bundle.js.map",
            headers={**BROWSER_HEADERS, "X-Shield-Session": "map-prober-1"},
        )
        assert map_resp.status_code == 200
        assert map_resp.json()["sources"] == []
        logs = client.get("/api/logs?session_id=map-prober-1").json()
        assert any(row["action"] == "ARTIFACT_QUARANTINED" for row in logs)


def test_middleware_preserves_upstream_headers_cookies_and_204():
    custom_app = FastAPI()
    custom_app.add_middleware(NoCopyShieldMiddleware)

    @custom_app.get("/api/profile")
    def profile():
        resp = JSONResponse({"user": "alice", "nested": [[{"role": "admin"}]]})
        resp.headers["X-Upstream-Trace"] = "trace-999"
        resp.set_cookie("app_auth", "token-xyz", httponly=True)
        return resp

    @custom_app.get("/api/empty")
    def empty():
        return Response(status_code=204)

    with TestClient(custom_app) as client:
        r = client.get("/api/profile", headers={**BROWSER_HEADERS, "X-Shield-Session": "mw-preserve-1"})
        assert r.status_code == 200
        assert r.headers.get("X-Upstream-Trace") == "trace-999"
        assert "app_auth=token-xyz" in "; ".join(r.headers.get_list("set-cookie"))
        # Verify nested list-of-lists polymorphic decoding works cleanly
        mapping = json.loads(r.headers["X-Shield-Decode-Map"])
        assert decode_payload(r.json(), mapping) == {"user": "alice", "nested": [[{"role": "admin"}]]}
        # Verify obfuscated keys do NOT leak plaintext 2-char suffix
        for obf_key in mapping:
            assert len(obf_key.split("_")) == 2

        r_empty = client.get("/api/empty", headers={**BROWSER_HEADERS, "X-Shield-Session": "mw-preserve-1"})
        assert r_empty.status_code == 204


def test_visual_attack_endpoint_runs_in_process_without_wiping_other_sessions():
    with TestClient(app) as client:
        # Seed an unrelated session first
        client.get("/protected/app", headers={**BROWSER_HEADERS, "X-Shield-Session": "existing-user-keep"})

        resp = client.post("/api/demo/attack?target=fixture")
        assert resp.status_code == 200
        data = resp.json()
        assert data["session_id"].startswith("visual-rea-fixture-")
        assert len(data["unprotected"]) == 3
        assert len(data["protected"]) == 3
        assert data["protected"][0]["evidence"]["preload_guard"] is True
        assert data["protected"][0]["evidence"]["trap_triggered"] is True
        assert data["protected"][2]["evidence"]["plan"] == "enterprise_sandbox_decoy"

        # Existing session must still be present (no global DB wipe)
        sessions = {s["session_id"] for s in client.get("/api/sessions").json()}
        assert "existing-user-keep" in sessions
        assert data["session_id"] in sessions


def test_polymorphic_compare_endpoint_and_res_tamper_signal_and_watermark_attribution():
    with TestClient(app) as client:
        comp = client.get("/api/demo/polymorphic-compare")
        assert comp.status_code == 200
        comp_data = comp.json()
        assert comp_data["keys_disjoint"] is True
        assert comp_data["decoded_session_a"]["app"] == "Snipy Pro"

        # Simulate alextnetto/res window.__re monkey-patching detected by pre-load client guard
        sid = "res-agent-session-42"
        sig = client.post(
            "/api/spectator/signal",
            json={"session_id": sid, "signal_type": "res_window_re_detected", "path": "/protected/app"},
        )
        assert sig.status_code == 200
        sig_data = sig.json()
        assert sig_data["spectator_tier"] == "shadow"
        assert sig_data["mode"] == "deception"
        wm_id = sig_data["watermark_id"]
        assert wm_id.startswith("wm_")

        # Next API call silently returns watermarked 200 OK decoy payload
        api_resp = client.get("/protected/api/snippets", headers={**BROWSER_HEADERS, "X-Shield-Session": sid})
        assert api_resp.status_code == 200
        decoy_body = api_resp.json()
        assert decoy_body["plan"] == "enterprise_sandbox_decoy"
        assert decoy_body["_trace_wm"] == wm_id

        # Verify Trap-Street forensic attribution recovers the exact source session
        verify = client.post("/api/watermark/verify", json={"payload": json.dumps(decoy_body)})
        assert verify.status_code == 200
        v_data = verify.json()
        assert v_data["matched"] is True
        assert any(item["session_id"] == sid for item in v_data["attributed_sessions"])


def test_strict_entitlement_tokens_prevent_query_param_paywall_bypass(monkeypatch):
    monkeypatch.setattr(orch, "STRICT_ENTITLEMENTS", True)
    sid = "strict-sdui-user"

    with TestClient(app) as client:
        # Forged ?plan=pro must be denied in strict mode
        bypass_resp = client.get(
            "/protected/api/sdui?plan=pro",
            headers={**BROWSER_HEADERS, "X-Shield-Session": sid},
        )
        assert bypass_resp.status_code == 200
        assert bypass_resp.json()["tier"] == "free"
        assert bypass_resp.json()["features"] == {}

        # Valid HMAC-signed entitlement token unlocks Pro strictly server-side
        valid_token = orch.sign_entitlement_token(sid, "pro")
        pro_resp = client.get(
            "/protected/api/sdui",
            headers={
                **BROWSER_HEADERS,
                "X-Shield-Session": sid,
                "X-Entitlement-Token": valid_token,
            },
        )
        assert pro_resp.status_code == 200
        assert pro_resp.json()["tier"] == "pro"
        assert pro_resp.json()["features"]["ai_refactor"] is True


def test_zero_build_frontend_assets_served_cleanly():
    with TestClient(app) as client:
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        assert "text/html" in index_resp.headers["content-type"]
        assert 'href="/styles.css"' in index_resp.text
        assert 'src="/app.js"' in index_resp.text
        assert "rea-attack-preview.png" not in index_resp.text
        assert "nocopy-migration-flow.png" not in index_resp.text
        assert "cdn.tailwindcss.com" not in index_resp.text

        css_resp = client.get("/styles.css")
        assert css_resp.status_code == 200
        assert "text/css" in css_resp.headers["content-type"]
        assert "color-scheme: dark;" in css_resp.text

        js_resp = client.get("/app.js")
        assert js_resp.status_code == 200
        assert "javascript" in js_resp.headers["content-type"]
        assert "DIAGRAM_DETAILS" in js_resp.text

