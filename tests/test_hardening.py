"""Security hardening, composite risk, proxy fidelity, and SDUI action verification."""

import json
import re
import socket

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.testclient import TestClient
import httpx
import pytest

from backend.database import SessionLocal, init_db
import backend.gateway.universal_proxy as uproxy
from backend.main import app
from backend.middleware import NoCopyShieldMiddleware
from backend.modules.ghostdom import transform_html
from backend.modules.polymorphic import decode_for_session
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
    # Continuous RES / MutationObserver / CDP guard must be injected (no single one-shot 1200ms check)
    assert 'data-nocopy-guard="1"' in hardened
    assert "MutationObserver" in hardened
    assert "__re-out" in hardened
    assert "Object.defineProperty(window,'__re'" in hardened
    assert "setInterval(scan,1500)" in hardened
    assert "Response.prototype.json" in hardened
    assert "navigator.webdriver" in hardened
    assert "zero_trajectory_clicks" in hardened
    assert "1200" not in hardened


def test_universal_proxy_blocks_ssrf_targets():
    with TestClient(app) as client:
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://10.0.0.5/admin",
            "http://192.168.1.1/",
            "http://[::1]:8000/",
            "http://0.0.0.0/",
        ):
            resp = client.post("/api/targets/register", json={"frontend_url": bad_url})
            assert resp.status_code == 400, f"Expected SSRF block for {bad_url}"
            assert "SSRF" in resp.json()["detail"]


def test_universal_proxy_blocks_dns_rebinding_at_register_and_isolates_sessions(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "169.254.169.254.nip.io":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        raise socket.gaierror("offline test domain")

    monkeypatch.setattr(uproxy.socket, "getaddrinfo", fake_getaddrinfo)

    with TestClient(app) as client:
        # DNS-rebinding-style host must be rejected immediately at registration time
        rebind = client.post(
            "/api/targets/register",
            json={"frontend_url": "http://169.254.169.254.nip.io"},
        )
        assert rebind.status_code == 400
        assert "SSRF" in rebind.json()["detail"]

        # Session A registers a target; Session B must NOT be hijacked
        reg_a = client.post(
            "/api/targets/register",
            headers={**BROWSER_HEADERS, "X-Shield-Session": "tenant-a"},
            json={"frontend_url": "https://tenant-a.example"},
        )
        assert reg_a.status_code == 200
        assert reg_a.json()["scope"] == "session"

        cur_a = client.get("/api/targets/current", headers={"X-Shield-Session": "tenant-a"}).json()
        cur_b = client.get("/api/targets/current", headers={"X-Shield-Session": "tenant-b"}).json()
        assert cur_a["frontend_url"] == "https://tenant-a.example"
        assert cur_b["frontend_url"] != "https://tenant-a.example"
        assert cur_b["scope"] == "default"

        # Unauthenticated global target mutation must return 403
        unauth_global = client.post(
            "/api/targets/register",
            json={"frontend_url": "https://hijack.example", "scope": "global"},
        )
        assert unauth_global.status_code == 403

        # Valid admin token permits global target update
        monkeypatch.setattr(uproxy, "ADMIN_TOKEN", "super-secret-admin-key")
        auth_global = client.post(
            "/api/targets/register",
            headers={"X-Shield-Admin-Token": "super-secret-admin-key"},
            json={"frontend_url": "https://global-approved.example", "scope": "global"},
        )
        assert auth_global.status_code == 200
        assert auth_global.json()["scope"] == "global"


def test_universal_proxy_rewrites_html_css_assets_forwards_auth_and_preserves_status(monkeypatch):
    captured_requests: list[dict] = []

    def fake_fetch(
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str | None = None,
        headers: dict[str, str] | None = None,
    ):
        captured_requests.append({"url": url, "method": method, "headers": dict(headers or {})})
        if url.endswith("/index.html") or url.endswith("/"):
            html = (
                '<html><head>'
                '<link rel="stylesheet" href="/_next/static/css/app.css">'
                '<style>body{background:url("/public/bg.svg");}</style>'
                '<script src="/_next/static/chunks/main.js"></script>'
                '</head><body>'
                '<img src="/static/hero.png" srcset="/static/hero-1x.png 1x, /static/hero-2x.png 2x">'
                '<form action="/login"><a href="https://real-app.example/pricing">Pricing</a></form>'
                '<a href="https://external-cdn.example/keep.js">CDN</a>'
                "</body></html>"
            )
            return httpx.Response(200, text=html, headers={"content-type": "text/html"})
        if url.endswith("/_next/static/css/app.css"):
            css = '@import "/static/base.css"; @font-face{src:url("/public/inter.woff2");}'
            return httpx.Response(200, text=css, headers={"content-type": "text/css"})
        if url.endswith("/api/private"):
            if not (headers or {}).get("authorization") and not (headers or {}).get("Authorization"):
                return httpx.Response(401, json={"error": "unauthorized"}, headers={"content-type": "application/json"})
            return httpx.Response(200, json={"secret": "ok"}, headers={"content-type": "application/json"})
        if url.endswith("/api/missing"):
            return httpx.Response(404, json={"detail": "not found"}, headers={"content-type": "application/json"})
        return httpx.Response(404, text="<html><body>Not Found</body></html>", headers={"content-type": "text/html"})

    monkeypatch.setattr(uproxy, "_fetch_upstream", fake_fetch)

    with TestClient(app) as client:
        sid = "fidelity-user-1"
        base_headers = {**BROWSER_HEADERS, "X-Shield-Session": sid}
        client.post(
            "/api/targets/register",
            headers=base_headers,
            json={"frontend_url": "https://real-app.example", "polymorphic": False},
        )

        # 1. HTML root-relative & origin asset URLs rewritten to /proxy/target/...
        html_resp = client.get("/proxy/target/", headers=base_headers)
        assert html_resp.status_code == 200
        assert 'href="/proxy/target/_next/static/css/app.css"' in html_resp.text
        assert 'src="/proxy/target/_next/static/chunks/main.js"' in html_resp.text
        assert 'src="/proxy/target/static/hero.png"' in html_resp.text
        assert "/proxy/target/static/hero-2x.png 2x" in html_resp.text
        assert 'action="/proxy/target/login"' in html_resp.text
        assert 'href="/proxy/target/pricing"' in html_resp.text
        assert 'url("/proxy/target/public/bg.svg")' in html_resp.text
        # Third-party origin URLs stay untouched
        assert 'href="https://external-cdn.example/keep.js"' in html_resp.text

        # 2. CSS url() and @import rewritten to /proxy/target/...
        css_resp = client.get("/proxy/target/_next/static/css/app.css", headers=base_headers)
        assert css_resp.status_code == 200
        assert '@import "/proxy/target/static/base.css"' in css_resp.text
        assert 'url("/proxy/target/public/inter.woff2")' in css_resp.text

        # 3. Upstream HTTP 401 and 404 status codes preserved on clean sessions
        unauth_resp = client.get("/proxy/target/api/private", headers=base_headers)
        assert unauth_resp.status_code == 401
        missing_resp = client.get("/proxy/target/api/missing", headers=base_headers)
        assert missing_resp.status_code == 404

        # 4. Authorization, custom X-* headers, and upstream Cookies forwarded (nocopy_session stripped)
        auth_resp = client.get(
            "/proxy/target/api/private",
            headers={
                **base_headers,
                "Authorization": "Bearer upstream-token-123",
                "X-Tenant-Id": "acme-corp",
                "Cookie": "nocopy_session=internal-secret; app_auth=valid-cookie",
            },
        )
        assert auth_resp.status_code == 200
        assert auth_resp.json() == {"secret": "ok"}
        last_fwd = captured_requests[-1]["headers"]
        lower_fwd = {k.lower(): v for k, v in last_fwd.items()}
        assert lower_fwd["authorization"] == "Bearer upstream-token-123"
        assert lower_fwd["x-tenant-id"] == "acme-corp"
        assert "app_auth=valid-cookie" in lower_fwd["cookie"]
        assert "nocopy_session" not in lower_fwd["cookie"]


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


def test_composite_risk_survives_session_rotation_and_account_ip_hopping():
    with TestClient(app) as client:
        attacker_ip = "198.51.100.44"
        # 1. Attacker trips honeypot under session A
        client.get(
            "/protected/__trap/export-schema?sid=rot-sess-1",
            headers={**BROWSER_HEADERS, "X-Forwarded-For": attacker_ip, "X-Shield-Session": "rot-sess-1"},
        )

        # 2. Attacker drops cookies and sends a brand-new X-Shield-Session from the same IP/UA
        rotated = client.get(
            "/protected/api/snippets",
            headers={**BROWSER_HEADERS, "X-Forwarded-For": attacker_ip, "X-Shield-Session": "rot-sess-fresh-2"},
        )
        assert rotated.status_code == 200
        assert rotated.json()["plan"] == "enterprise_sandbox_decoy"
        assert rotated.json()["_trace_wm"].startswith("wm_")

        # 3. Authenticated account flagged via RES #__re-out beacon cannot bypass by switching IP + UA + session
        acct_auth = "Bearer acct-scraper-jwt-999"
        client.post(
            "/api/spectator/signal",
            headers={
                **BROWSER_HEADERS,
                "X-Forwarded-For": "198.51.100.88",
                "Authorization": acct_auth,
                "X-Shield-Session": "acct-sess-1",
            },
            json={"session_id": "acct-sess-1", "signal_type": "res_dom_out_article", "path": "/protected/app"},
        )
        hopped = client.get(
            "/protected/api/snippets",
            headers={
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1",
                "Accept-Language": "en-GB,en;q=0.9",
                "X-Forwarded-For": "203.0.113.77",
                "Authorization": acct_auth,
                "X-Shield-Session": "acct-sess-new-ip-2",
            },
        )
        assert hopped.status_code == 200
        assert hopped.json()["plan"] == "enterprise_sandbox_decoy"


def test_real_chrome_sequential_enumeration_escalates_and_serves_decoy_js_stub(monkeypatch):
    def fake_fetch(url: str, method: str = "GET", body: bytes | None = None, **kwargs):
        if url.endswith("/app.js"):
            return httpx.Response(200, text="function proprietaryPricingEngine(){return 42;}", headers={"content-type": "application/javascript"})
        return httpx.Response(200, json={"id": url.rsplit("/", 1)[-1], "price": 99}, headers={"content-type": "application/json"})

    monkeypatch.setattr(uproxy, "_fetch_upstream", fake_fetch)

    with TestClient(app) as client:
        crawler_ip = "198.51.100.201"
        base_hdrs = {**BROWSER_HEADERS, "X-Forwarded-For": crawler_ip}
        client.post(
            "/api/targets/register",
            headers={**base_hdrs, "X-Shield-Session": "chrome-crawl-1"},
            json={"frontend_url": "https://shop-demo.example"},
        )

        # Simulate real-Chrome RES spider enumerating /products/1 .. /products/7 even while rotating session IDs
        last_resp = None
        for idx in range(1, 8):
            sid = f"chrome-crawl-{idx}"
            last_resp = client.get(
                f"/proxy/target/products/{idx}",
                headers={**base_hdrs, "X-Shield-Session": sid},
            )
            assert last_resp.status_code == 200

        assert last_resp is not None
        assert last_resp.json()["plan"] == "enterprise_sandbox_decoy"

        # Flagged morluto/rea session requesting JS bundle receives harmless sandbox stub, NOT real code
        js_resp = client.get(
            "/proxy/target/app.js",
            headers={**base_hdrs, "X-Shield-Session": "chrome-crawl-8"},
        )
        assert js_resp.status_code == 200
        assert "proprietaryPricingEngine" not in js_resp.text
        assert "__APP_RUNTIME_STATE__" in js_resp.text


def test_compiled_single_use_decoder_burns_nonce_and_blocks_shadow():
    with TestClient(app) as client:
        sid = "decoder-browser-01"
        headers = {**BROWSER_HEADERS, "X-Forwarded-For": "203.0.113.15", "X-Shield-Session": sid}
        page = client.get("/protected/app", headers=headers)
        assert page.status_code == 200
        m = re.search(r'src="(/api/shield/decoder\.js\?n=[^"]+)"', page.text)
        assert m is not None
        decoder_url = m.group(1)

        # First fetch returns compiled sealed closure
        first = client.get(decoder_url, headers=headers)
        assert first.status_code == 200
        assert "X-Shield-Poly" in first.text
        assert "Symbol.for('nocopy.fetch')" in first.text

        # Second fetch (out-of-band replay) is burned
        replay = client.get(decoder_url, headers=headers)
        assert replay.status_code == 200
        assert "runtime unavailable" in replay.text


def test_sdui_server_side_action_execution_and_entitlement_enforcement():
    with TestClient(app) as client:
        free_hdrs = {**BROWSER_HEADERS, "X-Forwarded-For": "203.0.113.31", "X-Shield-Session": "sdui-free-1"}
        free_sdui = client.get("/protected/api/sdui?plan=free", headers=free_hdrs).json()
        pricing_token = free_sdui["components"][0]["action_tokens"]["calculate_pricing"]

        # Free user executes server-side dynamic pricing calculation (formula never in client JS)
        quote_resp = client.post(
            "/protected/api/sdui/action",
            headers=free_hdrs,
            json={"action_token": pricing_token, "inputs": {"seats": 20, "billing": "annual"}},
        )
        assert quote_resp.status_code == 200
        q_data = quote_resp.json()
        assert q_data["status"] == "ok"
        assert q_data["result"]["type"] == "pricing_quote_card"
        assert q_data["result"]["monthly_total_usd"] == 393.6

        # Forged / cross-session action token is denied
        forged = client.post(
            "/protected/api/sdui/action",
            headers={**BROWSER_HEADERS, "X-Forwarded-For": "203.0.113.32", "X-Shield-Session": "sdui-other-2"},
            json={"action_token": pricing_token, "inputs": {"seats": 5}},
        )
        assert forged.status_code == 200
        assert forged.json()["status"] == "denied"

        # Pro user executes Pro-only ai_refactor server-side
        pro_hdrs = {**BROWSER_HEADERS, "X-Forwarded-For": "203.0.113.33", "X-Shield-Session": "sdui-pro-1"}
        pro_sdui = client.get("/protected/api/sdui?plan=pro", headers=pro_hdrs).json()
        refactor_token = pro_sdui["components"][0]["action_tokens"]["ai_refactor"]
        ref_resp = client.post(
            "/protected/api/sdui/action",
            headers=pro_hdrs,
            json={"action_token": refactor_token, "inputs": {"snippet_id": "snip-202"}},
        )
        assert ref_resp.status_code == 200
        assert ref_resp.json()["status"] == "ok"
        assert ref_resp.json()["result"]["status"] == "refactored_server_side"


def test_middleware_preserves_upstream_headers_cookies_and_204():
    custom_app = FastAPI()
    custom_app.add_middleware(NoCopyShieldMiddleware, api_mode="polymorphic")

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
        assert "X-Shield-Decode-Map" not in r.headers
        assert r.headers.get("X-Shield-Poly") == "1"
        assert r.headers.get("X-Upstream-Trace") == "trace-999"
        assert "app_auth=token-xyz" in "; ".join(r.headers.get_list("set-cookie"))
        # Verify nested list-of-lists polymorphic decoding works cleanly server-side
        with SessionLocal() as db:
            restored = decode_for_session(db, "mw-preserve-1", "/api/profile", r.json())
        assert restored == {"user": "alice", "nested": [[{"role": "admin"}]]}
        # Verify obfuscated keys do NOT leak plaintext 2-char suffix
        for obf_key in r.json():
            if obf_key.startswith("k_"):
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
        assert comp_data["decode_map_header_leaked"] is False
        assert comp_data["decoded_session_a"]["app"] == "Snipy Pro"

        # Simulate alextnetto/res window.__re monkey-patching detected by continuous client guard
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
        assert 'src="/assets/github-logo.png"' in index_resp.text
        assert 'src="/assets/section-01.png"' in index_resp.text
        assert 'src="/assets/section-02.png"' in index_resp.text
        assert "assest_upadted_nocopy_frontend" not in index_resp.text
        assert "cdn.tailwindcss.com" not in index_resp.text

        for asset_path in ("/assets/github-logo.png", "/assets/section-01.png", "/assets/section-02.png"):
            asset_resp = client.get(asset_path)
            assert asset_resp.status_code == 200
            assert "image/png" in asset_resp.headers["content-type"]

        css_resp = client.get("/styles.css")
        assert css_resp.status_code == 200
        assert "text/css" in css_resp.headers["content-type"]
        assert "color-scheme: dark;" in css_resp.text

        js_resp = client.get("/app.js")
        assert js_resp.status_code == 200
        assert "javascript" in js_resp.headers["content-type"]
        assert "runAttackProbe" in js_resp.text
        assert "reset-session-btn" in js_resp.text

