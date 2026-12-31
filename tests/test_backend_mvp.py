"""Automated verification for Anti-REA Shield (NoCopy) Phase 1 Backend MVP."""

import base64

from fastapi.testclient import TestClient
import pytest

from backend.database import SessionLocal, init_db
from backend.fixtures.snipy import SNIPY_DATA
from backend.main import app
from backend.modules.polymorphic import CHAFF_FIELDS, decode_for_session

HUMAN_HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}


@pytest.fixture(autouse=True)
def _clean_state():
    init_db()
    with TestClient(app) as client:
        client.post("/api/sessions/reset")
        yield


def test_unprotected_fixture_leaks_schema_and_paywall():
    with TestClient(app) as client:
        html_resp = client.get("/unprotected/app", headers=HUMAN_HEADERS)
        assert html_resp.status_code == 200
        assert "data-testid=" in html_resp.text
        assert 'user.plan === "pro"' in html_resp.text

        api_resp = client.get("/unprotected/api/snippets", headers=HUMAN_HEADERS)
        assert api_resp.status_code == 200
        assert api_resp.json() == SNIPY_DATA


def test_ghostdom_strips_testids_and_injects_honeypot():
    with TestClient(app) as client:
        resp = client.get("/protected/app", headers=HUMAN_HEADERS)
        assert resp.status_code == 200
        assert "data-testid" not in resp.text
        assert 'user.plan === "pro"' not in resp.text
        assert "/protected/__trap/export-schema" in resp.text
        assert "X-Shield-Session" in resp.headers


def test_polymorphic_api_mutates_per_session_without_decode_header_and_decodes_cleanly():
    with TestClient(app) as client:
        r1 = client.get(
            "/protected/api/snippets",
            headers={**HUMAN_HEADERS, "X-Shield-Session": "sess-alpha"},
        )
        r2 = client.get(
            "/protected/api/snippets",
            headers={**HUMAN_HEADERS, "X-Shield-Session": "sess-beta"},
        )
        assert r1.status_code == 200
        assert r2.status_code == 200
        # Never expose plaintext reverse map on the wire
        assert "X-Shield-Decode-Map" not in r1.headers
        assert "X-Shield-Decode-Map" not in r2.headers
        assert r1.headers.get("X-Shield-Poly") == "1"

        d1 = r1.json()
        d2 = r2.json()
        assert "snippets" not in d1
        assert "snippets" not in d2
        assert set(d1.keys()) != set(d2.keys())
        for chaff_k, _ in CHAFF_FIELDS:
            assert chaff_k in d1

        # Values must be session-keyed XOR (plain base64 decode must NOT yield plaintext "Snipy Pro")
        raw_str_vals = [v for v in d1.values() if isinstance(v, str) and ":" in v and v.startswith("v_")]
        assert raw_str_vals
        for encoded_val in raw_str_vals:
            b64_part = encoded_val.split(":", 1)[1]
            decoded_raw = base64.urlsafe_b64decode(b64_part + "=" * (-len(b64_part) % 4))
            assert b"Snipy Pro" not in decoded_raw

        with SessionLocal() as db:
            restored = decode_for_session(db, "sess-alpha", "/protected/api/snippets", d1)
        assert restored == SNIPY_DATA


def test_honeypot_triggers_closed_loop_deception_across_planes():
    with TestClient(app) as client:
        sid = "scraper-bot-01"
        headers = {**HUMAN_HEADERS, "X-Shield-Session": sid}

        # Scraper visits protected page and follows hidden honeypot link
        app_resp = client.get("/protected/app", headers=headers)
        assert app_resp.status_code == 200

        trap_resp = client.get(f"/protected/__trap/export-schema?sid={sid}", headers=headers)
        assert trap_resp.status_code == 200
        assert "FAKE-TRAP-KEY-0000" in str(trap_resp.json())

        # Subsequent API & SDUI calls for the same session silently serve decoy data
        api_resp = client.get("/protected/api/snippets", headers=headers)
        assert api_resp.status_code == 200
        assert api_resp.json()["plan"] == "enterprise_sandbox_decoy"
        assert "X-Shield-Decode-Map" not in api_resp.headers

        sdui_resp = client.get("/protected/api/sdui?plan=pro", headers=headers)
        assert sdui_resp.status_code == 200
        assert sdui_resp.json()["tier"] == "decoy"

        logs = client.get(f"/api/logs?session_id={sid}").json()
        actions = {entry["action"] for entry in logs}
        assert "TRAP_TRIGGERED" in actions
        assert "DECOY_SERVED" in actions


def test_sdui_paywall_gates_pro_features_server_side():
    with TestClient(app) as client:
        free_resp = client.get(
            "/protected/api/sdui?plan=free",
            headers={**HUMAN_HEADERS, "X-Shield-Session": "free-user-1"},
        )
        assert free_resp.status_code == 200
        assert free_resp.json()["tier"] == "free"
        assert free_resp.json()["features"] == {}

        pro_resp = client.get(
            "/protected/api/sdui?plan=pro",
            headers={**HUMAN_HEADERS, "X-Shield-Session": "pro-user-1"},
        )
        assert pro_resp.status_code == 200
        assert pro_resp.json()["tier"] == "pro"
        assert pro_resp.json()["features"]["ai_refactor"] is True
