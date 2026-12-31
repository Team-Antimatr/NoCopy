"""Automated verification for Phase 2: Hidden Spectator Engine & Shadow Deception."""

from fastapi.testclient import TestClient
import pytest

from backend.database import SessionLocal, init_db
from backend.fixtures.snipy import SNIPY_DATA
from backend.main import app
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


def test_human_session_stays_clean_with_zero_friction():
    with TestClient(app) as client:
        sid = "human-user-01"
        headers = {**BROWSER_HEADERS, "X-Shield-Session": sid}

        r1 = client.get("/protected/app", headers=headers)
        r2 = client.get("/protected/api/snippets", headers=headers)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert "X-Shield-Decode-Map" not in r2.headers

        radar = client.get("/api/spectator/radar").json()
        entry = next(item for item in radar if item["session_id"] == sid)
        assert entry["spectator_tier"] == "clean"
        assert entry["risk_score"] < 40
        assert entry["is_flagged"] is False

        with SessionLocal() as db:
            assert decode_for_session(db, sid, "/protected/api/snippets", r2.json()) == SNIPY_DATA


def test_stealth_scraper_escalates_silently_to_watch_and_shadow_without_403():
    with TestClient(app) as client:
        sid = "stealth-scraper-01"
        # Spoofs Chrome UA, but omits Accept-Language and bursts across multiple endpoints
        scraper_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
            "X-Shield-Session": sid,
        }

        # Burst across HTML, API, SDUI, and Proxy JS/API without touching any honeypot
        r_app = client.get("/protected/app", headers=scraper_headers)
        r_api = client.get("/protected/api/snippets", headers=scraper_headers)
        r_sdui = client.get("/protected/api/sdui?plan=free", headers=scraper_headers)
        r_stats = client.get("/proxy/snipy/api/v1/user/stats?userId=demo", headers=scraper_headers)
        r_tokens = client.get("/proxy/snipy/api/v1/user/tokens?userId=demo", headers=scraper_headers)

        # Scraper NEVER gets a 403 or error wall (stays unaware)
        for resp in (r_app, r_api, r_sdui, r_stats, r_tokens):
            assert resp.status_code == 200

        # By the final API call, Spectator has silently escalated session to Shadow Deception
        assert r_tokens.json()["plan"] == "enterprise_sandbox_decoy"

        radar = client.get("/api/spectator/radar").json()
        entry = next(item for item in radar if item["session_id"] == sid)
        assert entry["spectator_tier"] == "shadow"
        assert entry["risk_score"] >= 70
        assert entry["watermark_id"].startswith("wm_")
        assert len(entry["route_history"]) == 5
