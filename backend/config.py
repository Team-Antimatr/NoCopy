"""Configuration settings for Anti-REA Shield."""

import os


DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./anti_rea.db")
SECRET_SALT: str = os.getenv("NOCOPY_SECRET_SALT", "hackmas-2026-nocopy-salt")
SESSION_COOKIE_NAME: str = "nocopy_session"
SESSION_HEADER_NAME: str = "X-Shield-Session"
TARGET_FRONTEND_URL: str = os.getenv("TARGET_FRONTEND_URL", "https://aws2-frontend.vercel.app")
TARGET_BACKEND_URL: str = os.getenv("TARGET_BACKEND_URL", "https://aws-2-u2md.onrender.com")

# Hosted Render runtime detection (auto-enables fail-closed admin auth & strict entitlements in prod)
IS_RENDER_HOSTED: bool = (
    os.getenv("RENDER", "").lower() == "true" or bool(os.getenv("RENDER_SERVICE_ID"))
)

# Security toggles (auto-hardened on hosted Render; zero-config smooth locally)
STRICT_ENTITLEMENTS: bool = (
    os.getenv("NOCOPY_STRICT_ENTITLEMENTS", "true" if IS_RENDER_HOSTED else "false").lower() == "true"
)
ALLOW_PRIVATE_PROXY_TARGETS: bool = os.getenv("NOCOPY_ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
ADMIN_TOKEN: str = os.getenv("NOCOPY_ADMIN_TOKEN", "")
REQUIRE_ADMIN_AUTH: bool = (
    os.getenv("NOCOPY_REQUIRE_ADMIN_AUTH", "true" if IS_RENDER_HOSTED else "false").lower() == "true"
)
TRUST_PROXY_HEADERS: bool = os.getenv("NOCOPY_TRUST_PROXY_HEADERS", "true").lower() == "true"
COMPOSITE_RISK_TTL_SECONDS: int = int(os.getenv("NOCOPY_COMPOSITE_RISK_TTL", "1800"))
SDUI_ACTION_TOKEN_TTL_SECONDS: int = int(os.getenv("NOCOPY_SDUI_TOKEN_TTL", "900"))
ENTITLEMENT_TOKEN_TTL_SECONDS: int = int(os.getenv("NOCOPY_ENTITLEMENT_TOKEN_TTL", "3600"))
DEMO_RATE_LIMIT_PER_MIN: int = int(os.getenv("NOCOPY_DEMO_RATE_LIMIT_PER_MIN", "30"))
MAX_UPSTREAM_BODY_BYTES: int = int(os.getenv("NOCOPY_MAX_UPSTREAM_BODY_BYTES", str(5 * 1024 * 1024)))
EXPOSE_DECODE_MAP_HEADER: bool = os.getenv("NOCOPY_EXPOSE_DECODE_MAP_HEADER", "false").lower() == "true"
CORS_ALLOW_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv("NOCOPY_CORS_ORIGINS", "*").split(",")
    if origin.strip()
]
