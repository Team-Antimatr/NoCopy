"""Configuration settings for Anti-REA Shield."""

import os


DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./anti_rea.db")
SECRET_SALT: str = os.getenv("NOCOPY_SECRET_SALT", "hackmas-2026-nocopy-salt")
SESSION_COOKIE_NAME: str = "nocopy_session"
SESSION_HEADER_NAME: str = "X-Shield-Session"
TARGET_FRONTEND_URL: str = os.getenv("TARGET_FRONTEND_URL", "https://aws2-frontend.vercel.app")
TARGET_BACKEND_URL: str = os.getenv("TARGET_BACKEND_URL", "https://aws-2-u2md.onrender.com")

# Security toggles (production-safe defaults while keeping local demos smooth)
STRICT_ENTITLEMENTS: bool = os.getenv("NOCOPY_STRICT_ENTITLEMENTS", "false").lower() == "true"
ALLOW_PRIVATE_PROXY_TARGETS: bool = os.getenv("NOCOPY_ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
ADMIN_TOKEN: str = os.getenv("NOCOPY_ADMIN_TOKEN", "")
TRUST_PROXY_HEADERS: bool = os.getenv("NOCOPY_TRUST_PROXY_HEADERS", "true").lower() == "true"
COMPOSITE_RISK_TTL_SECONDS: int = int(os.getenv("NOCOPY_COMPOSITE_RISK_TTL", "1800"))
EXPOSE_DECODE_MAP_HEADER: bool = os.getenv("NOCOPY_EXPOSE_DECODE_MAP_HEADER", "false").lower() == "true"
CORS_ALLOW_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv("NOCOPY_CORS_ORIGINS", "*").split(",")
    if origin.strip()
]
