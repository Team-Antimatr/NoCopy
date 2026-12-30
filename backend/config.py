"""Configuration settings for Anti-REA Shield."""

import os


DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./anti_rea.db")
SECRET_SALT: str = os.getenv("NOCOPY_SECRET_SALT", "hackmas-2026-nocopy-salt")
SESSION_COOKIE_NAME: str = "nocopy_session"
SESSION_HEADER_NAME: str = "X-Shield-Session"
TARGET_FRONTEND_URL: str = os.getenv("TARGET_FRONTEND_URL", "https://aws2-frontend.vercel.app")
TARGET_BACKEND_URL: str = os.getenv("TARGET_BACKEND_URL", "https://aws-2-u2md.onrender.com")
