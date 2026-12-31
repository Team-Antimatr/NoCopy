"""ORM models for unified session state, composite risk profiles, proxy targets, and audit logs."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SessionRecord(Base):
    """Shared session & risk state across Plane A (DOM) and Plane B (API/SDUI)."""

    __tablename__ = "sessions"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="unknown")
    user_agent: Mapped[str] = mapped_column(String(512), default="")
    composite_key: Mapped[str] = mapped_column(String(80), default="")
    account_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    plan: Mapped[str] = mapped_column(String(16), default="free")
    is_flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    flag_reason: Mapped[str | None] = mapped_column(String(256), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    spectator_tier: Mapped[str] = mapped_column(String(16), default="clean")  # clean | watch | shadow
    route_history_json: Mapped[str] = mapped_column(Text, default="[]")
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    poly_seed: Mapped[str] = mapped_column(String(64))
    watermark_id: Mapped[str] = mapped_column(String(24), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class ClientRiskProfile(Base):
    """Composite risk state bound to (IP subnet + TLS/JA3 + UA) or authenticated account ID.

    Prevents attackers from resetting risk_score to 0 by rotating X-Shield-Session or cookies.
    """

    __tablename__ = "client_risk_profiles"

    profile_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    profile_type: Mapped[str] = mapped_column(String(16), default="client")  # client | account
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    is_flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    flag_reason: Mapped[str | None] = mapped_column(String(256), nullable=True)
    flagged_sessions_count: Mapped[int] = mapped_column(Integer, default=0)
    recent_events_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class ProxyTargetRecord(Base):
    """Per-session registered Universal Proxy target so visitors cannot hijack global proxy state."""

    __tablename__ = "proxy_targets"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    frontend_url: Mapped[str] = mapped_column(String(512))
    backend_url: Mapped[str] = mapped_column(String(512))
    polymorphic: Mapped[bool] = mapped_column(Boolean, default=True)
    known_keys_json: Mapped[str] = mapped_column(Text, default="[]")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class DecoderNonce(Base):
    """Single-use nonce for serving a compiled per-session client decoder runtime."""

    __tablename__ = "decoder_nonces"

    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    composite_key: Mapped[str] = mapped_column(String(80), default="")
    known_keys_json: Mapped[str] = mapped_column(Text, default="[]")
    api_prefix: Mapped[str] = mapped_column(String(128), default="/")
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class TraceLog(Base):
    """Append-only audit log of all defense decisions, trap hits, and mutations."""

    __tablename__ = "trace_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    plane: Mapped[str] = mapped_column(String(16))  # A_DOM | B_API | SDUI | SYSTEM
    action: Mapped[str] = mapped_column(String(32))  # PASS | STRIP_TESTID | TRAP_TRIGGERED | POLY_MUTATE | DECOY_SERVED
    path: Mapped[str] = mapped_column(String(256))
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PolymorphicMapping(Base):
    """Stores per-session key rename mappings for auditability and server-side decode verification."""

    __tablename__ = "polymorphic_mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    endpoint: Mapped[str] = mapped_column(String(128))
    mapping_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
