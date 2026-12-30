"""Module 2: Polymorphic API Transformer (Plane B — Network & API Shield)."""

import base64
import hashlib
import hmac
import json
import random
from typing import Any

from sqlalchemy.orm import Session

from backend.config import SECRET_SALT
from backend.models import PolymorphicMapping
from backend.orchestrator import log_trace

CHAFF_FIELDS: list[tuple[str, Any]] = [
    ("_sys_quota_v2", 9999),
    ("_edge_cache_hint", "stale-while-revalidate=0"),
    ("_legacy_v1_flag", False),
]


def _obfuscate_key(key: str, poly_seed: str) -> str:
    """Generate an HMAC-derived polymorphic key with zero plaintext prefix leakage."""
    digest = hmac.new(
        f"{SECRET_SALT}:{poly_seed}".encode("utf-8"),
        key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:8]
    return f"k_{digest}"


def _encode_value(val: Any) -> Any:
    if isinstance(val, str):
        encoded = base64.urlsafe_b64encode(val.encode("utf-8")).decode("ascii")
        return f"__enc__:{encoded}"
    return val


def decode_value(val: Any) -> Any:
    """Decode a lightweight __enc__ value back to its original string."""
    if isinstance(val, str) and val.startswith("__enc__:"):
        raw = val[len("__enc__:") :]
        try:
            return base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return val
    return val


def _transform_value(val: Any, poly_seed: str, rng: random.Random, mapping: dict[str, str]) -> Any:
    if isinstance(val, dict):
        return _transform_dict(val, poly_seed, rng, mapping, inject_chaff=False)
    if isinstance(val, list):
        return [_transform_value(item, poly_seed, rng, mapping) for item in val]
    return _encode_value(val)


def _transform_dict(
    data: dict[str, Any],
    poly_seed: str,
    rng: random.Random,
    mapping: dict[str, str],
    inject_chaff: bool = True,
) -> dict[str, Any]:
    items: list[tuple[str, Any]] = []
    for k, v in data.items():
        new_key = _obfuscate_key(k, poly_seed)
        # Disambiguate rare hash collisions deterministically
        suffix = 0
        while new_key in mapping and mapping[new_key] != k:
            suffix += 1
            new_key = f"{_obfuscate_key(k, poly_seed)}_{suffix}"
        mapping[new_key] = k
        new_val = _transform_value(v, poly_seed, rng, mapping)
        items.append((new_key, new_val))

    # Inject decoy/chaff keys at top level (avoids bloating nested arrays)
    if inject_chaff:
        for chaff_k, chaff_v in CHAFF_FIELDS:
            items.append((chaff_k, chaff_v))

    rng.shuffle(items)
    return dict(items)


def build_decoy_payload(watermark_id: str | None = None) -> dict[str, Any]:
    """Return altered signals & fake fallback data for flagged/trapped sessions."""
    payload: dict[str, Any] = {
        "plan": "enterprise_sandbox_decoy",
        "snippets": [
            {
                "id": "decoy-001",
                "title": "Sample Public Hello World",
                "language": "plaintext",
                "code": "print('decoy-sandbox-output')",
                "pro_only": False,
            }
        ],
        "limits": {"max_snippets": 1, "ai_refactor": False},
        "_notice": "rate_tier_degraded_fallback",
    }
    if watermark_id:
        payload["_trace_wm"] = watermark_id
    return payload


def transform_payload(
    db: Session,
    session_id: str,
    poly_seed: str,
    endpoint: str,
    payload: dict[str, Any],
    is_decoy: bool = False,
    watermark_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Mutate JSON response per session (rename, shuffle, chaff, encode) or serve decoy."""
    if is_decoy:
        decoy = build_decoy_payload(watermark_id=watermark_id)
        log_trace(
            db,
            session_id=session_id,
            plane="B_API",
            action="DECOY_SERVED",
            path=endpoint,
            details={"reason": "flagged_session_decoy", "watermark_id": watermark_id},
        )
        return decoy, {}

    rng = random.Random(poly_seed)
    reverse_mapping: dict[str, str] = {}
    transformed = _transform_dict(payload, poly_seed, rng, reverse_mapping, inject_chaff=True)
    if watermark_id:
        transformed["_trace_wm"] = watermark_id

    record = PolymorphicMapping(
        session_id=session_id,
        endpoint=endpoint,
        mapping_json=json.dumps(reverse_mapping),
    )
    db.add(record)
    db.commit()

    log_trace(
        db,
        session_id=session_id,
        plane="B_API",
        action="POLY_MUTATE",
        path=endpoint,
        details={
            "renamed_keys": len(reverse_mapping),
            "chaff_injected": len(CHAFF_FIELDS),
            "watermarked": bool(watermark_id),
        },
    )
    return transformed, reverse_mapping


def _decode_value_recursive(val: Any, reverse_mapping: dict[str, str]) -> Any:
    if isinstance(val, dict):
        return decode_payload(val, reverse_mapping)
    if isinstance(val, list):
        return [_decode_value_recursive(item, reverse_mapping) for item in val]
    return decode_value(val)


def decode_payload(transformed: dict[str, Any], reverse_mapping: dict[str, str]) -> dict[str, Any]:
    """Client-side/test helper to restore original JSON structure using the session decode map."""
    chaff_keys = {k for k, _ in CHAFF_FIELDS} | {"_trace_wm"}
    restored: dict[str, Any] = {}
    for k, v in transformed.items():
        if k in chaff_keys:
            continue
        orig_key = reverse_mapping.get(k, k)
        restored[orig_key] = _decode_value_recursive(v, reverse_mapping)
    return restored
