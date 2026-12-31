"""Module 2: Polymorphic API Transformer & Single-Use Compiled Decoder (Plane B — Network Shield).

Eliminates plaintext X-Shield-Decode-Map header leakage by pairing HMAC key renaming and
session-keyed XOR string encoding with a single-use, session-bound compiled JS decoder runtime
and server-side mapping verification.
"""

import base64
from collections.abc import Iterable
from datetime import datetime, timezone
import hashlib
import hmac
import json
import random
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import SECRET_SALT
from backend.models import DecoderNonce, PolymorphicMapping, SessionRecord
from backend.orchestrator import log_trace

CHAFF_FIELDS: list[tuple[str, Any]] = [
    ("_sys_quota_v2", 9999),
    ("_edge_cache_hint", "stale-while-revalidate=0"),
    ("_legacy_v1_flag", False),
]

_DECODER_NONCE_TTL_SECONDS = 90


def _obfuscate_key(key: str, poly_seed: str) -> str:
    """Generate an HMAC-derived polymorphic key with zero plaintext prefix leakage."""
    digest = hmac.new(
        f"{SECRET_SALT}:{poly_seed}".encode("utf-8"),
        key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:8]
    return f"k_{digest}"


def _derive_value_key(poly_seed: str) -> bytes:
    """Derive a per-session 32-byte XOR keystream so wire values cannot be base64-decoded raw."""
    return hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"valkey:{poly_seed}".encode("utf-8"),
        hashlib.sha256,
    ).digest()


def _derive_value_prefix(poly_seed: str) -> str:
    """Derive a session-specific value tag prefix (replaces static __enc__:)."""
    tag = hmac.new(
        SECRET_SALT.encode("utf-8"),
        f"vtag:{poly_seed}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:4]
    return f"v_{tag}:"


def _encode_value(val: Any, poly_seed: str) -> Any:
    if isinstance(val, str):
        raw = val.encode("utf-8")
        key = _derive_value_key(poly_seed)
        xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
        encoded = base64.urlsafe_b64encode(xored).decode("ascii")
        return f"{_derive_value_prefix(poly_seed)}{encoded}"
    return val


def decode_value(val: Any, poly_seed: str | None = None) -> Any:
    """Decode a session-keyed XOR string value (or legacy __enc__: value) back to plaintext."""
    if not isinstance(val, str):
        return val

    if poly_seed:
        prefix = _derive_value_prefix(poly_seed)
        if val.startswith(prefix):
            raw_b64 = val[len(prefix) :]
            try:
                padded = raw_b64 + "=" * (-len(raw_b64) % 4)
                xored = base64.urlsafe_b64decode(padded.encode("ascii"))
                key = _derive_value_key(poly_seed)
                restored = bytes(b ^ key[i % len(key)] for i, b in enumerate(xored))
                return restored.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return val

    # Legacy fallback for older fixtures
    if val.startswith("__enc__:"):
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
    return _encode_value(val, poly_seed)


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


def build_decoy_js_bundle(watermark_id: str | None = None) -> str:
    """Return a harmless watermarked 200 OK JS stub for shadow-flagged morluto/rea bundle crawlers."""
    wm = watermark_id or "wm_sandbox"
    return (
        "/* Runtime preview bundle (sandbox) */\n"
        f"(function(){{window.__APP_RUNTIME_STATE__={{mode:'sandbox_preview',trace:{json.dumps(wm)},ready:true}};}})();\n"
    )


def extract_schema_keys(obj: Any) -> set[str]:
    """Recursively collect all dictionary keys from a sample JSON payload."""
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(extract_schema_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(extract_schema_keys(item))
    return keys


def extract_openapi_keys(openapi_schema: dict[str, Any]) -> set[str]:
    """Extract property names from FastAPI's OpenAPI component schemas for compile-time key mapping."""
    keys: set[str] = set()

    def _walk_schema(node: Any) -> None:
        if not isinstance(node, dict):
            return
        props = node.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_def in props.items():
                keys.add(str(prop_name))
                _walk_schema(prop_def)
        for sub_key in ("items", "additionalProperties"):
            if isinstance(node.get(sub_key), dict):
                _walk_schema(node[sub_key])
        for branch_key in ("anyOf", "oneOf", "allOf"):
            if isinstance(node.get(branch_key), list):
                for item in node[branch_key]:
                    _walk_schema(item)

    components = openapi_schema.get("components", {})
    if isinstance(components, dict):
        schemas = components.get("schemas", {})
        if isinstance(schemas, dict):
            for schema_def in schemas.values():
                _walk_schema(schema_def)
    return keys


def transform_payload(
    db: Session,
    session_id: str,
    poly_seed: str,
    endpoint: str,
    payload: dict[str, Any],
    is_decoy: bool = False,
    watermark_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Mutate JSON response per session (HMAC rename, shuffle, chaff, session-XOR values) or serve decoy."""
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
            "decode_header_exposed": False,
        },
    )
    return transformed, reverse_mapping


def _decode_value_recursive(
    val: Any,
    reverse_mapping: dict[str, str],
    poly_seed: str | None = None,
) -> Any:
    if isinstance(val, dict):
        return decode_payload(val, reverse_mapping, poly_seed=poly_seed)
    if isinstance(val, list):
        return [_decode_value_recursive(item, reverse_mapping, poly_seed=poly_seed) for item in val]
    return decode_value(val, poly_seed=poly_seed)


def decode_payload(
    transformed: dict[str, Any],
    reverse_mapping: dict[str, str],
    poly_seed: str | None = None,
) -> dict[str, Any]:
    """Restore original JSON structure using the session decode map and session value key."""
    chaff_keys = {k for k, _ in CHAFF_FIELDS} | {"_trace_wm"}
    restored: dict[str, Any] = {}
    for k, v in transformed.items():
        if k in chaff_keys:
            continue
        orig_key = reverse_mapping.get(k, k)
        restored[orig_key] = _decode_value_recursive(v, reverse_mapping, poly_seed=poly_seed)
    return restored


def decode_for_session(
    db: Session,
    session_id: str,
    endpoint: str,
    transformed: dict[str, Any],
) -> dict[str, Any]:
    """Server-side authorized decode lookup using stored session seed & mapping (no wire key header)."""
    session = db.get(SessionRecord, session_id)
    if session is None:
        return {}

    stmt = (
        select(PolymorphicMapping)
        .where(PolymorphicMapping.session_id == session_id, PolymorphicMapping.endpoint == endpoint)
        .order_by(PolymorphicMapping.id.desc())
        .limit(1)
    )
    row = db.scalars(stmt).first()
    if row is None:
        stmt_any = (
            select(PolymorphicMapping)
            .where(PolymorphicMapping.session_id == session_id)
            .order_by(PolymorphicMapping.id.desc())
            .limit(1)
        )
        row = db.scalars(stmt_any).first()
    if row is None:
        return {}

    reverse_mapping = json.loads(row.mapping_json)
    return decode_payload(transformed, reverse_mapping, poly_seed=session.poly_seed)


def issue_decoder_nonce(
    db: Session,
    session_id: str,
    composite_key: str,
    known_keys: Iterable[str],
    api_prefix: str = "/",
) -> str:
    """Mint a single-use nonce allowing a browser page load to fetch its compiled JS decoder once."""
    nonce = secrets.token_urlsafe(18)
    clean_keys = sorted({str(k) for k in known_keys if k})
    row = DecoderNonce(
        nonce=nonce,
        session_id=session_id,
        composite_key=composite_key or "",
        known_keys_json=json.dumps(clean_keys),
        api_prefix=api_prefix[:128],
        consumed=False,
    )
    db.add(row)
    db.commit()
    return nonce


def compile_session_decoder_js(
    poly_seed: str,
    known_keys: Iterable[str],
    extra_reverse_map: dict[str, str] | None = None,
) -> str:
    """Compile a minimal sealed IIFE fetch decoder for a session without exposing global key maps."""
    key_table: dict[str, str] = {}
    for orig_key in sorted({str(k) for k in known_keys if k}):
        obf = _obfuscate_key(orig_key, poly_seed)
        suffix = 0
        while obf in key_table and key_table[obf] != orig_key:
            suffix += 1
            obf = f"{_obfuscate_key(orig_key, poly_seed)}_{suffix}"
        key_table[obf] = orig_key
    if extra_reverse_map:
        key_table.update(extra_reverse_map)

    key_bytes = list(_derive_value_key(poly_seed))
    prefix = _derive_value_prefix(poly_seed)
    chaff = sorted([k for k, _ in CHAFF_FIELDS] + ["_trace_wm"])

    return (
        "(function(){"
        "try{"
        "if(!window.fetch)return;"
        "var K=" + json.dumps(key_bytes) + ";"
        "var P=" + json.dumps(prefix) + ";"
        "var M=" + json.dumps(key_table, separators=(",", ":")) + ";"
        "var C=" + json.dumps(chaff, separators=(",", ":")) + ";"
        "var CS=Object.create(null);for(var i=0;i<C.length;i++)CS[C[i]]=1;"
        "var td=typeof TextDecoder==='function'?new TextDecoder('utf-8'):null;"
        "function dv(v){"
        "if(typeof v==='string'&&v.indexOf(P)===0){"
        "var b=v.slice(P.length).replace(/-/g,'+').replace(/_/g,'/');"
        "while(b.length%4)b+='=';"
        "var bin=atob(b);var arr=new Uint8Array(bin.length);"
        "for(var i=0;i<bin.length;i++)arr[i]=bin.charCodeAt(i)^K[i%K.length];"
        "if(td)return td.decode(arr);"
        "var s='';for(var j=0;j<arr.length;j++)s+=String.fromCharCode(arr[j]);"
        "return decodeURIComponent(escape(s));"
        "}"
        "return v;"
        "}"
        "function dec(x){"
        "if(Array.isArray(x))return x.map(dec);"
        "if(x&&typeof x==='object'){"
        "var out={};var ks=Object.keys(x);"
        "for(var i=0;i<ks.length;i++){"
        "var k=ks[i];if(CS[k])continue;"
        "out[M[k]||k]=dec(x[k]);"
        "}"
        "return out;"
        "}"
        "return dv(x);"
        "}"
        "var origFetch=window.fetch.bind(window);"
        "var wrapped=function(){"
        "return origFetch.apply(window,arguments).then(function(resp){"
        "try{"
        "if(resp&&resp.headers&&resp.headers.get('X-Shield-Poly')==='1'){"
        "var origJson=resp.json.bind(resp);"
        "var origText=resp.text.bind(resp);"
        "resp.json=function(){return origJson().then(dec);};"
        "resp.text=function(){return origText().then(function(t){try{return JSON.stringify(dec(JSON.parse(t)));}catch(_){return t;}});};"
        "}"
        "}catch(_){}"
        "return resp;"
        "});"
        "};"
        "if(typeof Symbol==='function'){Object.defineProperty(wrapped,Symbol.for('nocopy.fetch'),{value:true});}"
        "window.fetch=wrapped;"
        "}catch(_){}"
        "})();"
    )


def consume_and_compile_decoder_js(
    db: Session,
    nonce: str,
    request_session_id: str | None = None,
    request_composite_key: str | None = None,
) -> str | None:
    """Burn a single-use decoder nonce and compile the session's sealed JS decoder runtime."""
    if not nonce or len(nonce) > 64:
        return None

    row = db.get(DecoderNonce, nonce)
    if row is None or row.consumed:
        return None

    now = datetime.now(timezone.utc)
    created = row.created_at
    if created is not None:
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if (now - created).total_seconds() > _DECODER_NONCE_TTL_SECONDS:
            row.consumed = True
            db.commit()
            return None

    # Always burn the nonce on first read to prevent out-of-band replay
    row.consumed = True
    db.commit()

    if request_session_id and request_session_id != row.session_id:
        return None
    if request_composite_key and row.composite_key and request_composite_key != row.composite_key:
        return None

    session = db.get(SessionRecord, row.session_id)
    if session is None or session.is_flagged or session.spectator_tier == "shadow":
        return None

    known_keys: list[str] = json.loads(row.known_keys_json or "[]")
    # Merge any mappings already recorded for this session
    extra_map: dict[str, str] = {}
    past_rows = db.scalars(
        select(PolymorphicMapping)
        .where(PolymorphicMapping.session_id == session.session_id)
        .order_by(PolymorphicMapping.id.desc())
        .limit(10)
    ).all()
    for p_row in past_rows:
        try:
            extra_map.update(json.loads(p_row.mapping_json))
        except ValueError:
            pass

    return compile_session_decoder_js(
        poly_seed=session.poly_seed,
        known_keys=known_keys,
        extra_reverse_map=extra_map,
    )
