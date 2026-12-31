"""Zero-Source-Retention Next.js / Web IP Posture Scanner & Executive HTML Report Renderer.

Mirrors @nocopy/cli D1-D6 rules in pure Python so the Render web deployment
runs live BenchApp and in-memory snippet audits without requiring Node.js.
"""

from datetime import datetime, timezone
from html import escape as _esc
import json
from pathlib import Path
import re
import time
from typing import Any

SCANNER_VERSION = "0.1.0"

_SKIP_DIRS = {
    "node_modules",
    ".git",
    ".turbo",
    ".vercel",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
}

_TEXT_EXTS = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".json",
    ".yaml",
    ".yml",
    ".graphql",
    ".gql",
    ".env",
    ".map",
}

_CODE_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

SEVERITY_ORDER = {"critical": 4, "high": 3, "moderate": 2, "low": 1}

DIMENSIONS: list[dict[str, str]] = [
    {"id": "D1", "name": "Static Artifact Exposure", "subtitle": "morluto/rea source-map, bundle, schema & secret handouts"},
    {"id": "D2", "name": "Client-Side IP Density", "subtitle": "Paywalls, pricing math & AI prompts executing in browser bundles"},
    {"id": "D3", "name": "Behavioral Recon Surface", "subtitle": "alextnetto/res DOM selectors, unguarded fetch & CSS token leaks"},
    {"id": "D4", "name": "Data, API & AI Extraction", "subtitle": "Logged-off APIs, sequential enumeration & LLM distillation risk"},
    {"id": "D5", "name": "Forensic & Legal Readiness", "subtitle": "Trap-Street watermarks & DTSA/EU Trade Secrets audit posture"},
    {"id": "D6", "name": "Non-Technical Moat Advisory", "subtitle": "Honest boundary: clean-room UI cloning vs. defensible server IP"},
]

RULES: dict[str, dict[str, str]] = {
    "NC-D1-001": {
        "ruleId": "NC-D1-001",
        "dimension": "D1",
        "severity": "critical",
        "title": "Public production source map (.map) exposed",
        "vector": "morluto/rea (Static Source Recovery)",
        "summary": "A .map source map sits in a public or built web directory, letting automated agents recover original TypeScript/React source in seconds.",
        "remediation": "Remove .map files from public/static outputs and upload them privately to Sentry, Datadog, or Rollbar during CI.",
        "fixExample": "// next.config.ts\nexport default {\n  productionBrowserSourceMaps: false,\n};",
    },
    "NC-D1-002": {
        "ruleId": "NC-D1-002",
        "dimension": "D1",
        "severity": "critical",
        "title": "Production browser source maps enabled in build config",
        "vector": "morluto/rea (Build Artifact Leak)",
        "summary": "Build configuration explicitly ships browser-accessible source maps to production users and scrapers.",
        "remediation": "Set productionBrowserSourceMaps: false (Next.js) or build.sourcemap: 'hidden' (Vite) and upload maps privately.",
        "fixExample": "// next.config.ts\nconst nextConfig = {\n  productionBrowserSourceMaps: false,\n};",
    },
    "NC-D1-003": {
        "ruleId": "NC-D1-003",
        "dimension": "D1",
        "severity": "high",
        "title": "Inline sourceMappingURL directive in public asset",
        "vector": "morluto/rea (Source Map Discovery)",
        "summary": "A client-served asset declares a sourceMappingURL pointer, advertising map locations or embedding inline source payloads.",
        "remediation": "Strip sourceMappingURL comments during CI packaging before deploying assets to your CDN.",
    },
    "NC-D1-004": {
        "ruleId": "NC-D1-004",
        "dimension": "D1",
        "severity": "critical",
        "title": "Client-exposed secret key or sensitive NEXT_PUBLIC/VITE variable",
        "vector": "morluto/rea (Bundle Credential Harvest)",
        "summary": "Sensitive credentials, service keys, or secret-named public env variables are embedded into client-downloadable bundles.",
        "remediation": "Rotate exposed credentials immediately and move secret-bearing API calls behind Server Actions or Route Handlers without NEXT_PUBLIC_/VITE_ prefixes.",
        "fixExample": "// Server Action ('use server') or app/api/*/route.ts\nconst apiKey = process.env.OPENAI_API_KEY; // never NEXT_PUBLIC_*",
    },
    "NC-D1-005": {
        "ruleId": "NC-D1-005",
        "dimension": "D1",
        "severity": "high",
        "title": "Public API contract or GraphQL introspection exposed",
        "vector": "morluto/rea + alextnetto/res (Schema Harvesting)",
        "summary": "An unauthenticated OpenAPI/Swagger blueprint or live GraphQL introspection exposes your complete endpoint surface and data models.",
        "remediation": "Remove openapi.json/swagger.json from public/, disable production GraphQL introspection, and gate developer docs behind authentication.",
    },
    "NC-D1-006": {
        "ruleId": "NC-D1-006",
        "dimension": "D1",
        "severity": "moderate",
        "title": "Wakaru-recoverable unminified JS artifact in public output",
        "vector": "morluto/rea (Wakaru Module Recovery)",
        "summary": "A shipped client script retains unminified formatting or bundler path comments, accelerating automated AST reconstruction.",
        "remediation": "Ensure production minification and comment stripping run on every static script before CDN deployment.",
    },
    "NC-D2-001": {
        "ruleId": "NC-D2-001",
        "dimension": "D2",
        "severity": "critical",
        "title": "Client-side paywall or plan entitlement check",
        "vector": "morluto/rea + alextnetto/res (Client Entitlement Bypass)",
        "summary": "Plan gating or tier checks execute inside a client component. Attackers read gated rules directly from the bundle or bypass them via DevTools.",
        "remediation": "Evaluate entitlements strictly on the server (React Server Components, Server Actions, or signed SDUI blocks) and omit Pro UI/rules from free payloads.",
        "fixExample": "// app/workspace/page.tsx (Server Component)\nconst session = await requireServerSession();\nif (session.plan !== 'pro') return <UpgradeBanner />;\nreturn <ProWorkspace />;",
    },
    "NC-D2-002": {
        "ruleId": "NC-D2-002",
        "dimension": "D2",
        "severity": "critical",
        "title": "LLM system prompt or direct AI provider call in client bundle",
        "vector": "morluto/rea (Prompt IP Theft & Key Drain)",
        "summary": "Proprietary system prompts or direct LLM provider calls appear inside client-side code, allowing instant copy-paste cloning of your AI IP.",
        "remediation": "Move all system prompts, RAG orchestration, and LLM provider calls into Server Actions or authenticated Route Handlers.",
        "fixExample": "// app/api/ai/refactor/route.ts (Server-only)\nconst SYSTEM_PROMPT = process.env.REFACTOR_SYSTEM_PROMPT;",
    },
    "NC-D2-003": {
        "ruleId": "NC-D2-003",
        "dimension": "D2",
        "severity": "high",
        "title": "Proprietary pricing, discount, or scoring formula in client component",
        "vector": "morluto/rea (Algorithm Extraction)",
        "summary": "Multi-tier pricing curves, discount thresholds, or scoring heuristics execute in browser JavaScript where any scraper can extract exact formulas.",
        "remediation": "Compute quotes, scoring, and proprietary rules inside a Next.js Server Action ('use server') or BFF endpoint and return only the final quote card.",
        "fixExample": "// app/pricing/actions.ts\n'use server';\nexport async function calculateQuote(seats: number, annual: boolean) {\n  // Proprietary tier curve stays strictly server-side\n}",
    },
    "NC-D3-001": {
        "ruleId": "NC-D3-001",
        "dimension": "D3",
        "severity": "high",
        "title": "Production QA & telemetry selectors unstripped (data-testid / data-cy / pendo)",
        "vector": "alextnetto/res (inventory.js DOM Map)",
        "summary": "JSX/HTML templates emit QA/analytics attributes without build-time stripping configured. RES inventory scripts use these selectors to map components.",
        "remediation": "Enable compiler.reactRemoveProperties in next.config.ts (keeping all WCAG aria-* attributes intact).",
        "fixExample": "// next.config.ts\nexport default {\n  compiler: {\n    reactRemoveProperties: {\n      properties: ['^data-testid$', '^data-test$', '^data-cy$', '^data-qa$', '^data-pendo-id$'],\n    },\n  },\n};",
    },
    "NC-D3-002": {
        "ruleId": "NC-D3-002",
        "dimension": "D3",
        "severity": "moderate",
        "title": "Unguarded browser fetch/WebSocket targeting semantic API routes",
        "vector": "alextnetto/res (api-shapes.js Monkey-Patching)",
        "summary": "Client components invoke raw global fetch/WebSocket against descriptive REST paths without opaque persisted RPC IDs or a pre-load binding guard.",
        "remediation": "Migrate sensitive UI mutations to Next.js Server Actions or persisted opaque RPC manifests and pair with a pre-load integrity check.",
    },
    "NC-D3-003": {
        "ruleId": "NC-D3-003",
        "dimension": "D3",
        "severity": "low",
        "title": "Semantic business/tier tokens leaked in CSS custom properties",
        "vector": "alextnetto/res (tokens.js Design Extraction)",
        "summary": "Public CSS custom properties expose internal feature or plan semantics (--pricing-tier-*, --pro-badge-*).",
        "remediation": "Use neutral semantic token names (--surface-accent-1) or hash non-public CSS variables during production builds.",
    },
    "NC-D4-001": {
        "ruleId": "NC-D4-001",
        "dimension": "D4",
        "severity": "critical",
        "title": "Unauthenticated high-value API route handler (logged-off scraping surface)",
        "vector": "Meta v. Bright Data (2024) + Bulk API Scraping",
        "summary": "An API route serves proprietary data, pricing, or AI compute without visible session/auth enforcement. Logged-off scraping falls outside clickwrap ToS privity.",
        "remediation": "Require authenticated clickwrap sessions (auth() / getServerSession / Bearer JWT) on all high-value API routes before returning business data.",
        "fixExample": "const session = await auth();\nif (!session?.user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });",
    },
    "NC-D4-002": {
        "ruleId": "NC-D4-002",
        "dimension": "D4",
        "severity": "high",
        "title": "Sequential ID or paginated API lacks rate limiting or pagination bounds",
        "vector": "Automated Catalog Crawling & RES Enumeration",
        "summary": "A dynamic [id] or paginated API route accepts unconstrained enumeration without rate-limit middleware or strict limit clamping.",
        "remediation": "Use opaque non-sequential IDs (UUIDv7/ULID), clamp page sizes server-side, and enforce per-account sliding-window rate limits.",
    },
    "NC-D4-003": {
        "ruleId": "NC-D4-003",
        "dimension": "D4",
        "severity": "high",
        "title": "AI / LLM route lacks token-budget throttling or prompt-leak guardrails",
        "vector": "LLM Distillation & System Prompt Extraction",
        "summary": "An AI inference or RAG endpoint lacks visible per-user rate/token throttling and outbound prompt-leakage checks.",
        "remediation": "Add per-account token/query-diversity budgets and outbound system-prompt DLP filters before returning model completions.",
    },
    "NC-D5-001": {
        "ruleId": "NC-D5-001",
        "dimension": "D5",
        "severity": "high",
        "title": "No covert per-tenant Trap-Street watermarking detected in API layer",
        "vector": "Clean-Room Defense & Unprovable Data Theft",
        "summary": "API routes return proprietary records or AI outputs without deterministic per-tenant canaries/watermarks, making clone attribution nearly impossible.",
        "remediation": "Embed deterministic, schema-native per-tenant Trap-Street canaries in paginated API/RAG responses and log HMAC commitments for verification.",
    },
    "NC-D5-002": {
        "ruleId": "NC-D5-002",
        "dimension": "D5",
        "severity": "moderate",
        "title": "No CI IP-posture gate or build audit trail configured",
        "vector": "DTSA (18 U.S.C. § 1836) & EU Trade Secrets 'Reasonable Measures'",
        "summary": "No CI workflow enforces continuous IP leak checks or build provenance logging. Trade-secret litigation requires documented ongoing 'reasonable measures'.",
        "remediation": "Run `node packages/cli/bin/nocopy.mjs init . --write` to add a GitHub Action that gates PRs on Critical IP leaks and archives SARIF posture artifacts per release.",
    },
}

_SECRET_PATTERNS = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("GitHub PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google/Firebase API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    (
        "Public env var referencing secret",
        re.compile(
            r"\b(?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|OPENAI_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET)\b"
        ),
    ),
]

_QA_ATTR_RE = re.compile(
    r"\b(data-testid|data-test|data-cy|data-qa|data-pendo-id|data-sentry-component|data-sentry-source-file)\s*="
)
_PAYWALL_CLIENT_RE = re.compile(
    r"\b(?:user|session|account|org|subscription)\.(?:plan|tier|subscription)\s*===?\s*['\"](?:pro|enterprise|paid|team)['\"]|\b(?:isPro|isEnterprise|hasProAccess|MAX_FREE_SNIPPETS|FREE_TIER_LIMIT)\b"
)
_CLIENT_PROMPT_RE = re.compile(
    r"\b(?:SYSTEM_PROMPT|systemPrompt|system_prompt)\s*[:=]|role\s*:\s*['\"]system['\"]|https://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com)"
)
_CLIENT_PRICING_RE = re.compile(
    r"\b(?:unitRate|unit_rate|discountMultiplier|annualDiscount|marginRate|pricingTiers?|calculatePricing|underwritingScore)\b"
)
_SEMANTIC_FETCH_RE = re.compile(
    r"\b(?:fetch|new\s+WebSocket)\s*\(\s*[`'\"](\/api\/(?:v\d+\/)?[a-z0-9_/-]+|wss?:\/\/[^`'\"]+)[`'\"]",
    re.IGNORECASE,
)
_AUTH_SIGNAL_RE = re.compile(
    r"\b(?:getServerSession|getSession|auth\s*\(|requireAuth|requireSession|requireServerSession|currentUser|verifyToken|verifyJwt|x-entitlement-token|authorization)\b",
    re.IGNORECASE,
)
_RATE_LIMIT_SIGNAL_RE = re.compile(
    r"\b(?:rateLimit|ratelimit|Ratelimit|checkRateLimit|check_sliding_rate_limit|arcjet|nocopy|upstash|limiter|MAX_PAGE_SIZE|Math\.min\s*\()\b",
    re.IGNORECASE,
)
_AI_ROUTE_SIGNAL_RE = re.compile(
    r"\b(?:openai|anthropic|gemini|chat\.completions|messages\.create|streamText|generateText|SYSTEM_PROMPT|systemPrompt|llm|refactor)\b",
    re.IGNORECASE,
)
_PROMPT_GUARD_SIGNAL_RE = re.compile(
    r"\b(?:promptGuard|dlp|sanitizeOutput|tokenBudget|maxTokens|max_tokens|outputFilter|lakera|guardrail)\b",
    re.IGNORECASE,
)
_WATERMARK_SIGNAL_RE = re.compile(
    r"\b(?:watermark|trapStreet|trap_street|canary|deriveWatermark|_trace_wm|injectCanary)\b",
    re.IGNORECASE,
)
_SECRET_REDACT_RE = re.compile(r"\b(sk-(?:proj-|live-)?|sk_live_|gh[pousr]_|AKIA|AIza)([A-Za-z0-9_-]{8,})\b")


def redact_snippet(raw: str) -> str:
    """Mask sensitive token patterns before returning snippets."""
    out = str(raw or "").strip()
    if len(out) > 140:
        out = out[:137] + "..."
    return _SECRET_REDACT_RE.sub(lambda m: f"{m.group(1)}••••••{m.group(2)[-4:]}", out)


def _strip_comments(source: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", source)
    return re.sub(r"(^|[^:\\])//.*$", r"\1", no_block, flags=re.MULTILINE)


def _line_number_at(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def _line_text_at(content: str, line_num: int) -> str:
    lines = content.splitlines()
    if 1 <= line_num <= len(lines):
        return lines[line_num - 1].strip()
    return ""


def _make_finding(rule_id: str, **overrides: Any) -> dict[str, Any]:
    base = RULES[rule_id]
    finding: dict[str, Any] = {
        "ruleId": base["ruleId"],
        "dimension": base["dimension"],
        "severity": overrides.get("severity") or base["severity"],
        "title": overrides.get("title") or base["title"],
        "vector": base["vector"],
        "file": overrides["file"],
        "line": overrides.get("line", 1),
        "snippet": redact_snippet(overrides.get("snippet", "")),
        "summary": overrides.get("summary") or base["summary"],
        "remediation": overrides.get("remediation") or base["remediation"],
    }
    if "fixExample" in base:
        finding["fixExample"] = base["fixExample"]
    return finding


def _is_server_only(rel_path: str, content: str) -> bool:
    if re.match(r"^(?:src/)?(?:app|pages)/api/", rel_path):
        return True
    if re.search(r"(?:^|/)(?:actions|server)\.[mc]?[jt]sx?$", rel_path):
        return True
    if re.match(r"^\s*['\"]use server['\"]", content[:120]):
        return True
    if re.match(r"^(?:next|vite|tailwind|postcss|eslint)\.config\.", rel_path):
        return True
    if rel_path.startswith(".github/"):
        return True
    return False


def _is_client_file(rel_path: str, content: str, has_next_app: bool) -> bool:
    if _is_server_only(rel_path, content):
        return False
    if re.match(r"^\s*['\"]use client['\"]", content[:160]):
        return True
    if re.match(r"^(?:public|static)/", rel_path) and re.search(r"\.(?:js|mjs|html|htm)$", rel_path):
        return True
    if not has_next_app and re.search(r"\.(?:jsx|tsx|js|ts|html|htm)$", rel_path):
        return True
    if has_next_app and re.search(r"\.(?:jsx|tsx)$", rel_path) and re.search(
        r"(?:useState|useEffect|onClick|window\.|document\.)", content
    ):
        return True
    return False


def _is_public_or_built(rel_path: str) -> bool:
    return bool(re.match(r"^(?:public|static|dist|build|out|\.next/static)/", rel_path))


def _scan_files_list(
    project_name: str,
    stack: list[str],
    files: list[dict[str, Any]],
    total_bytes: int,
    check_project_level_d5: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    has_next_app = "Next.js (App Router)" in stack
    findings: list[dict[str, Any]] = []

    config_signals = {
        "hasNextConfig": False,
        "hasViteConfig": False,
        "stripsReactTestIdsInProd": False,
        "prodSourceMapsEnabled": False,
        "hasCiPostureWorkflow": False,
    }

    for f in files:
        rel = f["relPath"]
        content = f["content"]
        if re.match(r"^next\.config\.[mc]?[jt]s$", rel):
            config_signals["hasNextConfig"] = True
            sm = re.search(r"productionBrowserSourceMaps\s*:\s*true", content)
            if sm:
                config_signals["prodSourceMapsEnabled"] = True
                ln = _line_number_at(content, sm.start())
                findings.append(_make_finding("NC-D1-002", file=rel, line=ln, snippet=_line_text_at(content, ln)))
            if re.search(r"reactRemoveProperties\s*:\s*(?:true|\{)", content):
                config_signals["stripsReactTestIdsInProd"] = True
        if re.match(r"^vite\.config\.[mc]?[jt]s$", rel):
            config_signals["hasViteConfig"] = True
            vsm = re.search(r"sourcemap\s*:\s*(?:true|['\"]inline['\"])", content)
            if vsm:
                config_signals["prodSourceMapsEnabled"] = True
                ln = _line_number_at(content, vsm.start())
                findings.append(_make_finding("NC-D1-002", file=rel, line=ln, snippet=_line_text_at(content, ln)))
            if re.search(r"removeTestId|stripTestIds|reactRemoveProperties|nocopy", content, re.IGNORECASE):
                config_signals["stripsReactTestIdsInProd"] = True
        if re.match(r"^\.github/workflows/.+\.ya?ml$", rel):
            if re.search(r"nocopy|cloneability|ip-posture|sarif", content, re.IGNORECASE):
                config_signals["hasCiPostureWorkflow"] = True

    api_files: list[dict[str, Any]] = []
    has_server_watermark = False
    has_server_actions_or_auth = False

    for f in files:
        rel = f["relPath"]
        ext = f["ext"]
        content = f["content"]
        name_lower = f["name"].lower()

        if name_lower.endswith(".map") and _is_public_or_built(rel):
            findings.append(_make_finding("NC-D1-001", file=rel, line=1, snippet=f"{rel} ({f['size']} bytes)"))
            continue

        if _is_public_or_built(rel) and re.search(r"(?:^|/)(?:openapi|swagger)\.(?:json|ya?ml)$|\.graphql$", rel, re.IGNORECASE):
            findings.append(_make_finding("NC-D1-005", file=rel, line=1, snippet=f"Public API blueprint exposed at {rel}"))

        if not content:
            continue

        if _is_public_or_built(rel) and re.search(r"\.(?:js|mjs|css)$", rel):
            sm_url = re.search(r"//[#@]\s*sourceMappingURL=.+|/\*[#@]\s*sourceMappingURL=[\s\S]*?\*/", content)
            if sm_url:
                ln = _line_number_at(content, sm_url.start())
                findings.append(_make_finding("NC-D1-003", file=rel, line=ln, snippet=_line_text_at(content, ln)))

        if ext in _CODE_EXTS:
            intro = re.search(r"introspection\s*:\s*true", content)
            if intro:
                ln = _line_number_at(content, intro.start())
                findings.append(
                    _make_finding(
                        "NC-D1-005",
                        file=rel,
                        line=ln,
                        title="GraphQL introspection explicitly enabled",
                        snippet=_line_text_at(content, ln),
                    )
                )

        server_only = _is_server_only(rel, content)
        client_side = _is_client_file(rel, content, has_next_app)

        if server_only and (re.match(r"^\s*['\"]use server['\"]", content[:120]) or _AUTH_SIGNAL_RE.search(_strip_comments(content))):
            has_server_actions_or_auth = True

        if client_side or _is_public_or_built(rel) or f["name"].startswith(".env"):
            for label, pat in _SECRET_PATTERNS:
                m = pat.search(content)
                if m:
                    ln = _line_number_at(content, m.start())
                    findings.append(
                        _make_finding(
                            "NC-D1-004",
                            file=rel,
                            line=ln,
                            title=f"{label} exposed in client/public file",
                            snippet=_line_text_at(content, ln),
                        )
                    )
                    break

        if client_side and ext in _CODE_EXTS:
            pw = _PAYWALL_CLIENT_RE.search(content)
            if pw:
                ln = _line_number_at(content, pw.start())
                findings.append(_make_finding("NC-D2-001", file=rel, line=ln, snippet=_line_text_at(content, ln)))

            pr = _CLIENT_PROMPT_RE.search(content)
            if pr:
                ln = _line_number_at(content, pr.start())
                findings.append(_make_finding("NC-D2-002", file=rel, line=ln, snippet=_line_text_at(content, ln)))

            formula_matches = list(_CLIENT_PRICING_RE.finditer(content))
            if len(formula_matches) >= 2 or (len(formula_matches) == 1 and re.search(r"0\.\d{2}|seats\s*[<>=]", content)):
                ln = _line_number_at(content, formula_matches[0].start())
                findings.append(_make_finding("NC-D2-003", file=rel, line=ln, snippet=_line_text_at(content, ln)))

        if ext in {".tsx", ".jsx", ".html", ".htm"} and not server_only:
            qa_matches = list(_QA_ATTR_RE.finditer(content))
            if qa_matches and not config_signals["stripsReactTestIdsInProd"]:
                ln = _line_number_at(content, qa_matches[0].start())
                suffix = "s" if len(qa_matches) > 1 else ""
                findings.append(
                    _make_finding(
                        "NC-D3-001",
                        file=rel,
                        line=ln,
                        title=f"{len(qa_matches)} unstripped QA/telemetry selector{suffix} ({qa_matches[0].group(1)})",
                        snippet=_line_text_at(content, ln),
                    )
                )

        if client_side and ext in _CODE_EXTS:
            fm = _SEMANTIC_FETCH_RE.search(content)
            if fm and not re.search(r"nocopy|opaqueRpc|__shield", content, re.IGNORECASE):
                ln = _line_number_at(content, fm.start())
                findings.append(_make_finding("NC-D3-002", file=rel, line=ln, snippet=_line_text_at(content, ln)))

        if ext in {".css", ".scss"}:
            css_tok = re.search(r"--(pricing-tier|pro-feature|pro-badge|entitlement|paywall)[a-z0-9-]*\s*:", content, re.IGNORECASE)
            if css_tok:
                ln = _line_number_at(content, css_tok.start())
                findings.append(_make_finding("NC-D3-003", file=rel, line=ln, snippet=_line_text_at(content, ln)))

        is_api_route = bool(
            re.match(r"^(?:src/)?app/api/.+/route\.[mc]?[jt]s$", rel)
            or re.match(r"^(?:src/)?pages/api/.+\.[mc]?[jt]s$", rel)
        )
        if is_api_route:
            api_files.append(f)
            code_only = _strip_comments(content)
            if _WATERMARK_SIGNAL_RE.search(code_only):
                has_server_watermark = True
            if not re.search(r"/(?:health|ping|status|auth|webhooks?)/", rel, re.IGNORECASE):
                has_auth = bool(_AUTH_SIGNAL_RE.search(code_only))
                has_rl = bool(_RATE_LIMIT_SIGNAL_RE.search(code_only))
                is_ai = bool(
                    re.search(r"/(?:ai|llm|chat|rag|refactor|generate|completion)", rel, re.IGNORECASE)
                    or _AI_ROUTE_SIGNAL_RE.search(code_only)
                )
                is_enum = bool(
                    re.search(r"\[[^\]]+\]", rel)
                    or re.search(r"(?:searchParams\.get|query\[|query\.)\s*\(?['\"]?(?:page|offset|limit|cursor)", code_only, re.IGNORECASE)
                )
                if not has_auth:
                    hm = re.search(r"export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+default", content)
                    ln = _line_number_at(content, hm.start()) if hm else 1
                    findings.append(_make_finding("NC-D4-001", file=rel, line=ln, snippet=_line_text_at(content, ln) or rel))
                if is_enum and not has_rl:
                    findings.append(
                        _make_finding(
                            "NC-D4-002",
                            file=rel,
                            line=1,
                            snippet=f"Dynamic/paginated API route without rate limit or page-size clamp: {rel}",
                        )
                    )
                if is_ai and (not has_rl or not _PROMPT_GUARD_SIGNAL_RE.search(code_only)):
                    findings.append(
                        _make_finding(
                            "NC-D4-003",
                            file=rel,
                            line=1,
                            snippet=f"AI/LLM endpoint missing token budget or prompt-leak guardrail: {rel}",
                        )
                    )
        elif server_only and _WATERMARK_SIGNAL_RE.search(_strip_comments(content)):
            has_server_watermark = True

    if check_project_level_d5:
        if api_files and not has_server_watermark:
            findings.append(
                _make_finding(
                    "NC-D5-001",
                    file=api_files[0]["relPath"],
                    line=1,
                    snippet=f"{len(api_files)} API route(s) scanned; 0 per-tenant Trap-Street canaries detected",
                )
            )
        if not config_signals["hasCiPostureWorkflow"]:
            findings.append(
                _make_finding(
                    "NC-D5-002",
                    file=".github/workflows/",
                    line=1,
                    snippet="No automated CI IP-posture workflow detected (run `node packages/cli/bin/nocopy.mjs init`)",
                )
            )

    findings.sort(
        key=lambda item: (-SEVERITY_ORDER.get(item["severity"], 0), item["dimension"], item["file"], item["line"])
    )

    counts = {"critical": 0, "high": 0, "moderate": 0, "low": 0}
    for item in findings:
        counts[item["severity"]] += 1

    dimensions: list[dict[str, Any]] = []
    for dim in DIMENSIONS:
        if dim["id"] == "D6":
            d2_bad = any(f["dimension"] == "D2" and f["severity"] in ("critical", "high") for f in findings)
            rating = "high" if (d2_bad or not has_server_actions_or_auth) else ("moderate" if api_files else "low")
            advisory = (
                "Core logic sits on the client or lacks server-only differentiation. Technical shielding buys time, "
                "but clean-room UI clones remain legal/feasible — move workflows server-side and build data/switching-cost moats."
                if rating == "high"
                else "Proprietary logic is anchored behind server boundaries. Pair technical posture with proprietary data loops, workflow lock-in, and documented DTSA measures."
            )
            dimensions.append({**dim, "rating": rating, "findingCount": 0, "advisory": advisory})
            continue

        dim_findings = [f for f in findings if f["dimension"] == dim["id"]]
        if not dim_findings:
            rating = "low"
        else:
            top = max(SEVERITY_ORDER.get(f["severity"], 1) for f in dim_findings)
            rating = "critical" if top >= 4 else ("high" if top == 3 else ("moderate" if top == 2 else "low"))
        dimensions.append({**dim, "rating": rating, "findingCount": len(dim_findings)})

    by_id = {d["id"]: d["rating"] for d in dimensions}
    p0_gate = by_id["D1"] == "critical" or by_id["D2"] == "critical" or by_id["D4"] == "critical"
    if p0_gate:
        effort_band = "Automated < 1 hr extraction"
    else:
        core_ratings = [by_id[k] for k in ("D1", "D2", "D3", "D4", "D5")]
        high_dims = sum(1 for r in core_ratings if r in ("high", "critical"))
        mod_dims = sum(1 for r in core_ratings if r == "moderate")
        if high_dims >= 2 or counts["high"] >= 3:
            effort_band = "Scripted recon exposed"
        elif high_dims >= 1 or mod_dims >= 2:
            effort_band = "Partial surface exposed"
        else:
            effort_band = "Blocked (manual rebuild required)"

    duration_ms = max(0.5, round((time.perf_counter() - started) * 1000.0, 1))
    return {
        "version": SCANNER_VERSION,
        "meta": {
            "projectName": project_name,
            "stack": stack,
            "filesScanned": len(files),
            "bytesScanned": total_bytes,
            "durationMs": duration_ms,
            "scannedAt": datetime.now(timezone.utc).isoformat(),
            "zeroSourceRetention": True,
            "configSignals": config_signals,
        },
        "effortBand": effort_band,
        "p0GateTriggered": p0_gate,
        "dimensions": dimensions,
        "findings": findings,
        "counts": counts,
    }


def scan_directory(target_dir: Path) -> dict[str, Any]:
    """Scan a local Next.js/Vite/Web directory without any external runtime dependencies."""
    root = target_dir.resolve()
    files: list[dict[str, Any]] = []
    total_bytes = 0

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        parts = set(p.relative_to(root).parts[:-1])
        if parts & _SKIP_DIRS:
            continue
        name_lower = p.name.lower()
        ext = p.suffix.lower()
        if not (name_lower.startswith(".env") or name_lower.endswith(".map") or ext in _TEXT_EXTS):
            continue
        size = p.stat().st_size
        content = ""
        if not name_lower.endswith(".map") and size <= 512 * 1024:
            content = p.read_text(encoding="utf-8", errors="replace")
            total_bytes += size
        elif name_lower.endswith(".map"):
            total_bytes += min(size, 4096)
        files.append({"relPath": rel, "name": p.name, "ext": ext, "size": size, "content": content})

    project_name = root.name
    stack: list[str] = []
    pkg = next((f for f in files if f["relPath"] == "package.json"), None)
    if pkg and pkg["content"]:
        try:
            data = json.loads(pkg["content"])
            if isinstance(data.get("name"), str):
                project_name = data["name"]
            deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
            if "next" in deps:
                stack.append("Next.js (App Router)" if any(f["relPath"].startswith("app/") for f in files) else "Next.js")
            if "vite" in deps:
                stack.append("Vite")
            if "react" in deps:
                stack.append("React")
            if "typescript" in deps:
                stack.append("TypeScript")
            if any(k in deps for k in ("openai", "@anthropic-ai/sdk", "ai", "@google/genai")):
                stack.append("AI / LLM SDK")
            if "tailwindcss" in deps:
                stack.append("Tailwind CSS")
        except ValueError:
            pass
    if any(re.match(r"^(?:src/)?(?:app|pages)/api/", f["relPath"]) for f in files):
        stack.append("API Routes")
    if not stack:
        stack.append("Web Application")

    return _scan_files_list(project_name, stack, files, total_bytes, check_project_level_d5=True)


def scan_snippet(filename: str, code: str) -> dict[str, Any]:
    """Audit a single pasted file strictly in memory (never written to disk or DB)."""
    clean_rel = re.sub(r"^[\\/]+", "", (filename or "app/component.tsx").replace("\\", "/")).strip()[:160]
    if ".." in clean_rel or not clean_rel:
        clean_rel = "app/component.tsx"
    name = clean_rel.rsplit("/", 1)[-1]
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ".tsx"
    raw = code[:32768]
    file_entry = {
        "relPath": clean_rel,
        "name": name,
        "ext": ext,
        "size": len(raw.encode("utf-8")),
        "content": raw,
    }
    stack = ["Next.js (App Router)", "TypeScript"]
    return _scan_files_list(
        project_name=clean_rel,
        stack=stack,
        files=[file_entry],
        total_bytes=file_entry["size"],
        check_project_level_d5=False,
    )


def compare_directories(before_dir: Path, after_dir: Path) -> dict[str, Any]:
    """Compare unprotected vs. hardened Next.js directories."""
    before = scan_directory(before_dir)
    after = scan_directory(after_dir)
    before_ids = {f["ruleId"] for f in before["findings"]}
    after_ids = {f["ruleId"] for f in after["findings"]}
    resolved_ids = sorted(before_ids - after_ids)
    return {
        "before": before,
        "after": after,
        "resolvedCount": max(0, len(before["findings"]) - len(after["findings"])),
        "remainingCount": len(after["findings"]),
        "newCount": len(after_ids - before_ids),
        "resolvedRuleIds": resolved_ids,
    }


def _rating_pct(rating: str) -> int:
    return {"critical": 100, "high": 74, "moderate": 46}.get(rating, 18)


def _rating_color(rating: str) -> str:
    return {"critical": "#f87171", "high": "#fbbf24", "moderate": "#60a5fa"}.get(rating, "#4ade80")


def _badge_html(rating: str) -> str:
    return f'<span class="badge badge-{_esc(rating)}">{_esc(rating.upper())}</span>'


def _effort_cls(band: str) -> str:
    if band == "Automated < 1 hr extraction":
        return "effort-critical"
    if band == "Scripted recon exposed":
        return "effort-high"
    if band == "Partial surface exposed":
        return "effort-moderate"
    return "effort-low"


def render_executive_html(result: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    """Render a self-contained dark-violet executive HTML audit report."""
    active = comparison["before"] if comparison else result
    title_project = (
        f"{comparison['before']['meta']['projectName']} → {comparison['after']['meta']['projectName']}"
        if comparison
        else result["meta"]["projectName"]
    )

    svg_rows = []
    for idx, dim in enumerate(result["dimensions"]):
        y = idx * 44 + 10
        bar_w = round((_rating_pct(dim["rating"]) / 100) * 340)
        color = _rating_color(dim["rating"])
        svg_rows.append(
            f'<g transform="translate(0,{y})">'
            f'<text x="0" y="18" fill="#9d4edd" font-size="12" font-weight="700" font-family="ui-monospace,monospace">{_esc(dim["id"])}</text>'
            f'<text x="34" y="18" fill="#ffffff" font-size="13" font-weight="600">{_esc(dim["name"])}</text>'
            f'<rect x="255" y="6" width="340" height="14" rx="7" fill="#1a1029" stroke="#2a1842" stroke-width="1"/>'
            f'<rect x="255" y="6" width="{bar_w}" height="14" rx="7" fill="{color}"/>'
            f'<text x="610" y="18" fill="{color}" font-size="11" font-weight="700" font-family="ui-monospace,monospace">{_esc(dim["rating"].upper())}</text>'
            f"</g>"
        )
    svg_h = len(result["dimensions"]) * 44 + 16
    dim_svg = f'<svg viewBox="0 0 690 {svg_h}" class="dim-svg" role="img" aria-label="6-Dimension IP Exposure Profile">{"".join(svg_rows)}</svg>'

    comp_html = ""
    if comparison:
        b_len = len(comparison["before"]["findings"])
        red_pct = round((comparison["resolvedCount"] / b_len) * 100) if b_len else 0
        rows = []
        for idx, b_dim in enumerate(comparison["before"]["dimensions"]):
            a_dim = comparison["after"]["dimensions"][idx]
            b_cnt = "advisory" if b_dim["id"] == "D6" else str(b_dim["findingCount"])
            a_cnt = "advisory" if a_dim["id"] == "D6" else str(a_dim["findingCount"])
            rows.append(
                f'<tr><td><span class="mono-accent">{_esc(b_dim["id"])}</span> {_esc(b_dim["name"])}</td>'
                f'<td>{_badge_html(b_dim["rating"])} <span class="muted">({b_cnt})</span></td>'
                f'<td class="arrow-cell">→</td>'
                f'<td>{_badge_html(a_dim["rating"])} <span class="muted">({a_cnt})</span></td></tr>'
            )
        comp_html = f"""
        <section class="card">
          <div class="section-head">
            <div><p class="eyebrow">BEFORE VS. AFTER BENCHMARK</p><h2>Hardening Posture Uplift</h2></div>
            <div class="uplift-pill">
              <span class="effort-pill {_effort_cls(comparison['before']['effortBand'])}">{_esc(comparison['before']['effortBand'])}</span>
              <span class="uplift-arrow">→</span>
              <span class="effort-pill {_effort_cls(comparison['after']['effortBand'])}">{_esc(comparison['after']['effortBand'])}</span>
            </div>
          </div>
          <div class="delta-metrics">
            <div class="metric-tile"><span class="metric-label">Static &amp; API Leaks Eliminated</span><span class="metric-val val-green">{comparison['resolvedCount']}/{b_len} ({red_pct}%)</span></div>
            <div class="metric-tile"><span class="metric-label">Before Findings</span><span class="metric-val val-red">{b_len}</span></div>
            <div class="metric-tile"><span class="metric-label">After Findings</span><span class="metric-val val-white">{len(comparison['after']['findings'])}</span></div>
            <div class="metric-tile"><span class="metric-label">Rule Classes Cleared</span><span class="metric-val val-violet">{len(comparison['resolvedRuleIds'])}</span></div>
          </div>
          <div class="table-wrap"><table class="delta-table">
            <thead><tr><th>Dimension</th><th>Before ({_esc(comparison['before']['meta']['projectName'])})</th><th></th><th>After ({_esc(comparison['after']['meta']['projectName'])})</th></tr></thead>
            <tbody>{"".join(rows)}</tbody>
          </table></div>
        </section>"""

    cards = []
    for idx, f in enumerate(result["findings"]):
        fix_html = ""
        if f.get("fixExample"):
            fix_html = (
                f'<div class="fix-code-wrap"><div class="fix-code-bar"><span>Recommended Pattern</span>'
                f'<button type="button" class="copy-btn" data-copy-idx="{idx}">Copy Snippet</button></div>'
                f'<pre class="code-block" id="fix-code-{idx}">{_esc(f["fixExample"])}</pre></div>'
            )
        snippet_html = f'<pre class="snippet-line">{_esc(f["snippet"])}</pre>' if f.get("snippet") else ""
        search_val = f"{f['ruleId']} {f['dimension']} {f['title']} {f['file']} {f['vector']}".lower()
        cards.append(
            f'<article class="finding-card" data-severity="{_esc(f["severity"])}" data-search="{_esc(search_val)}">'
            f'<div class="finding-top"><div class="finding-title-group">{_badge_html(f["severity"])}'
            f'<span class="rule-id">{_esc(f["ruleId"])}</span><span class="dim-chip">{_esc(f["dimension"])}</span>'
            f'<h3>{_esc(f["title"])}</h3></div><span class="vector-tag">{_esc(f["vector"])}</span></div>'
            f'<div class="finding-loc"><code>{_esc(f["file"])}:{f["line"]}</code></div>'
            f"{snippet_html}"
            f'<p class="finding-summary">{_esc(f["summary"])}</p>'
            f'<div class="remediation-box"><strong>Remediation:</strong> {_esc(f["remediation"])}</div>'
            f"{fix_html}</article>"
        )

    findings_body = (
        "".join(cards)
        if cards
        else '<div class="remediation-box"><strong>Clean Posture:</strong> Zero static IP exposure findings detected across D1–D5.</div>'
    )
    d6 = next((d for d in result["dimensions"] if d["id"] == "D6"), None)
    d6_html = (
        f'<section class="card advisory-card"><p class="eyebrow">D6 · SCOPE BOUNDARY ADVISORY</p>'
        f"<h2>What Static &amp; Runtime Hardening Cannot Stop (Client-Side &amp; Clean-Room Limits)</h2>"
        f'<p style="margin:10px 0 0;color:#e2d4f8;font-size:14px;">{_esc(d6["advisory"])}</p></section>'
        if d6 and d6.get("advisory")
        else ""
    )
    stack_chips = "".join(f'<span class="meta-chip">{_esc(s)}</span>' for s in active["meta"]["stack"])
    gate_note = (
        "P0 Remediation Gate Triggered — Critical client/API leak present"
        if result["p0GateTriggered"]
        else "No P0 Critical static or logged-off API leaks detected"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NoCopy IP Posture Audit — {_esc(title_project)}</title>
  <style>
    :root {{ color-scheme: dark; --bg:#000; --surface:#0b0711; --elevated:#140d1e; --border:#2a1842; --violet:#9d4edd; --violet-soft:#deb7ff; --violet-deep:#3c096c; --text:#fff; --muted:#b8accf; --red:#fca5a5; --red-bg:#3f1116; --amber:#fcd34d; --amber-bg:#3b2809; --blue:#93c5fd; --blue-bg:#172554; --green:#86efac; --green-bg:#103320; --sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:var(--bg); color:var(--text); font-family:var(--sans); line-height:1.55; }}
    .page {{ max-width:1120px; margin:0 auto; padding:36px 24px 64px; position:relative; }}
    .glow {{ position:fixed; inset:-120px auto auto 50%; transform:translateX(-50%); width:min(920px,95vw); height:260px; background:radial-gradient(ellipse at center,rgba(157,78,221,.28) 0%,rgba(60,9,108,.14) 50%,transparent 75%); filter:blur(36px); pointer-events:none; z-index:0; }}
    .content {{ position:relative; z-index:1; display:flex; flex-direction:column; gap:24px; }}
    .topbar {{ display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; padding-bottom:18px; border-bottom:1px solid var(--border); }}
    .brand {{ display:flex; align-items:center; gap:10px; font-weight:700; font-size:20px; }}
    .brand-mark {{ width:12px; height:12px; border-radius:9999px; background:linear-gradient(135deg,var(--violet),#deb7ff); box-shadow:0 0 14px rgba(157,78,221,.8); }}
    .trust-pill {{ padding:6px 14px; border-radius:9999px; background:var(--green-bg); border:1px solid rgba(134,239,172,.3); color:var(--green); font-size:12px; font-weight:600; font-family:var(--mono); }}
    .card {{ background:var(--surface); border:1px solid var(--border); border-radius:20px; padding:26px; }}
    .hero-grid {{ display:grid; grid-template-columns:1.5fr 1fr; gap:24px; align-items:center; }}
    .eyebrow {{ margin:0 0 6px; font-size:11px; font-weight:700; letter-spacing:.1em; color:var(--violet); font-family:var(--mono); }}
    h1 {{ margin:0 0 10px; font-size:clamp(24px,3vw,34px); }} h2 {{ margin:0; font-size:20px; }} h3 {{ margin:0; font-size:15px; }}
    .meta-row {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }}
    .meta-chip {{ padding:4px 11px; border-radius:9999px; background:var(--elevated); border:1px solid var(--border); color:var(--muted); font-size:12px; font-family:var(--mono); }}
    .effort-box {{ background:var(--elevated); border:1px solid var(--border); border-radius:16px; padding:20px; text-align:center; }}
    .effort-label {{ font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); font-weight:600; }}
    .effort-pill {{ display:inline-block; margin:10px 0 8px; padding:8px 18px; border-radius:9999px; font-size:18px; font-weight:700; font-family:var(--mono); }}
    .effort-critical {{ background:var(--red-bg); color:var(--red); }} .effort-high {{ background:var(--amber-bg); color:var(--amber); }}
    .effort-moderate {{ background:var(--blue-bg); color:var(--blue); }} .effort-low {{ background:var(--green-bg); color:var(--green); }}
    .gate-note,.muted {{ font-size:12.5px; color:var(--muted); margin:0; }}
    .delta-metrics {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin:18px 0; }}
    .metric-tile {{ background:var(--elevated); border:1px solid var(--border); border-radius:14px; padding:14px 16px; display:flex; flex-direction:column; gap:4px; }}
    .metric-label {{ font-size:12px; color:var(--muted); }} .metric-val {{ font-size:22px; font-weight:700; font-family:var(--mono); }}
    .val-red {{ color:var(--red); }} .val-amber {{ color:var(--amber); }} .val-blue {{ color:var(--blue); }} .val-green {{ color:var(--green); }} .val-violet {{ color:var(--violet-soft); }} .val-white {{ color:#fff; }}
    .dim-svg {{ width:100%; height:auto; display:block; margin-top:16px; }}
    .section-head {{ display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:14px; margin-bottom:14px; }}
    .uplift-pill {{ display:flex; align-items:center; gap:10px; }} .uplift-arrow {{ color:var(--violet); font-size:20px; font-weight:700; }}
    .badge {{ display:inline-block; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:700; font-family:var(--mono); }}
    .badge-critical {{ background:var(--red-bg); color:var(--red); }} .badge-high {{ background:var(--amber-bg); color:var(--amber); }}
    .badge-moderate {{ background:var(--blue-bg); color:var(--blue); }} .badge-low {{ background:var(--green-bg); color:var(--green); }}
    .table-wrap {{ overflow-x:auto; }} .delta-table {{ width:100%; border-collapse:collapse; font-size:13.5px; }}
    .delta-table th,.delta-table td {{ padding:11px 12px; border-bottom:1px solid var(--border); text-align:left; }}
    .delta-table th {{ color:var(--violet-soft); font-size:12px; text-transform:uppercase; }}
    .arrow-cell {{ color:var(--violet); font-weight:700; text-align:center; }} .mono-accent {{ color:var(--violet); font-family:var(--mono); font-weight:700; margin-right:6px; }}
    .filter-bar {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
    .filter-btn {{ padding:6px 13px; border-radius:9999px; border:1px solid var(--border); background:var(--elevated); color:var(--muted); font-size:12px; font-weight:600; cursor:pointer; }}
    .filter-btn.is-active {{ border-color:var(--violet); color:#fff; background:linear-gradient(90deg,var(--violet-deep),#7b2cbf); }}
    .search-input {{ padding:7px 13px; border-radius:9999px; border:1px solid var(--border); background:var(--bg); color:#fff; font-size:12.5px; min-width:210px; }}
    .findings-list {{ display:flex; flex-direction:column; gap:14px; }}
    .finding-card {{ background:var(--elevated); border:1px solid var(--border); border-radius:14px; padding:18px; display:flex; flex-direction:column; gap:10px; }}
    .finding-top {{ display:flex; align-items:flex-start; justify-content:space-between; flex-wrap:wrap; gap:10px; }}
    .finding-title-group {{ display:flex; align-items:center; flex-wrap:wrap; gap:8px; }}
    .rule-id {{ font-family:var(--mono); font-size:12px; color:var(--violet-soft); font-weight:600; }}
    .dim-chip {{ padding:2px 7px; border-radius:6px; background:#240046; color:var(--violet-soft); font-family:var(--mono); font-size:11px; font-weight:700; }}
    .vector-tag {{ font-size:11.5px; color:var(--muted); font-family:var(--mono); }}
    .finding-loc code {{ font-family:var(--mono); font-size:12px; color:#e2d4f8; }}
    .snippet-line,.code-block {{ margin:0; padding:10px 12px; border-radius:10px; background:var(--bg); border:1px solid var(--border); font-family:var(--mono); font-size:12px; color:#d8ccf0; overflow-x:auto; }}
    .finding-summary {{ margin:0; font-size:13.5px; color:var(--muted); }}
    .remediation-box {{ padding:10px 12px; border-radius:10px; background:rgba(16,51,32,.45); border:1px solid rgba(134,239,172,.22); font-size:13px; color:#dcfce7; }}
    .fix-code-wrap {{ display:flex; flex-direction:column; gap:6px; }}
    .fix-code-bar {{ display:flex; align-items:center; justify-content:space-between; font-size:11.5px; color:var(--muted); font-family:var(--mono); }}
    .copy-btn {{ padding:4px 10px; border-radius:9999px; border:1px solid var(--border); background:var(--surface); color:var(--violet-soft); font-size:11px; cursor:pointer; }}
    .advisory-card {{ border-color:rgba(157,78,221,.45); background:linear-gradient(180deg,rgba(60,9,108,.22),var(--surface)); }}
    .footer {{ text-align:center; font-size:12px; color:var(--muted); padding-top:12px; border-top:1px solid var(--border); }}
    .back-link {{ color:var(--violet-soft); text-decoration:none; font-size:13px; font-weight:600; }}
    @media (max-width:820px) {{ .hero-grid {{ grid-template-columns:1fr; }} .delta-metrics {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} }}
    @media print {{ body {{ background:#fff; color:#111; }} .glow,.filter-bar,.copy-btn,.back-link {{ display:none !important; }} .card,.finding-card,.effort-box,.metric-tile {{ border-color:#ccc; background:#fff; color:#111; }} }}
  </style>
</head>
<body>
  <div class="glow" aria-hidden="true"></div>
  <div class="page"><div class="content">
    <header class="topbar">
      <div class="brand"><span class="brand-mark"></span><span>NoCopy</span><span class="muted">Cloneability &amp; IP Posture Audit</span></div>
      <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
        <a href="/" class="back-link">← Back to NoCopy Console</a>
        <span class="trust-pill">● ZERO-SOURCE-RETENTION</span>
      </div>
    </header>
    <section class="card hero-grid">
      <div>
        <p class="eyebrow">EXECUTIVE IP POSTURE REPORT</p>
        <h1>{_esc(title_project)}</h1>
        <p class="muted">Evaluated against automated AI reverse-engineering vectors (<code>morluto/rea</code>, <code>alextnetto/res</code>, logged-off API scraping, and DTSA/EU Trade Secrets readiness).</p>
        <div class="meta-row">{stack_chips}<span class="meta-chip">{active['meta']['filesScanned']} files scanned</span><span class="meta-chip">{active['meta']['durationMs']} ms</span></div>
      </div>
      <div class="effort-box">
        <div class="effort-label">Automated Extraction Posture</div>
        <div class="effort-pill {_effort_cls(result['effortBand'])}">{_esc(result['effortBand'])}</div>
        <p class="gate-note">{_esc(gate_note)}</p>
      </div>
    </section>
    {comp_html}
    <section class="card">
      <div class="section-head"><div><p class="eyebrow">6-DIMENSION EXPOSURE PROFILE</p><h2>Target Posture Breakdown ({_esc(result['meta']['projectName'])})</h2></div></div>
      <div class="delta-metrics">
        <div class="metric-tile"><span class="metric-label">Critical</span><span class="metric-val val-red">{result['counts']['critical']}</span></div>
        <div class="metric-tile"><span class="metric-label">High</span><span class="metric-val val-amber">{result['counts']['high']}</span></div>
        <div class="metric-tile"><span class="metric-label">Moderate</span><span class="metric-val val-blue">{result['counts']['moderate']}</span></div>
        <div class="metric-tile"><span class="metric-label">Low</span><span class="metric-val val-green">{result['counts']['low']}</span></div>
      </div>
      {dim_svg}
    </section>
    <section class="card">
      <div class="section-head">
        <div><p class="eyebrow">PRIORITIZED REMEDIATION</p><h2>Findings ({len(result['findings'])})</h2></div>
        <div class="filter-bar">
          <button type="button" class="filter-btn is-active" data-filter="all">All ({len(result['findings'])})</button>
          <button type="button" class="filter-btn" data-filter="critical">Critical ({result['counts']['critical']})</button>
          <button type="button" class="filter-btn" data-filter="high">High ({result['counts']['high']})</button>
          <button type="button" class="filter-btn" data-filter="moderate">Moderate ({result['counts']['moderate']})</button>
          <button type="button" class="filter-btn" data-filter="low">Low ({result['counts']['low']})</button>
          <input type="search" id="finding-search" class="search-input" placeholder="Filter by file, rule, vector..." />
        </div>
      </div>
      <div class="findings-list">{findings_body}</div>
    </section>
    {d6_html}
    <footer class="footer">Generated by <strong>NoCopy IP Posture Engine v{_esc(result['version'])}</strong> · Technical posture report (not formal legal advice).</footer>
  </div></div>
  <script>
    (function(){{
      var activeFilter='all', search=document.getElementById('finding-search');
      var cards=Array.prototype.slice.call(document.querySelectorAll('.finding-card'));
      var btns=Array.prototype.slice.call(document.querySelectorAll('.filter-btn'));
      function apply(){{
        var q=(search?search.value:'').trim().toLowerCase();
        cards.forEach(function(c){{
          var okSev=activeFilter==='all'||c.getAttribute('data-severity')===activeFilter;
          var okQ=!q||(c.getAttribute('data-search')||'').indexOf(q)!==-1;
          c.style.display=(okSev&&okQ)?'':'none';
        }});
      }}
      btns.forEach(function(b){{ b.addEventListener('click',function(){{ activeFilter=b.getAttribute('data-filter')||'all'; btns.forEach(function(x){{x.classList.toggle('is-active',x===b);}}); apply(); }}); }});
      if(search) search.addEventListener('input',apply);
      document.addEventListener('click',function(e){{
        var btn=e.target&&e.target.closest?e.target.closest('.copy-btn'):null; if(!btn)return;
        var pre=document.getElementById('fix-code-'+btn.getAttribute('data-copy-idx'));
        if(!pre||!navigator.clipboard)return;
        navigator.clipboard.writeText(pre.textContent||'').then(function(){{ btn.textContent='Copied'; setTimeout(function(){{btn.textContent='Copy Snippet';}},1400); }});
      }});
    }})();
  </script>
</body>
</html>"""
