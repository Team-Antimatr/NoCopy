/**
 * Canonical 6-Dimension Cloneability & IP Exposure Rule Catalog.
 * Maps static/architectural findings directly to morluto/rea, alextnetto/res,
 * Meta v. Bright Data (2024), and DTSA / EU Trade Secrets readiness.
 */

export const DIMENSIONS = [
  {
    id: "D1",
    name: "Static Artifact Exposure",
    subtitle: "morluto/rea source-map, bundle, schema & secret handouts",
  },
  {
    id: "D2",
    name: "Client-Side IP Density",
    subtitle: "Paywalls, pricing math & AI prompts executing in browser bundles",
  },
  {
    id: "D3",
    name: "Behavioral Recon Surface",
    subtitle: "alextnetto/res DOM selectors, unguarded fetch & CSS token leaks",
  },
  {
    id: "D4",
    name: "Data, API & AI Extraction",
    subtitle: "Logged-off APIs, sequential enumeration & LLM distillation risk",
  },
  {
    id: "D5",
    name: "Forensic & Legal Readiness",
    subtitle: "Trap-Street watermarks & DTSA/EU Trade Secrets audit posture",
  },
  {
    id: "D6",
    name: "Non-Technical Moat Advisory",
    subtitle: "Honest boundary: clean-room UI cloning vs. defensible server IP",
  },
];

export const RULES = {
  "NC-D1-001": {
    ruleId: "NC-D1-001",
    dimension: "D1",
    severity: "critical",
    title: "Public production source map (.map) exposed",
    vector: "morluto/rea (Static Source Recovery)",
    summary:
      "A .map source map sits in a public or built web directory. Automated agents recover original TypeScript/React source, comments, and internal file trees in seconds.",
    remediation:
      "Remove .map files from public/static outputs and upload them privately to Sentry, Datadog, or Rollbar during CI.",
    fixExample: `// next.config.ts
export default {
  productionBrowserSourceMaps: false,
};`,
  },
  "NC-D1-002": {
    ruleId: "NC-D1-002",
    dimension: "D1",
    severity: "critical",
    title: "Production browser source maps enabled in build config",
    vector: "morluto/rea (Build Artifact Leak)",
    summary:
      "Build configuration explicitly ships browser-accessible source maps to production users and scrapers.",
    remediation:
      "Set productionBrowserSourceMaps: false (Next.js) or build.sourcemap: 'hidden' (Vite) and upload maps privately.",
    fixExample: `// next.config.ts
const nextConfig = {
  productionBrowserSourceMaps: false,
};`,
  },
  "NC-D1-003": {
    ruleId: "NC-D1-003",
    dimension: "D1",
    severity: "high",
    title: "Inline sourceMappingURL directive in public asset",
    vector: "morluto/rea (Source Map Discovery)",
    summary:
      "A client-served asset declares a sourceMappingURL pointer, advertising map locations or embedding inline source payloads.",
    remediation:
      "Strip sourceMappingURL comments during CI packaging before deploying assets to your CDN.",
  },
  "NC-D1-004": {
    ruleId: "NC-D1-004",
    dimension: "D1",
    severity: "critical",
    title: "Client-exposed secret key or sensitive NEXT_PUBLIC/VITE variable",
    vector: "morluto/rea (Bundle Credential Harvest)",
    summary:
      "Sensitive credentials, service keys, or secret-named public env variables are embedded into client-downloadable bundles.",
    remediation:
      "Rotate exposed credentials immediately and move secret-bearing API calls behind Server Actions or Route Handlers without NEXT_PUBLIC_/VITE_ prefixes.",
    fixExample: `// Move secret usage into a Server Action ("use server") or app/api/*/route.ts
const apiKey = process.env.OPENAI_API_KEY; // never NEXT_PUBLIC_*`,
  },
  "NC-D1-005": {
    ruleId: "NC-D1-005",
    dimension: "D1",
    severity: "high",
    title: "Public API contract or GraphQL introspection exposed",
    vector: "morluto/rea + alextnetto/res (Schema Harvesting)",
    summary:
      "An unauthenticated OpenAPI/Swagger blueprint or live GraphQL introspection exposes your complete endpoint surface and data models.",
    remediation:
      "Remove openapi.json/swagger.json from public/, disable production GraphQL introspection, and gate developer docs behind authentication.",
  },
  "NC-D1-006": {
    ruleId: "NC-D1-006",
    dimension: "D1",
    severity: "moderate",
    title: "Wakaru-recoverable unminified JS artifact in public output",
    vector: "morluto/rea (Wakaru Module Recovery)",
    summary:
      "A shipped client script retains unminified formatting or bundler path comments, accelerating automated AST reconstruction.",
    remediation:
      "Ensure production minification and comment stripping run on every static script before CDN deployment.",
  },
  "NC-D2-001": {
    ruleId: "NC-D2-001",
    dimension: "D2",
    severity: "critical",
    title: "Client-side paywall or plan entitlement check",
    vector: "morluto/rea + alextnetto/res (Client Entitlement Bypass)",
    summary:
      "Plan gating or tier checks execute inside a client component. Attackers read gated rules directly from the bundle or bypass them via DevTools.",
    remediation:
      "Evaluate entitlements strictly on the server (React Server Components, Server Actions, or signed SDUI blocks) and omit Pro UI/rules from free payloads.",
    fixExample: `// app/workspace/page.tsx (Server Component)
const session = await requireServerSession();
if (session.plan !== "pro") return <UpgradeBanner />;
return <ProWorkspace />;`,
  },
  "NC-D2-002": {
    ruleId: "NC-D2-002",
    dimension: "D2",
    severity: "critical",
    title: "LLM system prompt or direct AI provider call in client bundle",
    vector: "morluto/rea (Prompt IP Theft & Key Drain)",
    summary:
      "Proprietary system prompts or direct LLM provider calls appear inside client-side code, allowing instant copy-paste cloning of your AI IP.",
    remediation:
      "Move all system prompts, RAG orchestration, and LLM provider calls into Server Actions or authenticated Route Handlers.",
    fixExample: `// app/api/ai/refactor/route.ts (Server-only)
const SYSTEM_PROMPT = process.env.REFACTOR_SYSTEM_PROMPT;`,
  },
  "NC-D2-003": {
    ruleId: "NC-D2-003",
    dimension: "D2",
    severity: "high",
    title: "Proprietary pricing, discount, or scoring formula in client component",
    vector: "morluto/rea (Algorithm Extraction)",
    summary:
      "Multi-tier pricing curves, discount thresholds, or scoring heuristics execute in browser JavaScript where any scraper can extract exact formulas.",
    remediation:
      "Compute quotes, scoring, and proprietary rules inside a Next.js Server Action ('use server') or BFF endpoint and return only the final quote card.",
    fixExample: `// app/pricing/actions.ts
"use server";
export async function calculateQuote(seats: number, annual: boolean) {
  // Proprietary tier curve stays strictly server-side
}`,
  },
  "NC-D3-001": {
    ruleId: "NC-D3-001",
    dimension: "D3",
    severity: "high",
    title: "Production QA & telemetry selectors unstripped (data-testid / data-cy / pendo)",
    vector: "alextnetto/res (inventory.js DOM Map)",
    summary:
      "JSX/HTML templates emit QA/analytics attributes without build-time stripping configured. RES inventory scripts use these exact selectors to map components and generate parity tests.",
    remediation:
      "Enable compiler.reactRemoveProperties in next.config.ts (keeping all WCAG aria-* attributes intact).",
    fixExample: `// next.config.ts
export default {
  compiler: {
    reactRemoveProperties: {
      properties: ["^data-testid$", "^data-test$", "^data-cy$", "^data-qa$", "^data-pendo-id$"],
    },
  },
};`,
  },
  "NC-D3-002": {
    ruleId: "NC-D3-002",
    dimension: "D3",
    severity: "moderate",
    title: "Unguarded browser fetch/WebSocket targeting semantic API routes",
    vector: "alextnetto/res (api-shapes.js Monkey-Patching)",
    summary:
      "Client components invoke raw global fetch/WebSocket against descriptive REST paths without opaque persisted RPC IDs or a pre-load binding guard.",
    remediation:
      "Migrate sensitive UI mutations to Next.js Server Actions or persisted opaque RPC manifests and pair with a pre-load integrity check.",
  },
  "NC-D3-003": {
    ruleId: "NC-D3-003",
    dimension: "D3",
    severity: "low",
    title: "Semantic business/tier tokens leaked in CSS custom properties",
    vector: "alextnetto/res (tokens.js Design Extraction)",
    summary:
      "Public CSS custom properties expose internal feature or plan semantics (--pricing-tier-*, --pro-badge-*).",
    remediation:
      "Use neutral semantic token names (--surface-accent-1) or hash non-public CSS variables during production builds.",
  },
  "NC-D4-001": {
    ruleId: "NC-D4-001",
    dimension: "D4",
    severity: "critical",
    title: "Unauthenticated high-value API route handler (logged-off scraping surface)",
    vector: "Meta v. Bright Data (2024) + Bulk API Scraping",
    summary:
      "An API route serves proprietary data, pricing, or AI compute without visible session/auth enforcement. Logged-off scraping falls outside clickwrap ToS privity in US courts.",
    remediation:
      "Require authenticated clickwrap sessions (auth() / getServerSession / Bearer JWT) on all high-value API routes before returning business data.",
    fixExample: `const session = await auth();
if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });`,
  },
  "NC-D4-002": {
    ruleId: "NC-D4-002",
    dimension: "D4",
    severity: "high",
    title: "Sequential ID or paginated API lacks rate limiting or pagination bounds",
    vector: "Automated Catalog Crawling & RES Enumeration",
    summary:
      "A dynamic [id] or paginated API route accepts unconstrained enumeration without rate-limit middleware or strict limit clamping.",
    remediation:
      "Use opaque non-sequential IDs (UUIDv7/ULID), clamp page sizes server-side, and enforce per-account sliding-window rate limits.",
  },
  "NC-D4-003": {
    ruleId: "NC-D4-003",
    dimension: "D4",
    severity: "high",
    title: "AI / LLM route lacks token-budget throttling or prompt-leak guardrails",
    vector: "LLM Distillation & System Prompt Extraction",
    summary:
      "An AI inference or RAG endpoint lacks visible per-user rate/token throttling and outbound prompt-leakage checks.",
    remediation:
      "Add per-account token/query-diversity budgets and outbound system-prompt DLP filters before returning model completions.",
  },
  "NC-D5-001": {
    ruleId: "NC-D5-001",
    dimension: "D5",
    severity: "high",
    title: "No covert per-tenant Trap-Street watermarking detected in API layer",
    vector: "Clean-Room Defense & Unprovable Data Theft",
    summary:
      "API routes return proprietary records or AI outputs without deterministic per-tenant canaries/watermarks, making clone attribution nearly impossible to prove.",
    remediation:
      "Embed deterministic, schema-native per-tenant Trap-Street canaries in paginated API/RAG responses and log HMAC commitments for verification.",
  },
  "NC-D5-002": {
    ruleId: "NC-D5-002",
    dimension: "D5",
    severity: "moderate",
    title: "No CI IP-posture gate or build audit trail configured",
    vector: "DTSA (18 U.S.C. § 1836) & EU Trade Secrets 'Reasonable Measures'",
    summary:
      "No CI workflow enforces continuous IP leak checks or build provenance logging. Trade-secret litigation requires documented ongoing 'reasonable measures'.",
    remediation:
      "Run `node packages/cli/bin/nocopy.mjs init . --write` to add a GitHub Action that gates PRs on Critical IP leaks and archives SARIF posture artifacts per release.",
  },
};

export const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  moderate: 2,
  low: 1,
};
