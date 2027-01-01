# `@nocopy/next`

**Web Crypto Edge-native Next.js build hardening, tenant-scoped fail-open Edge Anti-Recon Middleware, and covert per-tenant Trap-Street watermarking.**

- **Zero Runtime Dependencies & Zero `node:*` Imports:** Built strictly on `globalThis.crypto.subtle` (Web Crypto API) so it bundles cleanly on **Vercel Next.js Edge Runtime, Cloudflare Workers, Deno, Bun, and Node.js 20+** *(Node 20+ is required via `engines.node >= 20.0.0` so `globalThis.crypto.subtle` is available without flags)*.

---

## 1. Zero-Latency Build Hardening (`next.config.ts`)

Strips `data-testid` / `data-cy` / `data-pendo-id` / Sentry tags and disables public production source maps at compile time (`0 ms` runtime overhead, full CDN caching, `100%` WCAG `aria-*` preserved):

```ts
import { withNoCopy } from "@nocopy/next";

export default withNoCopy({
  reactStrictMode: true,
});
```

---

## 2. Tenant-Scoped Fail-Open Edge Anti-Recon (`middleware.ts`)

Detects stealth real-Chrome / CDP trial-account crawlers (`alextnetto/res`) via route-coverage sweeps, sequential numeric ID enumeration, and robotic cadence — even when they never touch `window.__re`, `.map`, or hidden DOM traps. Scopes keys per `tenantId` + authenticated account or exact `/32` IP (preventing cross-tenant bleed and `/24` corporate NAT collateral damage) with a hard `5 ms` fail-open circuit breaker.

> **Important:** Always forward `decision.internalRequestHeaders` strictly downstream to your origin via `applyInternalHeaders(request, decision)` inside `NextResponse.next({ request: { headers } })`. **Never copy `x-nocopy-*` onto client HTTP response headers**, or attackers inspecting DevTools will immediately see they were flagged.

```ts
import { NextResponse } from "next/server";
import { applyInternalHeaders, createNoCopyEdgeShield } from "@nocopy/next";

const shield = createNoCopyEdgeShield({
  tenantId: "acme-prod",
  secret: process.env.NOCOPY_SECRET!,
  mode: "SILENT_CANARY", // SHADOW | SILENT_CANARY | ADAPTIVE_ENFORCE
});

export async function middleware(request: Request) {
  const decision = await shield.evaluate(request);
  if (decision.action === "throttle") {
    return NextResponse.json({ error: "Rate limited" }, { status: 429 });
  }
  // Strips spoofed inbound x-nocopy-* headers and forwards verified signals strictly server-side
  const requestHeaders = applyInternalHeaders(request, decision);
  return NextResponse.next({ request: { headers: requestHeaders } });
}
```

---

## 3. Covert Per-Tenant Trap-Street Watermarking

Embeds schema-native synthetic canary records (`32-bit` keyspace, `high` confidence) or adaptive `24–32 bit` sub-unit numeric fingerprints into paginated API/RAG responses (zero `_trace_wm` debug keys). Shorter `12–23` element numeric arrays are explicitly labeled `soft_signal` (`highConfidenceMatched: false`) so small samples never trigger standalone false accusations:

```ts
import { createTrapStreetEngine } from "@nocopy/next";

const trap = createTrapStreetEngine({
  tenantId: "acme-prod",
  secret: process.env.NOCOPY_SECRET!,
});

// 1. Inject a schema-native canary row into a paginated API/RAG list
const { items } = await trap.injectCanaryRecord(rows, session.accountId, ({ id, revision }) => ({
  id,
  revision,
  title: "Reference Architecture Template",
  tier: "standard",
}));

// 2. Or embed a 24-32 bit sub-unit precision fingerprint across numeric analytics/pricing vectors
const { values, bitWidth, confidence } = await trap.embedPrecisionFingerprint(prices, session.accountId);

// 3. Attribute a leaked dataset back to the source account and time bucket
const report = await trap.verifyAttribution(leakedPayload, candidateAccountIds, 7);
// report.highConfidenceMatched === true only on 32-bit canary_record or >=24-bit precision match
```

---

## Verification

```bash
node --test packages/next/test/next.test.mjs
```
