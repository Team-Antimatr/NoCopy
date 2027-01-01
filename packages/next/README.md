# `@nocopy/next`

**Zero-dependency Next.js build hardening, tenant-scoped fail-open Edge Anti-Recon Middleware, and covert per-tenant Trap-Street watermarking.**

## 1. Zero-Latency Build Hardening (`next.config.ts`)

Strips `data-testid` / `data-cy` / `data-pendo-id` / Sentry tags and disables public production source maps at build time (`0 ms` runtime overhead, full CDN caching, `100%` WCAG `aria-*` preserved):

```ts
import { withNoCopy } from "@nocopy/next";

export default withNoCopy({
  reactStrictMode: true,
});
```

## 2. Tenant-Scoped Fail-Open Edge Anti-Recon (`middleware.ts`)

Detects stealth real-Chrome / CDP trial-account crawlers (`alextnetto/res`) via route-coverage sweeps, sequential numeric ID enumeration, and robotic cadence — even if they never touch `window.__re`, `.map`, or hidden DOM traps. Scopes keys per `tenantId` + authenticated account or exact `/32` IP (preventing cross-tenant bleed and `/24` corporate NAT collateral damage) with a hard `5 ms` fail-open circuit breaker:

```ts
import { NextResponse } from "next/server";
import { createNoCopyEdgeShield } from "@nocopy/next";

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
  const res = NextResponse.next();
  for (const [k, v] of Object.entries(decision.headers)) res.headers.set(k, v);
  return res;
}
```

## 3. Covert Per-Tenant Trap-Street Watermarking

Embeds schema-native synthetic canary records or 12-bit sub-unit numeric fingerprints into paginated API/RAG responses (no telltale `_trace_wm` debug keys) and verifies leaked copies back to the exact source account:

```ts
import { createTrapStreetEngine } from "@nocopy/next";

const trap = createTrapStreetEngine({
  tenantId: "acme-prod",
  secret: process.env.NOCOPY_SECRET!,
});

const { items } = trap.injectCanaryRecord(rows, session.accountId, ({ id, revision }) => ({
  id,
  revision,
  title: "Reference Architecture Template",
  tier: "standard",
}));
```

## Verification

```bash
node --test packages/next/test/next.test.mjs
```
