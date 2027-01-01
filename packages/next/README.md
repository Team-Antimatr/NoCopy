# `@nocopy/next`

**Web Crypto Edge-native Next.js build hardening, tenant-scoped fail-open Edge Anti-Recon Middleware, and covert per-tenant Trap-Street watermarking.**

- **Edge & Workers Native:** Zero `node:*` imports — uses `globalThis.crypto.subtle` (Web Crypto API) so it runs natively on **Vercel Next.js Edge Runtime, Cloudflare Workers, Deno, Bun, and Node 20+**.

## 1. Zero-Latency Build Hardening (`next.config.ts`)

Strips `data-testid` / `data-cy` / `data-pendo-id` / Sentry tags and disables public production source maps at build time (`0 ms` runtime overhead, full CDN caching, `100%` WCAG `aria-*` preserved):

```ts
import { withNoCopy } from "@nocopy/next";

export default withNoCopy({
  reactStrictMode: true,
});
```

## 2. Tenant-Scoped Fail-Open Edge Anti-Recon (`middleware.ts`)

Detects stealth real-Chrome / CDP trial-account crawlers (`alextnetto/res`) via route-coverage sweeps, sequential numeric ID enumeration, and robotic cadence — even when they never touch `window.__re`, `.map`, or hidden DOM traps.

> **Important:** Always forward `decision.internalRequestHeaders` downstream to your origin using `applyInternalHeaders(request, decision)` inside `NextResponse.next({ request: { headers } })` — **never copy `x-nocopy-*` onto client HTTP response headers**, or attackers inspecting DevTools will immediately see they were flagged.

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

## 3. Covert Per-Tenant Trap-Street Watermarking

Embeds schema-native synthetic canary records (`32-bit` keyspace, `high` confidence) or adaptive `24–32 bit` sub-unit numeric fingerprints into paginated API/RAG responses (zero `_trace_wm` debug keys). Shorter `12–23` element arrays are explicitly labeled `soft_signal` so small samples never trigger false standalone accusations:

```ts
import { createTrapStreetEngine } from "@nocopy/next";

const trap = createTrapStreetEngine({
  tenantId: "acme-prod",
  secret: process.env.NOCOPY_SECRET!,
});

const { items } = await trap.injectCanaryRecord(rows, session.accountId, ({ id, revision }) => ({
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
