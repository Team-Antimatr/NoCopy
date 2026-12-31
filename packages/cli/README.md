# `@nocopy/cli`

**Zero-Source-Retention Cloneability & IP Exposure Scanner for Next.js, Vite, React, and Web APIs.**

Runs 100% locally in your terminal or CI runner with **zero runtime npm dependencies** and **zero network egress** — your source code never leaves your machine.

---

## What It Audits (`D1–D6`)

| Dim | Coverage | Target Threat Vectors |
| :---: | :--- | :--- |
| **D1** | Public `.map` files, `productionBrowserSourceMaps`, inline `sourceMappingURL`, hardcoded secrets & `NEXT_PUBLIC_*`/`VITE_*` secret refs, exposed OpenAPI/GraphQL schemas, unminified public scripts | `morluto/rea` static source & credential recovery |
| **D2** | Client-side paywall gates (`user.plan === "pro"`), browser-bundled LLM system prompts/provider calls, client pricing/discount/margin math (automatically excludes `"use server"` & API routes) | `morluto/rea` + `alextnetto/res` logic extraction |
| **D3** | Unstripped `data-testid`/`data-cy`/`data-pendo-id`/`data-sentry-component` selectors (auto-cleared when `compiler.reactRemoveProperties` is configured), raw global `fetch`/`WebSocket` on semantic paths, semantic CSS tokens | `alextnetto/res` DOM, token & API-shape mapping |
| **D4** | Comment-stripped Next.js API route inspection for missing auth/session checks, unconstrained `[id]`/paginated enumeration, and AI endpoints missing token budgets or prompt-leak DLP | *Meta v. Bright Data* logged-off scraping & LLM distillation |
| **D5** | Per-tenant Trap-Street / canary watermarking presence and automated CI posture workflows | Clean-room attribution & DTSA / EU Trade Secrets readiness |
| **D6** | Non-technical scope boundary advisory highlighting what client-side/runtime hardening cannot stop | Functional clean-room rebuild limits |

---

## Quickstart (Zero `npm install` Required)

Requires **Node.js 20+**:

```bash
# Audit any Next.js, Vite, or Web repository locally
node packages/cli/bin/nocopy.mjs scan ./path/to/app

# Export a self-contained dark Executive HTML report + SARIF 2.1.0 and gate CI on Critical leaks
node packages/cli/bin/nocopy.mjs scan ./benchapp/unprotected \
  --html nocopy-audit.html \
  --sarif nocopy-posture.sarif \
  --fail-on critical

# Compare Before vs. After hardening delta
node packages/cli/bin/nocopy.mjs compare ./benchapp/unprotected ./benchapp/hardened \
  --html nocopy-delta.html

# Scaffold a GitHub Actions workflow + zero-latency next.config.ts snippet
node packages/cli/bin/nocopy.mjs init . --write

# List all D1–D5 rules
node packages/cli/bin/nocopy.mjs rules
```

### Sample `compare` Output (`benchapp/unprotected` vs. `benchapp/hardened`)

```text
╭────────────────────────────────────────────────────────────────────────────╮
│ ◆ NoCopy  Before vs. After Hardening Comparison   100% LOCAL · ZERO-UPLOAD │
╰────────────────────────────────────────────────────────────────────────────╯
  Before: benchapp-unprotected (17 findings)  →  After: benchapp-hardened (0 findings)
  Extraction Posture:  Automated < 1 hr extraction   ━━▶   Blocked (manual rebuild required)
  Delta:  17/17 static & API leaks eliminated · 0 remaining
```

---

## Programmatic API

```js
import {
  compareProjects,
  renderHtmlReport,
  renderSarifReport,
  scanProject,
} from "./src/index.mjs";

const audit = scanProject("../../benchapp/unprotected");
const sarifJson = renderSarifReport(audit);

const delta = compareProjects("../../benchapp/unprotected", "../../benchapp/hardened");
const html = renderHtmlReport(delta.before, delta);
```

Full TypeScript declarations ship in [`src/types.d.ts`](src/types.d.ts).

---

## Verification

```bash
node --test packages/cli/test/cli.test.mjs
```
