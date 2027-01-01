/**
 * Pure-Node shift-left code-audit and client-to-server split helpers for @nocopy/mcp.
 * Zero network egress; reuses @nocopy/cli scanner engine locally in memory.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  CLI_VERSION,
  NEXT_CONFIG_SNIPPET,
  RULES,
  compareProjects,
  scanProject,
} from "../../cli/src/index.mjs";

export const MCP_SERVER_INFO = {
  name: "nocopy-mcp",
  version: CLI_VERSION,
};

/**
 * Audit a single virtual file or code snippet strictly in memory / ephemeral temp dir.
 * Temp folder is always deleted immediately in a finally block (Zero-Source-Retention).
 */
export function auditCodeSnippet(filename, code) {
  const safeRel = String(filename || "app/component.tsx")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/\.\./g, "");
  const cleanRel = safeRel || "app/component.tsx";

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "nocopy-mcp-"));
  try {
    // Provide minimal Next.js marker so App Router client/server boundaries resolve accurately
    fs.writeFileSync(
      path.join(tmpRoot, "package.json"),
      JSON.stringify({ name: "mcp-snippet", dependencies: { next: "15.1.0", react: "19.0.0" } }),
      "utf8"
    );
    const fullPath = path.join(tmpRoot, cleanRel);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, String(code || ""), "utf8");

    const scan = scanProject(tmpRoot);
    // Filter out project-level D5 workflow notice on single-file checks so agent feedback stays focused
    const focusedFindings = scan.findings.filter((f) => f.ruleId !== "NC-D5-002");
    const counts = { critical: 0, high: 0, moderate: 0, low: 0 };
    for (const f of focusedFindings) counts[f.severity]++;

    return {
      file: cleanRel,
      zeroSourceRetention: true,
      extractionPosture:
        focusedFindings.length === 0
          ? "Blocked (manual rebuild required)"
          : scan.effortBand,
      findingCount: focusedFindings.length,
      counts,
      findings: focusedFindings.map((f) => ({
        ruleId: f.ruleId,
        dimension: f.dimension,
        severity: f.severity,
        title: f.title,
        vector: f.vector,
        line: f.line,
        snippet: f.snippet,
        remediation: f.remediation,
        ...(f.fixExample ? { fixExample: f.fixExample } : {}),
      })),
    };
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

/**
 * Inspect a leaky client component and generate a concrete Next.js Server Action split plan.
 */
export function suggestClientServerSplit(filename, code) {
  const audit = auditCodeSnippet(filename, code);
  const src = String(code || "");
  const dir = path.posix.dirname(audit.file);
  const base = path.posix.basename(audit.file).replace(/\.[^.]+$/, "");
  const actionsPath = dir === "." ? "actions.ts" : `${dir}/actions.ts`;

  const leakedConcerns = [];
  if (audit.findings.some((f) => f.ruleId === "NC-D2-001")) {
    leakedConcerns.push("Plan/entitlement check (`user.plan === 'pro'`) -> evaluate in a React Server Component or Server Action.");
  }
  if (audit.findings.some((f) => f.ruleId === "NC-D2-002")) {
    leakedConcerns.push("LLM system prompt or direct provider call -> move prompt template and SDK call into a server-only Route Handler or Server Action.");
  }
  if (audit.findings.some((f) => f.ruleId === "NC-D2-003")) {
    leakedConcerns.push("Pricing/discount/margin math -> compute quote server-side in a Server Action and return only final display totals.");
  }
  if (audit.findings.some((f) => f.ruleId === "NC-D1-004")) {
    leakedConcerns.push("Secret or `NEXT_PUBLIC_*` credential -> rotate credential and read `process.env.<SECRET>` exclusively on the server.");
  }
  if (audit.findings.some((f) => f.ruleId === "NC-D3-001")) {
    leakedConcerns.push("Unstripped QA selectors (`data-testid`, `data-pendo-id`) -> configure `compiler.reactRemoveProperties` in `next.config.ts` (keep `aria-*`).");
  }

  const hasPricing = /unitRate|discount|margin|seats|pricing/i.test(src);
  const hasPrompt = /SYSTEM_PROMPT|systemPrompt|openai|anthropic/i.test(src);

  const serverTemplate = hasPrompt
    ? `"use server";\n\nimport { requireServerSession } from "@/lib/auth";\n\nconst SYSTEM_PROMPT = process.env.PROPRIETARY_SYSTEM_PROMPT!;\n\nexport async function runProtectedWorkflow(inputId: string) {\n  const session = await requireServerSession();\n  if (!session || session.plan !== "pro") {\n    throw new Error("Upgrade required");\n  }\n  // Execute LLM call + token budget + outbound prompt DLP strictly on the server\n  return { ok: true, inputId, status: "executed_server_side" };\n}\n`
    : hasPricing
    ? `"use server";\n\nexport async function calculateServerQuote(seats: number, annual: boolean) {\n  const safeSeats = Math.max(1, Math.min(500, Math.floor(seats || 1)));\n  // Keep tier curves, discount multipliers, and margins strictly server-side\n  const unitRate = safeSeats < 10 ? 29 : safeSeats < 50 ? 24 : 19;\n  const monthlyTotal = Math.round(safeSeats * unitRate * (annual ? 0.82 : 1) * 100) / 100;\n  return { seats: safeSeats, annual, monthlyTotal };\n}\n`
    : `"use server";\n\nimport { requireServerSession } from "@/lib/auth";\n\nexport async function executeProtectedAction(payload: Record<string, unknown>) {\n  const session = await requireServerSession();\n  if (!session) throw new Error("Unauthorized");\n  return { ok: true, actor: session.userId, payloadKeys: Object.keys(payload) };\n}\n`;

  const clientTemplate = `"use client";\n\nimport { useState, useTransition } from "react";\nimport { ${hasPrompt ? "runProtectedWorkflow" : hasPricing ? "calculateServerQuote" : "executeProtectedAction"} } from "./actions";\n\nexport function ${base || "ProtectedFeature"}() {\n  const [pending, startTransition] = useTransition();\n  const [result, setResult] = useState<unknown>(null);\n\n  function handleAction() {\n    startTransition(async () => {\n      const res = await ${hasPrompt ? 'runProtectedWorkflow("item_1")' : hasPricing ? "calculateServerQuote(10, true)" : "executeProtectedAction({})"};\n      setResult(res);\n    });\n  }\n\n  return (\n    <section aria-label="${base || "Protected"} workspace">\n      <button type="button" disabled={pending} onClick={handleAction}>\n        {pending ? "Processing..." : "Run Action"}\n      </button>\n      {result ? <pre>{JSON.stringify(result, null, 2)}</pre> : null}\n    </section>\n  );\n}\n`;

  return {
    file: audit.file,
    requiresSplit: leakedConcerns.length > 0,
    leakedConcerns,
    recommendedFiles: [
      { path: actionsPath, role: "server_action", template: serverTemplate },
      { path: audit.file, role: "thin_client", template: clientTemplate },
    ],
    buildHardeningSnippet: NEXT_CONFIG_SNIPPET,
    auditSummary: {
      findingCount: audit.findingCount,
      extractionPosture: audit.extractionPosture,
    },
  };
}

export function getGuardrailRules() {
  return {
    version: CLI_VERSION,
    zeroSourceRetention: true,
    rules: [
      "Never place paywall checks (`user.plan === 'pro'`), pricing curves, margin formulas, or LLM system prompts inside `'use client'` files.",
      "Never prefix secrets, service-role keys, or AI provider keys with `NEXT_PUBLIC_` or `VITE_`.",
      "Set `productionBrowserSourceMaps: false` and `compiler.reactRemoveProperties` in `next.config.ts` (preserving WCAG `aria-*` attributes).",
      "Require authenticated clickwrap sessions and per-account rate/token limits on high-value API routes (`app/api/**/route.ts`).",
      "Embed covert, schema-native per-tenant Trap-Street canaries in paginated data/RAG responses instead of obvious `_trace_wm` debug keys.",
    ],
    nextConfigTemplate: NEXT_CONFIG_SNIPPET,
    ruleCatalogCount: Object.keys(RULES).length,
  };
}

export { compareProjects, scanProject };
