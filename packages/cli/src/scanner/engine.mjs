import { DIMENSIONS, RULES, SEVERITY_ORDER } from "./rules.mjs";
import { detectStack, walkProject } from "./walker.mjs";

export const CLI_VERSION = "0.1.0";

const SECRET_PATTERNS = [
  { label: "OpenAI API key", re: /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}\b/g },
  { label: "Stripe live secret key", re: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { label: "GitHub PAT", re: /\bgh[pousr]_[A-Za-z0-9]{24,}\b/g },
  { label: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: "Google/Firebase API key", re: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  {
    label: "Public env var referencing secret",
    re: /\b(?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|OPENAI_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET)\b/g,
  },
];

function stripComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

const QA_ATTR_RE =
  /\b(data-testid|data-test|data-cy|data-qa|data-pendo-id|data-sentry-component|data-sentry-source-file)\s*=/g;

const PAYWALL_CLIENT_RE =
  /\b(?:user|session|account|org|subscription)\.(?:plan|tier|subscription)\s*===?\s*['"](?:pro|enterprise|paid|team)['"]|\b(?:isPro|isEnterprise|hasProAccess|MAX_FREE_SNIPPETS|FREE_TIER_LIMIT)\b/g;

const CLIENT_PROMPT_RE =
  /\b(?:SYSTEM_PROMPT|systemPrompt|system_prompt)\s*[:=]|role\s*:\s*['"]system['"]|https:\/\/(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com)/g;

const CLIENT_PRICING_RE =
  /\b(?:unitRate|unit_rate|discountMultiplier|annualDiscount|marginRate|pricingTiers?|calculatePricing|underwritingScore)\b/g;

const SEMANTIC_FETCH_RE =
  /\b(?:fetch|new\s+WebSocket)\s*\(\s*[`'"](\/api\/(?:v\d+\/)?[a-z0-9_/-]+|wss?:\/\/[^`'"]+)[`'"]/gi;

const AUTH_SIGNAL_RE =
  /\b(?:getServerSession|getSession|auth\s*\(|requireAuth|requireSession|requireServerSession|currentUser|verifyToken|verifyJwt|x-entitlement-token|authorization)\b/i;

const RATE_LIMIT_SIGNAL_RE =
  /\b(?:rateLimit|ratelimit|Ratelimit|checkRateLimit|check_sliding_rate_limit|arcjet|nocopy|upstash|limiter|MAX_PAGE_SIZE|Math\.min\s*\()\b/i;

const AI_ROUTE_SIGNAL_RE =
  /\b(?:openai|anthropic|gemini|chat\.completions|messages\.create|streamText|generateText|SYSTEM_PROMPT|systemPrompt|llm|refactor)\b/i;

const PROMPT_GUARD_SIGNAL_RE =
  /\b(?:promptGuard|dlp|sanitizeOutput|tokenBudget|maxTokens|max_tokens|outputFilter|lakera|guardrail)\b/i;

const WATERMARK_SIGNAL_RE =
  /\b(?:watermark|trapStreet|trap_street|canary|deriveWatermark|_trace_wm|injectCanary)\b/i;

/**
 * Redact sensitive tokens in snippets so reports never leak raw customer secrets.
 */
export function redactSnippet(raw) {
  let out = String(raw || "").trim();
  if (out.length > 140) out = `${out.slice(0, 137)}...`;
  out = out.replace(/\b(sk-(?:proj-|live-)?|sk_live_|gh[pousr]_|AKIA|AIza)([A-Za-z0-9_-]{8,})\b/g, (_, prefix, body) => {
    const tail = body.slice(-4);
    return `${prefix}••••••${tail}`;
  });
  return out;
}

function lineNumberAt(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function lineTextAt(content, lineNum) {
  const lines = content.split(/\r?\n/);
  return (lines[lineNum - 1] || "").trim();
}

function makeFinding(ruleId, overrides) {
  const base = RULES[ruleId];
  return {
    ruleId: base.ruleId,
    dimension: base.dimension,
    severity: overrides.severity || base.severity,
    title: overrides.title || base.title,
    vector: base.vector,
    file: overrides.file,
    line: overrides.line || 1,
    snippet: redactSnippet(overrides.snippet || ""),
    summary: overrides.summary || base.summary,
    remediation: overrides.remediation || base.remediation,
    ...(base.fixExample ? { fixExample: base.fixExample } : {}),
  };
}

function isServerOnlyFile(relPath, content) {
  if (/^(?:src\/)?(?:app|pages)\/api\//.test(relPath)) return true;
  if (/(?:^|\/)(?:actions|server)\.[mc]?[jt]sx?$/.test(relPath)) return true;
  if (/^\s*['"]use server['"]/.test(content.slice(0, 120))) return true;
  if (/^(?:next|vite|tailwind|postcss|eslint)\.config\./.test(relPath)) return true;
  if (/^\.github\//.test(relPath)) return true;
  if (/(?:^|\/)(?:__tests__|tests?|spec)\//.test(relPath) || /\.(?:test|spec)\.[jt]sx?$/.test(relPath)) return true;
  return false;
}

function isClientFile(relPath, content, hasNextAppRouter) {
  if (isServerOnlyFile(relPath, content)) return false;
  if (/^\s*['"]use client['"]/.test(content.slice(0, 160))) return true;
  if (/^(?:public|static)\//.test(relPath) && /\.(?:js|mjs|html|htm)$/.test(relPath)) return true;
  if (!hasNextAppRouter && /\.(?:jsx|tsx|js|ts|html|htm)$/.test(relPath)) return true;
  if (hasNextAppRouter && /\.(?:jsx|tsx)$/.test(relPath) && /(?:useState|useEffect|onClick|window\.|document\.)/.test(content)) {
    return true;
  }
  return false;
}

function isCodeFile(ext) {
  return [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes(ext);
}

function isPublicOrBuiltPath(relPath) {
  return /^(?:public|static|dist|build|out|\.next\/static)\//.test(relPath);
}

function inspectBuildConfigs(files, findings) {
  const signals = {
    hasNextConfig: false,
    hasViteConfig: false,
    stripsReactTestIdsInProd: false,
    prodSourceMapsEnabled: false,
    hasCiPostureWorkflow: false,
  };

  for (const file of files) {
    if (/^next\.config\.[mc]?[jt]s$/.test(file.relPath)) {
      signals.hasNextConfig = true;
      const smMatch = /productionBrowserSourceMaps\s*:\s*true/.exec(file.content);
      if (smMatch) {
        signals.prodSourceMapsEnabled = true;
        const line = lineNumberAt(file.content, smMatch.index);
        findings.push(
          makeFinding("NC-D1-002", {
            file: file.relPath,
            line,
            snippet: lineTextAt(file.content, line),
          })
        );
      }
      if (/reactRemoveProperties\s*:\s*(?:true|\{)/.test(file.content)) {
        signals.stripsReactTestIdsInProd = true;
      }
    }

    if (/^vite\.config\.[mc]?[jt]s$/.test(file.relPath)) {
      signals.hasViteConfig = true;
      const viteSm = /sourcemap\s*:\s*(?:true|['"]inline['"])/.exec(file.content);
      if (viteSm) {
        signals.prodSourceMapsEnabled = true;
        const line = lineNumberAt(file.content, viteSm.index);
        findings.push(
          makeFinding("NC-D1-002", {
            file: file.relPath,
            line,
            snippet: lineTextAt(file.content, line),
          })
        );
      }
      if (/removeTestId|stripTestIds|reactRemoveProperties|nocopy/i.test(file.content)) {
        signals.stripsReactTestIdsInProd = true;
      }
    }

    if (/^\.github\/workflows\/.+\.ya?ml$/.test(file.relPath)) {
      if (/nocopy|cloneability|ip-posture|sarif/i.test(file.content)) {
        signals.hasCiPostureWorkflow = true;
      }
    }
  }

  return signals;
}

function computeDimensionRating(dimFindings) {
  if (!dimFindings.length) return "low";
  let maxRank = 1;
  for (const f of dimFindings) {
    maxRank = Math.max(maxRank, SEVERITY_ORDER[f.severity] || 1);
  }
  if (maxRank >= 4) return "critical";
  if (maxRank === 3) return "high";
  if (maxRank === 2) return "moderate";
  return "low";
}

function computeEffortBand(dimensions, findings) {
  const byId = Object.fromEntries(dimensions.map((d) => [d.id, d.rating]));
  const p0GateTriggered =
    byId.D1 === "critical" || byId.D2 === "critical" || byId.D4 === "critical";

  if (p0GateTriggered) {
    return { effortBand: "Automated < 1 hr extraction", p0GateTriggered: true };
  }

  const coreDims = ["D1", "D2", "D3", "D4", "D5"].map((id) => byId[id]);
  const highCount = coreDims.filter((r) => r === "high" || r === "critical").length;
  const modCount = coreDims.filter((r) => r === "moderate").length;

  if (highCount >= 2 || findings.filter((f) => f.severity === "high").length >= 3) {
    return { effortBand: "Scripted recon exposed", p0GateTriggered: false };
  }
  if (highCount >= 1 || modCount >= 2) {
    return { effortBand: "Partial surface exposed", p0GateTriggered: false };
  }
  return { effortBand: "Blocked (manual rebuild required)", p0GateTriggered: false };
}

/**
 * Run a 100% local Zero-Source-Retention Cloneability & IP Exposure scan.
 */
export function scanProject(targetDir) {
  const started = performance.now();
  const { rootDir, files, totalBytes } = walkProject(targetDir);
  const { projectName, stack } = detectStack(rootDir, files);
  const hasNextAppRouter = stack.includes("Next.js (App Router)");

  const findings = [];
  const configSignals = inspectBuildConfigs(files, findings);

  const apiFiles = [];
  let hasServerWatermark = false;
  let hasServerActionsOrAuth = false;
  let qaAttrFiles = 0;

  for (const file of files) {
    const rel = file.relPath;
    const content = file.content;

    // ── D1: Public .map source maps & exposed API schemas ──
    if (file.name.toLowerCase().endsWith(".map") && isPublicOrBuiltPath(rel)) {
      findings.push(
        makeFinding("NC-D1-001", {
          file: rel,
          line: 1,
          snippet: `${rel} (${file.size} bytes)`,
        })
      );
      continue;
    }

    if (
      isPublicOrBuiltPath(rel) &&
      /(?:^|\/)(?:openapi|swagger)\.(?:json|ya?ml)$|\.graphql$/i.test(rel)
    ) {
      findings.push(
        makeFinding("NC-D1-005", {
          file: rel,
          line: 1,
          snippet: `Public API blueprint exposed at ${rel}`,
        })
      );
    }

    if (!content) continue;

    if (isPublicOrBuiltPath(rel) && /\.(?:js|mjs|css)$/.test(rel)) {
      const smUrl = /\/\/[#@]\s*sourceMappingURL=.+|\/\*[#@]\s*sourceMappingURL=[\s\S]*?\*\//.exec(content);
      if (smUrl) {
        const line = lineNumberAt(content, smUrl.index);
        findings.push(
          makeFinding("NC-D1-003", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }

      // Wakaru readability heuristic on built public JS files
      if (/\.(?:js|mjs)$/.test(rel) && content.length > 400) {
        const lines = content.split(/\r?\n/);
        const avgLineLen = content.length / Math.max(1, lines.length);
        if (lines.length > 15 && avgLineLen < 120) {
          findings.push(
            makeFinding("NC-D1-006", {
              file: rel,
              line: 1,
              snippet: `Unminified public script (${lines.length} lines, avg ${Math.round(avgLineLen)} chars/line)`,
            })
          );
        }
      }
    }

    // GraphQL introspection enabled in code
    if (isCodeFile(file.ext)) {
      const introMatch = /introspection\s*:\s*true/.exec(content);
      if (introMatch) {
        const line = lineNumberAt(content, introMatch.index);
        findings.push(
          makeFinding("NC-D1-005", {
            file: rel,
            line,
            title: "GraphQL introspection explicitly enabled",
            snippet: lineTextAt(content, line),
          })
        );
      }
    }

    const serverOnly = isServerOnlyFile(rel, content);
    const clientSide = isClientFile(rel, content, hasNextAppRouter);

    if (serverOnly && (/^\s*['"]use server['"]/.test(content.slice(0, 120)) || AUTH_SIGNAL_RE.test(content))) {
      hasServerActionsOrAuth = true;
    }

    // ── D1: Hardcoded secrets / sensitive NEXT_PUBLIC_* vars in client/public files ──
    if (!/(?:^|\/)(?:__tests__|tests?)\//.test(rel) && (clientSide || isPublicOrBuiltPath(rel) || file.name.startsWith(".env"))) {
      for (const pat of SECRET_PATTERNS) {
        pat.re.lastIndex = 0;
        const m = pat.re.exec(content);
        if (m) {
          const line = lineNumberAt(content, m.index);
          findings.push(
            makeFinding("NC-D1-004", {
              file: rel,
              line,
              title: `${pat.label} exposed in client/public file`,
              snippet: lineTextAt(content, line),
            })
          );
          break;
        }
      }
    }

    // ── D2: Client-Side IP Density (Paywalls, LLM Prompts, Pricing Math) ──
    if (clientSide && isCodeFile(file.ext)) {
      PAYWALL_CLIENT_RE.lastIndex = 0;
      const pw = PAYWALL_CLIENT_RE.exec(content);
      if (pw) {
        const line = lineNumberAt(content, pw.index);
        findings.push(
          makeFinding("NC-D2-001", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }

      CLIENT_PROMPT_RE.lastIndex = 0;
      const pr = CLIENT_PROMPT_RE.exec(content);
      if (pr) {
        const line = lineNumberAt(content, pr.index);
        findings.push(
          makeFinding("NC-D2-002", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }

      CLIENT_PRICING_RE.lastIndex = 0;
      const formulaMatches = [...content.matchAll(CLIENT_PRICING_RE)];
      if (formulaMatches.length >= 2 || (formulaMatches.length === 1 && /0\.\d{2}|seats\s*[<>=]/.test(content))) {
        const line = lineNumberAt(content, formulaMatches[0].index);
        findings.push(
          makeFinding("NC-D2-003", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }
    }

    // ── D3: Behavioral Recon Surface (RES QA selectors, unguarded fetch, semantic CSS) ──
    if ((file.ext === ".tsx" || file.ext === ".jsx" || file.ext === ".html" || file.ext === ".htm") && !serverOnly) {
      QA_ATTR_RE.lastIndex = 0;
      const qaMatches = [...content.matchAll(QA_ATTR_RE)];
      if (qaMatches.length > 0 && !configSignals.stripsReactTestIdsInProd) {
        qaAttrFiles++;
        const line = lineNumberAt(content, qaMatches[0].index);
        findings.push(
          makeFinding("NC-D3-001", {
            file: rel,
            line,
            title: `${qaMatches.length} unstripped QA/telemetry selector${qaMatches.length > 1 ? "s" : ""} (${qaMatches[0][1]})`,
            snippet: lineTextAt(content, line),
          })
        );
      }
    }

    if (clientSide && isCodeFile(file.ext)) {
      SEMANTIC_FETCH_RE.lastIndex = 0;
      const fetchMatch = SEMANTIC_FETCH_RE.exec(content);
      if (fetchMatch && !/nocopy|opaqueRpc|__shield/i.test(content)) {
        const line = lineNumberAt(content, fetchMatch.index);
        findings.push(
          makeFinding("NC-D3-002", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }
    }

    if (file.ext === ".css" || file.ext === ".scss") {
      const cssToken = /--(pricing-tier|pro-feature|pro-badge|entitlement|paywall)[a-z0-9-]*\s*:/i.exec(content);
      if (cssToken) {
        const line = lineNumberAt(content, cssToken.index);
        findings.push(
          makeFinding("NC-D3-003", {
            file: rel,
            line,
            snippet: lineTextAt(content, line),
          })
        );
      }
    }

    // ── D4 & D5: Next.js / Web API Route Inspection ──
    const isApiRoute =
      /^(?:src\/)?app\/api\/.+\/route\.[mc]?[jt]s$/.test(rel) ||
      /^(?:src\/)?pages\/api\/.+\.[mc]?[jt]s$/.test(rel);

    if (isApiRoute) {
      apiFiles.push(file);
      const codeOnly = stripComments(content);
      if (WATERMARK_SIGNAL_RE.test(codeOnly)) {
        hasServerWatermark = true;
      }
      const isExemptRoute = /\/(?:health|ping|status|auth|webhooks?)\//i.test(rel);
      if (!isExemptRoute) {
        const hasAuth = AUTH_SIGNAL_RE.test(codeOnly);
        const hasRateLimit = RATE_LIMIT_SIGNAL_RE.test(codeOnly);
        const isAiRoute = /\/(?:ai|llm|chat|rag|refactor|generate|completion)/i.test(rel) || AI_ROUTE_SIGNAL_RE.test(codeOnly);
        const isEnumRoute =
          /\[[^\]]+\]/.test(rel) ||
          /(?:searchParams\.get|query\[|query\.)\s*\(?['"]?(?:page|offset|limit|cursor)/i.test(codeOnly);

        if (!hasAuth) {
          const handlerMatch = /export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+default/.exec(content);
          const line = handlerMatch ? lineNumberAt(content, handlerMatch.index) : 1;
          findings.push(
            makeFinding("NC-D4-001", {
              file: rel,
              line,
              snippet: lineTextAt(content, line) || rel,
            })
          );
        }

        if (isEnumRoute && !hasRateLimit) {
          findings.push(
            makeFinding("NC-D4-002", {
              file: rel,
              line: 1,
              snippet: `Dynamic/paginated API route without rate limit or page-size clamp: ${rel}`,
            })
          );
        }

        if (isAiRoute && (!hasRateLimit || !PROMPT_GUARD_SIGNAL_RE.test(codeOnly))) {
          findings.push(
            makeFinding("NC-D4-003", {
              file: rel,
              line: 1,
              snippet: `AI/LLM endpoint missing token budget or prompt-leak guardrail: ${rel}`,
            })
          );
        }
      }
    } else if (serverOnly && WATERMARK_SIGNAL_RE.test(stripComments(content))) {
      hasServerWatermark = true;
    }
  }

  // ── D5: Project-Level Provenance & DTSA Reasonable Measures ──
  if (apiFiles.length > 0 && !hasServerWatermark) {
    findings.push(
      makeFinding("NC-D5-001", {
        file: apiFiles[0].relPath,
        line: 1,
        snippet: `${apiFiles.length} API route(s) scanned; 0 per-tenant Trap-Street canaries detected`,
      })
    );
  }

  if (!configSignals.hasCiPostureWorkflow) {
    findings.push(
      makeFinding("NC-D5-002", {
        file: ".github/workflows/",
        line: 1,
        snippet: "No automated CI IP-posture workflow detected (run `nocopy init`)",
      })
    );
  }

  // Sort findings: Critical -> High -> Moderate -> Low, then by dimension & file
  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const dimDiff = a.dimension.localeCompare(b.dimension);
    if (dimDiff !== 0) return dimDiff;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });

  const counts = { critical: 0, high: 0, moderate: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;

  const dimensions = DIMENSIONS.map((dim) => {
    if (dim.id === "D6") {
      const d2CritOrHigh = findings.some((f) => f.dimension === "D2" && (f.severity === "critical" || f.severity === "high"));
      const rating = d2CritOrHigh || !hasServerActionsOrAuth ? "high" : apiFiles.length > 0 ? "moderate" : "low";
      const advisory =
        rating === "high"
          ? "Core logic sits on the client or lacks server-only differentiation. Technical shielding buys time, but clean-room UI clones remain legal/feasible — move workflows server-side and build data/switching-cost moats."
          : "Proprietary logic is anchored behind server boundaries. Pair technical posture with proprietary data loops, workflow lock-in, and documented DTSA measures.";
      return {
        ...dim,
        rating,
        findingCount: 0,
        advisory,
      };
    }

    const dimFindings = findings.filter((f) => f.dimension === dim.id);
    return {
      ...dim,
      rating: computeDimensionRating(dimFindings),
      findingCount: dimFindings.length,
    };
  });

  const { effortBand, p0GateTriggered } = computeEffortBand(dimensions, findings);
  const durationMs = Math.max(1, Math.round((performance.now() - started) * 10) / 10);

  return {
    version: CLI_VERSION,
    meta: {
      targetDir: rootDir,
      projectName,
      stack,
      filesScanned: files.length,
      bytesScanned: totalBytes,
      durationMs,
      scannedAt: new Date().toISOString(),
      zeroSourceRetention: true,
      configSignals: {
        ...configSignals,
        qaAttrFiles,
      },
    },
    effortBand,
    p0GateTriggered,
    dimensions,
    findings,
    counts,
  };
}

/**
 * Compare an unprotected baseline project against its hardened counterpart.
 */
export function compareProjects(beforeDir, afterDir) {
  const before = scanProject(beforeDir);
  const after = scanProject(afterDir);

  const afterKeyCounts = new Map();
  for (const f of after.findings) {
    afterKeyCounts.set(f.ruleId, (afterKeyCounts.get(f.ruleId) || 0) + 1);
  }

  const beforeRuleIds = new Set(before.findings.map((f) => f.ruleId));
  const afterRuleIds = new Set(after.findings.map((f) => f.ruleId));
  const resolvedRuleIds = [...beforeRuleIds].filter((id) => !afterRuleIds.has(id)).sort();

  const resolvedCount = Math.max(0, before.findings.length - after.findings.length);
  const remainingCount = after.findings.length;
  const newCount = [...afterRuleIds].filter((id) => !beforeRuleIds.has(id)).length;

  return {
    before,
    after,
    resolvedCount,
    remainingCount,
    newCount,
    resolvedRuleIds,
  };
}
