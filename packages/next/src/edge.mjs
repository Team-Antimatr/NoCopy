/**
 * Sub-2ms, tenant-scoped, fail-open Edge Anti-Recon Middleware SDK.
 *
 * Uses Web Crypto API (zero node:* imports) for native compatibility with
 * Vercel Next.js Edge Runtime, Cloudflare Workers, and Node 20+.
 *
 * Security design:
 *   - Scopes every risk key strictly by tenantId + (authenticated accountId OR exact /32 IP)
 *     so zero cross-tenant bleed and zero /24 corporate NAT collateral damage occur.
 *   - Emits `internalRequestHeaders` (NEVER client response headers) + `applyInternalHeaders()`
 *     helper that strips spoofed inbound `x-nocopy-*` headers before forwarding downstream.
 *   - Progressive rollout: SHADOW -> SILENT_CANARY -> ADAPTIVE_ENFORCE with fail-open circuit breaker.
 */

import { createHmacSigner } from "./crypto.mjs";

const STATIC_EXT_RE = /\.(?:css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$/i;
const NUMERIC_SEG_RE = /\/(\d+)(?=\/|$)/g;
const ENUM_PARAMS = ["id", "page", "offset", "cursor", "limit", "skip", "item", "product"];

export class MemoryReconStore {
  constructor() {
    this._map = new Map();
  }

  get(key) {
    const entry = this._map.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this._map.delete(key);
      return null;
    }
    return entry.value;
  }

  set(key, value, ttlSeconds) {
    this._map.set(key, {
      value,
      expiresAt: Date.now() + Math.max(1, ttlSeconds) * 1000,
    });
  }

  clear() {
    this._map.clear();
  }
}

function extractClientIp(request) {
  const xff = request.headers.get("x-forwarded-for") || "";
  if (xff.trim()) return xff.split(",")[0].trim();
  const realIp = request.headers.get("x-real-ip") || request.headers.get("cf-connecting-ip") || "";
  return realIp.trim() || "127.0.0.1";
}

function extractEnumSignature(pathname, search) {
  if (STATIC_EXT_RE.test(pathname) || /\.(?:js|mjs)$/i.test(pathname)) return null;

  const numMatches = [...pathname.matchAll(NUMERIC_SEG_RE)].map((m) => m[1]);
  if (numMatches.length > 0) {
    const tmpl = pathname.replace(NUMERIC_SEG_RE, "/{n}");
    return { tmpl, token: numMatches.join("/") };
  }

  if (search) {
    const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
    for (const key of ENUM_PARAMS) {
      const v = params.get(key);
      if (v && /^\d+$/.test(v)) {
        return { tmpl: `${pathname}?${key}={n}`, token: v };
      }
    }
  }
  return null;
}

function withTimeout(promise, timeoutMs) {
  let timer;
  return Promise.race([
    Promise.resolve(promise).finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("nocopy_store_timeout")), timeoutMs);
    }),
  ]);
}

/**
 * Clone incoming request headers for `NextResponse.next({ request: { headers } })`,
 * stripping any untrusted client-supplied `x-nocopy-*` headers before attaching
 * verified server-internal decision headers. Never copy these onto client responses.
 */
export function applyInternalHeaders(request, decision) {
  const nextHeaders = new Headers(request.headers);
  for (const key of [...nextHeaders.keys()]) {
    if (key.toLowerCase().startsWith("x-nocopy-")) {
      nextHeaders.delete(key);
    }
  }
  const internal = (decision && decision.internalRequestHeaders) || {};
  for (const [k, v] of Object.entries(internal)) {
    nextHeaders.set(k, String(v));
  }
  return nextHeaders;
}

export function createNoCopyEdgeShield(options) {
  if (!options || !options.tenantId || !options.secret) {
    throw new Error("createNoCopyEdgeShield requires 'tenantId' and 'secret'.");
  }

  const {
    tenantId,
    secret,
    mode = "SILENT_CANARY",
    timeoutMs = 5,
    windowSeconds = 120,
    ttlSeconds = 1800,
    routeCrawlThreshold = 8,
    enumThreshold = 6,
    store = new MemoryReconStore(),
    getAccountId = (req) =>
      req.headers.get("x-account-id") ||
      req.headers.get("x-user-id") ||
      req.headers.get("authorization") ||
      null,
  } = options;

  const hmacHex = createHmacSigner(secret);

  async function evaluate(request, nowMs = Date.now()) {
    const started = performance.now();
    const url = new URL(request.url);
    const pathname = url.pathname || "/";
    const query = url.search || "";

    const rawAccount = getAccountId(request);
    const identityScope = rawAccount ? "account" : "ip32";
    const ip32 = extractClientIp(request);
    const ua = (request.headers.get("user-agent") || "").toLowerCase().slice(0, 200);

    // Strictly tenant-scoped key: zero cross-tenant bleed and exact /32 IP (never broad /24 NAT blocking)
    const identityMaterial = rawAccount
      ? `tenant=${tenantId}|acct=${rawAccount}`
      : `tenant=${tenantId}|ip32=${ip32}|ua=${ua}`;

    try {
      const stateKey = `nc:${await hmacHex(identityMaterial, 24)}`;
      const existing = await withTimeout(store.get(stateKey), timeoutMs);
      const cutoff = nowMs - windowSeconds * 1000;
      const priorEvents =
        existing && Array.isArray(existing.events)
          ? existing.events.filter((ev) => ev.ts >= cutoff)
          : [];
      const events = [
        ...priorEvents,
        { ts: nowMs, path: pathname.slice(0, 200), query: query.slice(0, 200) },
      ].slice(-60);

      let riskScore = existing ? Math.max(0, existing.riskScore - 2) : 0;
      const signals = [];

      // 1. Stealth trial-recon breadth (distinct non-static routes visited in rolling window)
      const distinctRoutes = new Set(
        events
          .filter((ev) => !STATIC_EXT_RE.test(ev.path) && !/\.(?:js|mjs)$/i.test(ev.path))
          .map((ev) => ev.path)
      );
      if (distinctRoutes.size >= routeCrawlThreshold) {
        riskScore = Math.min(100, riskScore + 45);
        signals.push(`trial_route_sweep:${distinctRoutes.size}`);
      } else if (distinctRoutes.size >= Math.max(4, Math.floor(routeCrawlThreshold * 0.6))) {
        riskScore = Math.min(100, riskScore + 20);
        signals.push(`elevated_route_breadth:${distinctRoutes.size}`);
      }

      // 2. Sequential numeric ID / pagination enumeration (catches paced real-Chrome crawlers)
      const enumBuckets = new Map();
      for (const ev of events) {
        const sig = extractEnumSignature(ev.path, ev.query);
        if (sig) {
          if (!enumBuckets.has(sig.tmpl)) enumBuckets.set(sig.tmpl, new Set());
          enumBuckets.get(sig.tmpl).add(sig.token);
        }
      }
      const currSig = extractEnumSignature(pathname, query);
      if (currSig) {
        const count = (enumBuckets.get(currSig.tmpl) || new Set()).size;
        if (count >= enumThreshold) {
          riskScore = Math.min(100, riskScore + 65);
          signals.push(`sequential_enumeration:${currSig.tmpl}:${count}`);
        } else if (count >= Math.max(3, Math.floor(enumThreshold * 0.55))) {
          riskScore = Math.min(100, riskScore + 30);
          signals.push(`early_enumeration:${currSig.tmpl}:${count}`);
        }
      }

      // 3. Low-jitter robotic cadence (tight inter-arrival stddev on non-static requests)
      const nonStatic = events.filter((ev) => !STATIC_EXT_RE.test(ev.path));
      if (nonStatic.length >= 6) {
        const tail = nonStatic.slice(-6);
        const deltas = [];
        for (let i = 1; i < tail.length; i++) deltas.push(tail[i].ts - tail[i - 1].ts);
        if (deltas.every((d) => d >= 300 && d <= 5000)) {
          const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
          const variance = deltas.reduce((acc, d) => acc + (d - mean) ** 2, 0) / deltas.length;
          const stddev = Math.sqrt(variance);
          if (stddev < 45) {
            riskScore = Math.min(100, riskScore + 35);
            signals.push(`robotic_cadence_jitter:${Math.round(stddev)}ms`);
          }
        }
      }

      // 4. Sensitive artifact probing (.map, .env, .git)
      if (/(?:\.map|\/\.env|\/\.git)$/i.test(pathname)) {
        riskScore = Math.min(100, riskScore + 55);
        signals.push("artifact_probe");
      }

      await withTimeout(
        store.set(stateKey, { events, riskScore, updatedAt: nowMs }, ttlSeconds),
        timeoutMs
      );

      let tier = "clean";
      if (riskScore >= 85) tier = "enforce";
      else if (riskScore >= 65) tier = "canary";
      else if (riskScore >= 35) tier = "watch";

      let action = "allow";
      if (mode === "SILENT_CANARY" && (tier === "canary" || tier === "enforce")) {
        action = "canary";
      } else if (mode === "ADAPTIVE_ENFORCE") {
        if (tier === "enforce") action = "throttle";
        else if (tier === "canary") action = "canary";
      }

      // Strictly internal request headers forwarded downstream via NextResponse.next({ request: { headers } })
      const internalRequestHeaders = {
        "x-nocopy-tier": tier,
        "x-nocopy-mode": mode,
        ...(action === "canary" ? { "x-nocopy-canary": "1" } : {}),
      };

      return {
        tenantId,
        identityScope,
        tier,
        action,
        riskScore,
        signals,
        internalRequestHeaders,
        failedOpen: false,
        latencyMs: Math.round((performance.now() - started) * 100) / 100,
      };
    } catch {
      // Fail-open circuit breaker: never block legitimate traffic if Redis/store times out
      return {
        tenantId,
        identityScope,
        tier: "clean",
        action: "allow",
        riskScore: 0,
        signals: ["store_fail_open"],
        internalRequestHeaders: { "x-nocopy-tier": "clean", "x-nocopy-fail-open": "1" },
        failedOpen: true,
        latencyMs: Math.round((performance.now() - started) * 100) / 100,
      };
    }
  }

  return { evaluate };
}
