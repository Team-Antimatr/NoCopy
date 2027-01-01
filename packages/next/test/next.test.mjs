import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MemoryReconStore,
  applyInternalHeaders,
  createNoCopyEdgeShield,
  createTrapStreetEngine,
  withNoCopy,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

test("packages/next/src contains zero node:* imports (Edge Runtime & Cloudflare Workers compatible)", () => {
  const srcFiles = fs.readdirSync(SRC_DIR).filter((f) => f.endsWith(".mjs"));
  assert.ok(srcFiles.length >= 4);
  for (const file of srcFiles) {
    const content = fs.readFileSync(path.join(SRC_DIR, file), "utf8");
    assert.ok(
      !/from\s+["']node:/.test(content),
      `Edge-incompatible node:* import found in packages/next/src/${file}`
    );
  }
});

test("withNoCopy disables prod source maps, merges reactRemoveProperties, and attaches security headers", async () => {
  const config = withNoCopy({
    reactStrictMode: true,
    compiler: {
      reactRemoveProperties: { properties: ["^data-custom-qa$"] },
    },
    async headers() {
      return [{ source: "/api/:path*", headers: [{ key: "X-Custom", value: "1" }] }];
    },
  });

  assert.equal(config.productionBrowserSourceMaps, false);
  assert.equal(config.poweredByHeader, false);
  assert.ok(config.compiler.reactRemoveProperties.properties.includes("^data-testid$"));
  assert.ok(config.compiler.reactRemoveProperties.properties.includes("^data-custom-qa$"));

  const headerRules = await config.headers();
  assert.equal(headerRules.length, 2);
  assert.equal(headerRules[0].source, "/api/:path*");
  assert.ok(headerRules[1].headers.some((h) => h.key === "X-Content-Type-Options" && h.value === "nosniff"));
});

test("Edge shield catches stealth CDP crawler, isolates tenants & /24 NATs, and strips spoofed x-nocopy headers", async () => {
  const store = new MemoryReconStore();
  const tenantA = createNoCopyEdgeShield({
    tenantId: "tenant-alpha",
    secret: "edge-test-secret",
    mode: "SILENT_CANARY",
    enumThreshold: 5,
    store,
  });
  const tenantB = createNoCopyEdgeShield({
    tenantId: "tenant-beta",
    secret: "edge-test-secret",
    mode: "SILENT_CANARY",
    enumThreshold: 5,
    store,
  });

  // Stealth real-Chrome crawler enumerating /api/items/1..6 on Tenant A (no window.__re, no traps, no .map)
  let lastDecision;
  let lastReq;
  for (let i = 1; i <= 6; i++) {
    lastReq = new Request(`https://app.example.com/api/items/${i}`, {
      headers: {
        "user-agent": "Mozilla/5.0 Chrome/131.0",
        "x-forwarded-for": "198.51.100.10",
        "x-nocopy-tier": "clean", // Attacker attempting to spoof inbound header
        "x-nocopy-spoof": "evil",
      },
    });
    lastDecision = await tenantA.evaluate(lastReq, 1_700_000_000_000 + i * 900);
  }
  assert.equal(lastDecision.action, "canary");
  assert.equal("headers" in lastDecision, false, "Must expose internalRequestHeaders, not ambiguous headers");
  assert.equal(lastDecision.internalRequestHeaders["x-nocopy-canary"], "1");
  assert.ok(lastDecision.signals.some((s) => s.startsWith("sequential_enumeration:")));

  // applyInternalHeaders strips spoofed client x-nocopy-* headers before attaching verified internal signals
  const forwarded = applyInternalHeaders(lastReq, lastDecision);
  assert.equal(forwarded.get("x-nocopy-spoof"), null);
  assert.equal(forwarded.get("x-nocopy-canary"), "1");
  assert.equal(forwarded.get("x-nocopy-tier"), lastDecision.tier);
  assert.notEqual(forwarded.get("x-nocopy-tier"), "clean");
  assert.equal(forwarded.get("user-agent"), "Mozilla/5.0 Chrome/131.0");

  // Same IP on Tenant B stays completely clean (zero cross-tenant risk bleed)
  const reqB = new Request("https://other.example.com/api/items/1", {
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/131.0",
      "x-forwarded-for": "198.51.100.10",
    },
  });
  const decB = await tenantB.evaluate(reqB, 1_700_000_010_000);
  assert.equal(decB.tier, "clean");
  assert.equal(decB.action, "allow");

  // Neighbor IP in the same /24 corporate NAT (198.51.100.11) on Tenant A stays clean (/32 scoping)
  const reqNeighbor = new Request("https://app.example.com/api/items/1", {
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/131.0",
      "x-forwarded-for": "198.51.100.11",
    },
  });
  const decNeighbor = await tenantA.evaluate(reqNeighbor, 1_700_000_010_000);
  assert.equal(decNeighbor.tier, "clean");
  assert.equal(decNeighbor.action, "allow");
});

test("Edge shield fails open within timeoutMs when store stalls or throws", async () => {
  const slowStore = {
    get: () => new Promise((resolve) => setTimeout(() => resolve(null), 60)),
    set: () => Promise.resolve(),
  };
  const shield = createNoCopyEdgeShield({
    tenantId: "tenant-timeout",
    secret: "edge-test-secret",
    timeoutMs: 8,
    store: slowStore,
  });

  const dec = await shield.evaluate(new Request("https://app.example.com/dashboard"));
  assert.equal(dec.failedOpen, true);
  assert.equal(dec.action, "allow");
  assert.equal(dec.internalRequestHeaders["x-nocopy-fail-open"], "1");
});

test("Covert Trap-Street supports 32-bit high-confidence attribution and downgrades 12-bit arrays to soft_signal", async () => {
  const trap = createTrapStreetEngine({
    tenantId: "acme-prod",
    secret: "trap-secret-key",
  });
  const now = 1_735_689_600_000;

  // 1. Covert schema-native canary record inside paginated catalog (32-bit -> high confidence)
  const baseRows = [
    { id: "sku_101", revision: "r001", title: "Enterprise Seat" },
    { id: "sku_102", revision: "r002", title: "Audit Log Addon" },
  ];
  const { items, commitmentHash } = await trap.injectCanaryRecord(
    baseRows,
    "acct_scraper_42",
    ({ id, revision }) => ({ id, revision, title: "Standard Compliance Tier" }),
    now
  );
  assert.equal(items.length, 3);
  assert.equal(commitmentHash.length, 32);
  const serialized = JSON.stringify(items);
  assert.ok(!serialized.includes("_trace_wm"), "Covert canary must never emit obvious _trace_wm key");

  const attr = await trap.verifyAttribution(
    serialized,
    ["acct_clean_1", "acct_scraper_42", "acct_clean_99"],
    3,
    now
  );
  assert.equal(attr.matched, true);
  assert.equal(attr.highConfidenceMatched, true);
  assert.equal(attr.attributions.length, 1);
  assert.equal(attr.attributions[0].accountId, "acct_scraper_42");
  assert.equal(attr.attributions[0].confidence, "high");
  assert.equal(attr.attributions[0].bitWidth, 32);

  // 2. 28-element numeric array encodes 28 bits -> high-confidence attribution (0 false positives across 100 candidates)
  const metrics28 = Array.from({ length: 28 }, (_, i) => Number((19.5 + i * 7.25).toFixed(2)));
  const embedded28 = await trap.embedPrecisionFingerprint(metrics28, "acct_distiller_7", now);
  assert.equal(embedded28.bitWidth, 28);
  assert.equal(embedded28.confidence, "high");
  for (let i = 0; i < metrics28.length; i++) {
    assert.ok(Math.abs(embedded28.values[i] - metrics28[i]) < 0.001);
  }

  const hundredCandidates = [
    ...Array.from({ length: 99 }, (_, i) => `acct_innocent_${i}`),
    "acct_distiller_7",
  ];
  const numAttr28 = await trap.verifyAttribution(embedded28.values, hundredCandidates, 7, now);
  assert.equal(numAttr28.matched, true);
  assert.equal(numAttr28.highConfidenceMatched, true);
  assert.equal(numAttr28.attributions.length, 1);
  assert.equal(numAttr28.attributions[0].accountId, "acct_distiller_7");
  assert.equal(numAttr28.attributions[0].bitWidth, 28);
  assert.equal(numAttr28.attributions[0].confidence, "high");

  // 3. Short 12-element array is explicitly flagged as soft_signal (never high-confidence standalone)
  const metrics12 = Array.from({ length: 12 }, (_, i) => 10 + i * 5);
  const embedded12 = await trap.embedPrecisionFingerprint(metrics12, "acct_short_3", now);
  assert.equal(embedded12.bitWidth, 12);
  assert.equal(embedded12.confidence, "soft_signal");

  const numAttr12 = await trap.verifyAttribution(embedded12.values, ["acct_short_3"], 2, now);
  assert.equal(numAttr12.matched, true);
  assert.equal(numAttr12.highConfidenceMatched, false);
  assert.equal(numAttr12.attributions[0].confidence, "soft_signal");
});
