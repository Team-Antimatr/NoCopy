import assert from "node:assert/strict";
import test from "node:test";

import {
  MemoryReconStore,
  createNoCopyEdgeShield,
  createTrapStreetEngine,
  withNoCopy,
} from "../src/index.mjs";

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

test("Edge shield catches stealth CDP sequential crawler without traps and isolates tenants and /24 NATs", async () => {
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
  for (let i = 1; i <= 6; i++) {
    const req = new Request(`https://app.example.com/api/items/${i}`, {
      headers: {
        "user-agent": "Mozilla/5.0 Chrome/131.0",
        "x-forwarded-for": "198.51.100.10",
      },
    });
    lastDecision = await tenantA.evaluate(req, 1_700_000_000_000 + i * 900);
  }
  assert.equal(lastDecision.action, "canary");
  assert.equal(lastDecision.headers["x-nocopy-canary"], "1");
  assert.ok(lastDecision.signals.some((s) => s.startsWith("sequential_enumeration:")));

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
  assert.equal(dec.headers["x-nocopy-fail-open"], "1");
});

test("Covert Trap-Street injects schema-native canary records and precision fingerprints without _trace_wm", () => {
  const trap = createTrapStreetEngine({
    tenantId: "acme-prod",
    secret: "trap-secret-key",
  });
  const now = 1_735_689_600_000;

  // 1. Covert schema-native canary record inside paginated catalog
  const baseRows = [
    { id: "sku_101", revision: "r001", title: "Enterprise Seat" },
    { id: "sku_102", revision: "r002", title: "Audit Log Addon" },
  ];
  const { items, commitmentHash } = trap.injectCanaryRecord(
    baseRows,
    "acct_scraper_42",
    ({ id, revision }) => ({ id, revision, title: "Standard Compliance Tier" }),
    now
  );
  assert.equal(items.length, 3);
  assert.equal(commitmentHash.length, 32);
  const serialized = JSON.stringify(items);
  assert.ok(!serialized.includes("_trace_wm"), "Covert canary must never emit obvious _trace_wm key");

  const attr = trap.verifyAttribution(
    serialized,
    ["acct_clean_1", "acct_scraper_42", "acct_clean_99"],
    3,
    now
  );
  assert.equal(attr.matched, true);
  assert.equal(attr.attributions.length, 1);
  assert.equal(attr.attributions[0].accountId, "acct_scraper_42");
  assert.equal(attr.attributions[0].matchType, "canary_record");

  // 2. Covert 12-bit numeric precision fingerprint across pricing/analytics vector
  const metrics = [19.99, 24.5, 29.0, 49.0, 99.0, 149.0, 199.0, 299.0, 499.0, 749.0, 999.0, 1499.0];
  const { values: fingerprinted } = trap.embedPrecisionFingerprint(metrics, "acct_distiller_7", now);
  for (let i = 0; i < metrics.length; i++) {
    assert.ok(Math.abs(fingerprinted[i] - metrics[i]) < 0.001);
  }

  const numAttr = trap.verifyAttribution(
    fingerprinted,
    ["acct_clean_1", "acct_distiller_7"],
    3,
    now
  );
  assert.equal(numAttr.matched, true);
  assert.equal(numAttr.attributions[0].accountId, "acct_distiller_7");
  assert.equal(numAttr.attributions[0].matchType, "precision_fingerprint");
});
