import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  compareProjects,
  redactSnippet,
  renderHtmlReport,
  renderMarkdownReport,
  renderSarifReport,
  renderTerminalComparison,
  renderTerminalReport,
  scanProject,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(__dirname, "../bin/nocopy.mjs");
const BENCH_UNPROTECTED = path.resolve(__dirname, "../../../benchapp/unprotected");
const BENCH_HARDENED = path.resolve(__dirname, "../../../benchapp/hardened");

test("scans unprotected Next.js BenchApp across D1-D5 and flags automated extraction", () => {
  const result = scanProject(BENCH_UNPROTECTED);

  assert.equal(result.meta.zeroSourceRetention, true);
  assert.ok(result.meta.stack.includes("Next.js (App Router)"));
  assert.equal(result.effortBand, "Automated < 1 hr extraction");
  assert.equal(result.p0GateTriggered, true);
  assert.ok(result.counts.critical >= 5, `Expected >= 5 critical findings, got ${result.counts.critical}`);

  const ruleIds = new Set(result.findings.map((f) => f.ruleId));
  for (const expected of [
    "NC-D1-001", // public .map file
    "NC-D1-002", // productionBrowserSourceMaps: true
    "NC-D1-004", // NEXT_PUBLIC_OPENAI_API_KEY
    "NC-D1-005", // public/openapi.json
    "NC-D2-001", // client-side user.plan === "pro"
    "NC-D2-002", // client-side SYSTEM_PROMPT
    "NC-D2-003", // client-side pricing formula
    "NC-D3-001", // unstripped data-testid
    "NC-D4-001", // unauthenticated API route
    "NC-D4-002", // dynamic [id] lacking rate limit
    "NC-D4-003", // AI route lacking prompt guard & rate limit
    "NC-D5-001", // missing Trap-Street watermark
    "NC-D5-002", // missing CI posture workflow
  ]) {
    assert.ok(ruleIds.has(expected), `Missing expected rule ${expected}`);
  }
});

test("scans hardened Next.js BenchApp cleanly with 0 findings and blocked extraction posture", () => {
  const result = scanProject(BENCH_HARDENED);

  assert.equal(result.findings.length, 0, `Expected 0 findings, got: ${JSON.stringify(result.findings, null, 2)}`);
  assert.equal(result.effortBand, "Blocked (manual rebuild required)");
  assert.equal(result.p0GateTriggered, false);
  assert.equal(result.meta.configSignals.stripsReactTestIdsInProd, true);
  assert.equal(result.meta.configSignals.hasCiPostureWorkflow, true);
});

test("compareProjects quantifies hardening delta from automated extraction to blocked", () => {
  const comp = compareProjects(BENCH_UNPROTECTED, BENCH_HARDENED);

  assert.equal(comp.before.effortBand, "Automated < 1 hr extraction");
  assert.equal(comp.after.effortBand, "Blocked (manual rebuild required)");
  assert.ok(comp.resolvedCount >= 12);
  assert.equal(comp.remainingCount, 0);
  assert.equal(comp.newCount, 0);

  const term = renderTerminalComparison(comp, { color: false });
  assert.match(term, /Before vs\. After Hardening Comparison/);
  assert.match(term, /Automated < 1 hr extraction/);
  assert.match(term, /Blocked \(manual rebuild required\)/);
});

test("secret redactor masks synthetic provider tokens cleanly before display", () => {
  const syntheticStripe = ["sk", "live", "demo1234567890abcd"].join("_");
  const syntheticOpenAi = ["sk", "proj", "abcdefghijklmnop9999"].join("-");
  const redactedStripe = redactSnippet(`const key = "${syntheticStripe}";`);
  const redactedOpenAi = redactSnippet(`const k = "${syntheticOpenAi}";`);

  assert.ok(!redactedStripe.includes("demo1234567890"));
  assert.ok(redactedStripe.includes("sk_live_••••••abcd"));
  assert.ok(!redactedOpenAi.includes("abcdefghijklmnop"));
  assert.ok(redactedOpenAi.includes("sk-proj-••••••9999"));
});

test("emits valid SARIF 2.1.0, Markdown, ANSI terminal, and self-contained HTML reports", () => {
  const result = scanProject(BENCH_UNPROTECTED);
  const comp = compareProjects(BENCH_UNPROTECTED, BENCH_HARDENED);

  const sarif = JSON.parse(renderSarifReport(result));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "NoCopy Cloneability Scanner");
  assert.equal(sarif.runs[0].results.length, result.findings.length);
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 10);

  const md = renderMarkdownReport(comp.after, comp);
  assert.match(md, /NoCopy Cloneability & IP Posture Report/);
  assert.match(md, /Before vs\. After Hardening Delta/);

  const html = renderHtmlReport(comp.after, comp);
  assert.match(html, /<!DOCTYPE html>/);
  assert.match(html, /ZERO-SOURCE-RETENTION/);
  assert.match(html, /Hardening Posture Uplift/);
  assert.match(html, /<svg viewBox="0 0 690/);

  const term = renderTerminalReport(result, { color: false });
  assert.match(term, /6-DIMENSION EXPOSURE PROFILE/);
  assert.match(term, /Critical Static\/API Leak Present/);
});

test("CLI enforces --fail-on exit code 2 and writes HTML/SARIF/workflow artifacts", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nocopy-cli-"));
  const htmlOut = path.join(tmpDir, "audit.html");
  const sarifOut = path.join(tmpDir, "posture.sarif");

  let exitCode = 0;
  try {
    execFileSync(
      process.execPath,
      [CLI_BIN, "scan", BENCH_UNPROTECTED, "--fail-on", "critical", "--html", htmlOut, "--sarif", sarifOut, "--no-color"],
      { encoding: "utf8" }
    );
  } catch (err) {
    exitCode = err.status;
  }

  assert.equal(exitCode, 2, "Expected exit code 2 when Critical findings exceed --fail-on critical");
  assert.ok(fs.existsSync(htmlOut));
  assert.ok(fs.existsSync(sarifOut));

  // Hardened project exits cleanly with code 0 even under --fail-on low
  const okOut = execFileSync(
    process.execPath,
    [CLI_BIN, "scan", BENCH_HARDENED, "--fail-on", "low", "--no-color"],
    { encoding: "utf8" }
  );
  assert.match(okOut, /Zero static IP exposure findings detected/);

  // nocopy init --write creates GitHub Actions workflow cleanly
  execFileSync(process.execPath, [CLI_BIN, "init", tmpDir, "--write"], { encoding: "utf8" });
  const wfPath = path.join(tmpDir, ".github", "workflows", "nocopy-posture.yml");
  assert.ok(fs.existsSync(wfPath));
  assert.match(fs.readFileSync(wfPath, "utf8"), /github\/codeql-action\/upload-sarif/);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
