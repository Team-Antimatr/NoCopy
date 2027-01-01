import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { TOOL_DEFINITIONS, handleJsonRpcMessage } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_BIN = path.resolve(__dirname, "../bin/nocopy-mcp.mjs");
const BENCH_UNPROTECTED = path.resolve(__dirname, "../../../benchapp/unprotected");
const BENCH_HARDENED = path.resolve(__dirname, "../../../benchapp/hardened");

test("MCP initialize, tools/list, audit_code, suggest_split, and compare_posture work cleanly", () => {
  const initRes = handleJsonRpcMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal(initRes.result.serverInfo.name, "nocopy-mcp");

  const listRes = handleJsonRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(listRes.result.tools.length, TOOL_DEFINITIONS.length);

  // 1. Audit a leaky client component
  const auditRes = handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "nocopy_audit_code",
      arguments: {
        filename: "app/workspace/AiPanel.tsx",
        code:
          '"use client";\n' +
          'const SYSTEM_PROMPT = "Internal scoring rubric";\n' +
          'export function AiPanel({ user }: any) {\n' +
          '  if (user.plan === "pro") return <div data-testid="pro-panel">ok</div>;\n' +
          "  return null;\n" +
          "}\n",
      },
    },
  });
  const auditPayload = JSON.parse(auditRes.result.content[0].text);
  assert.equal(auditPayload.zeroSourceRetention, true);
  assert.equal(auditPayload.extractionPosture, "Automated < 1 hr extraction");
  const ruleIds = new Set(auditPayload.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("NC-D2-001"));
  assert.ok(ruleIds.has("NC-D2-002"));
  assert.ok(ruleIds.has("NC-D3-001"));

  // 2. Generate Server Action split refactor plan
  const splitRes = handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "nocopy_suggest_split",
      arguments: {
        filename: "app/pricing/PricingCalculator.tsx",
        code:
          '"use client";\n' +
          "export function PricingCalculator({ seats }: { seats: number }) {\n" +
          "  const unitRate = seats < 10 ? 29 : 19;\n" +
          "  const marginRate = 0.74;\n" +
          "  return <div>{seats * unitRate * marginRate}</div>;\n" +
          "}\n",
      },
    },
  });
  const splitPayload = JSON.parse(splitRes.result.content[0].text);
  assert.equal(splitPayload.requiresSplit, true);
  assert.equal(splitPayload.recommendedFiles[0].path, "app/pricing/actions.ts");
  assert.match(splitPayload.recommendedFiles[0].template, /"use server"/);

  // 3. Compare BenchApp before vs after
  const compRes = handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: {
      name: "nocopy_compare_posture",
      arguments: { beforeDir: BENCH_UNPROTECTED, afterDir: BENCH_HARDENED },
    },
  });
  const compPayload = JSON.parse(compRes.result.content[0].text);
  assert.equal(compPayload.resolvedCount, 17);
  assert.equal(compPayload.remainingCount, 0);
});

test("MCP stdio binary handles live newline-delimited JSON-RPC round-trip", async () => {
  const child = spawn(process.execPath, [MCP_BIN], { stdio: ["pipe", "pipe", "pipe"] });

  const responses = [];
  let buf = "";

  const done = new Promise((resolve, reject) => {
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
      if (responses.length >= 2) resolve();
    });
    child.on("error", reject);
    setTimeout(() => reject(new Error("MCP stdio timeout")), 5000);
  });

  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize", params: {} }) + "\n");
  child.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "nocopy_get_guardrails", arguments: {} },
    }) + "\n"
  );

  await done;
  child.kill();

  assert.equal(responses[0].id, 10);
  assert.equal(responses[0].result.serverInfo.name, "nocopy-mcp");
  assert.equal(responses[1].id, 11);
  const guardrails = JSON.parse(responses[1].result.content[0].text);
  assert.equal(guardrails.zeroSourceRetention, true);
  assert.ok(guardrails.rules.length >= 5);
});
