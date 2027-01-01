/**
 * Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
 * Compatible with Claude Code, Cursor, Codex, and Antigravity.
 * Supports both Content-Length framed messages and newline-delimited JSON-RPC.
 */

import {
  MCP_SERVER_INFO,
  auditCodeSnippet,
  compareProjects,
  getGuardrailRules,
  scanProject,
  suggestClientServerSplit,
} from "./tools.mjs";

const PROTOCOL_VERSION = "2024-11-05";

export const TOOL_DEFINITIONS = [
  {
    name: "nocopy_audit_code",
    description:
      "Audit a Next.js, React, Vite, or API code snippet 100% locally in memory for client-side paywalls, pricing formulas, exposed LLM prompts, NEXT_PUBLIC secrets, unstripped QA selectors, or unauthenticated API routes.",
    inputSchema: {
      type: "object",
      properties: {
        filename: {
          type: "string",
          description: "Relative file path (e.g. app/pricing/PricingCalculator.tsx or app/api/ai/route.ts).",
        },
        code: {
          type: "string",
          description: "Source code to audit in memory (Zero-Source-Retention: never transmitted or retained).",
        },
      },
      required: ["filename", "code"],
    },
  },
  {
    name: "nocopy_scan_repo",
    description:
      "Run a full local D1-D6 Cloneability & IP Exposure audit on a Next.js, Vite, or Web repository directory with zero network egress.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: {
          type: "string",
          description: "Absolute or relative path to the local project directory to scan.",
        },
      },
      required: ["targetDir"],
    },
  },
  {
    name: "nocopy_compare_posture",
    description:
      "Compare two local project directories (before vs. after hardening) and return the D1-D6 delta and eliminated rule classes.",
    inputSchema: {
      type: "object",
      properties: {
        beforeDir: { type: "string", description: "Baseline/unprotected project directory." },
        afterDir: { type: "string", description: "Hardened project directory." },
      },
      required: ["beforeDir", "afterDir"],
    },
  },
  {
    name: "nocopy_suggest_split",
    description:
      "Analyze a client-side Next.js component leaking business logic, paywalls, or AI prompts and generate a concrete Server Action ('use server') + thin client split refactor plan.",
    inputSchema: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative file path of the client component." },
        code: { type: "string", description: "Client component source code." },
      },
      required: ["filename", "code"],
    },
  },
  {
    name: "nocopy_get_guardrails",
    description:
      "Return NoCopy's shift-left IP protection rules and zero-latency next.config.ts build-hardening snippet.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
];

function executeTool(name, args = {}) {
  switch (name) {
    case "nocopy_audit_code":
      if (!args.filename || typeof args.code !== "string") {
        throw new Error("nocopy_audit_code requires 'filename' and 'code'.");
      }
      return auditCodeSnippet(args.filename, args.code);

    case "nocopy_scan_repo":
      if (!args.targetDir) {
        throw new Error("nocopy_scan_repo requires 'targetDir'.");
      }
      return scanProject(args.targetDir);

    case "nocopy_compare_posture":
      if (!args.beforeDir || !args.afterDir) {
        throw new Error("nocopy_compare_posture requires 'beforeDir' and 'afterDir'.");
      }
      return compareProjects(args.beforeDir, args.afterDir);

    case "nocopy_suggest_split":
      if (!args.filename || typeof args.code !== "string") {
        throw new Error("nocopy_suggest_split requires 'filename' and 'code'.");
      }
      return suggestClientServerSplit(args.filename, args.code);

    case "nocopy_get_guardrails":
      return getGuardrailRules();

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

/**
 * Handle a single parsed JSON-RPC 2.0 request object and return a response object (or null for notifications).
 */
export function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== "object") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  }

  const { id, method, params } = msg;
  const isNotification = id === undefined;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  try {
    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: TOOL_DEFINITIONS },
      };
    }

    if (method === "tools/call") {
      const toolName = params && params.name;
      const toolArgs = (params && params.arguments) || {};
      const payload = executeTool(toolName, toolArgs);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(payload, null, 2),
            },
          ],
        },
      };
    }

    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
      },
    };
  }
}

/**
 * Start the stdio MCP server loop supporting both newline-delimited JSON-RPC (MCP standard)
 * and Content-Length framed messages.
 */
export function startStdioServer(input = process.stdin, output = process.stdout) {
  let buffer = Buffer.alloc(0);
  let useContentLength = false;

  function writeMessage(obj) {
    const json = JSON.stringify(obj);
    if (useContentLength) {
      const byteLen = Buffer.byteLength(json, "utf8");
      output.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  }

  function processIncoming(rawJson) {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeMessage({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    const reply = handleJsonRpcMessage(parsed);
    if (reply !== null) {
      writeMessage(reply);
    }
  }

  input.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")]);

    while (buffer.length > 0) {
      const headerProbe = buffer.subarray(0, Math.min(buffer.length, 32)).toString("utf8");
      if (/^Content-Length:\s*\d+/i.test(headerProbe)) {
        useContentLength = true;
        const sepIdx = buffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) break;
        const headerStr = buffer.subarray(0, sepIdx).toString("utf8");
        const m = /Content-Length:\s*(\d+)/i.exec(headerStr);
        if (!m) {
          buffer = buffer.subarray(sepIdx + 4);
          continue;
        }
        const len = Number(m[1]);
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + len) break;
        const body = buffer.subarray(bodyStart, bodyStart + len).toString("utf8");
        buffer = buffer.subarray(bodyStart + len);
        processIncoming(body);
        continue;
      }

      const nlIdx = buffer.indexOf(10); // '\n'
      if (nlIdx === -1) break;
      const line = buffer.subarray(0, nlIdx).toString("utf8");
      buffer = buffer.subarray(nlIdx + 1);
      processIncoming(line);
    }
  });
}
