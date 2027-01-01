# `@nocopy/mcp`

**Zero-Source-Retention Coding-Agent MCP Server for Claude Code, Cursor, Codex, and Antigravity.**

Catches client-side paywalls (`user.plan === "pro"`), leaked pricing math, exposed LLM system prompts, `NEXT_PUBLIC_*` secrets, unstripped QA selectors, and unauthenticated Next.js API routes *while code is being written* — with **zero runtime dependencies** and **zero network egress**.

## Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `nocopy_audit_code` | Audits a single file/snippet in memory and returns D1–D5 findings + copy-paste fixes |
| `nocopy_scan_repo` | Runs a full local D1–D6 Cloneability & IP Exposure audit on a project directory |
| `nocopy_compare_posture` | Compares before vs. after directories to measure eliminated leak classes |
| `nocopy_suggest_split` | Generates a Next.js `"use server"` Server Action + thin client split refactor plan |
| `nocopy_get_guardrails` | Returns NoCopy shift-left engineering rules and zero-latency `next.config.ts` template |

## Setup (Claude Code / Cursor / Codex / Antigravity)

Add to your MCP client configuration (`.mcp.json` or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "nocopy": {
      "command": "node",
      "args": ["/absolute/path/to/NoCopy/packages/mcp/bin/nocopy-mcp.mjs"]
    }
  }
}
```

## Verification

```bash
node --test packages/mcp/test/mcp.test.mjs
```
