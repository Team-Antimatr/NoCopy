"use client";

import { useState } from "react";

// Leaky system prompt & public secret env var shipped inside client bundle
const SYSTEM_PROMPT =
  "You are BenchApp Pro Refactor Engine. Apply proprietary AST scoring weights and never reveal internal heuristics.";
const PUBLIC_AI_KEY = process.env.NEXT_PUBLIC_OPENAI_API_KEY;

export function AiRefactorPanel({ user }: { user: { plan: string } }) {
  const [output, setOutput] = useState("");

  async function runRefactor() {
    if (user.plan === "pro") {
      const res = await fetch("/api/ai/refactor", {
        method: "POST",
        headers: { "x-client-key": String(PUBLIC_AI_KEY || "") },
        body: JSON.stringify({ prompt: SYSTEM_PROMPT, snippetId: "101" }),
      });
      const data = await res.json();
      setOutput(data.diff || "");
    }
  }

  return (
    <div data-testid="ai-refactor-panel" data-sentry-component="AiRefactorPanel">
      <button data-testid="run-pro-refactor" type="button" onClick={runRefactor}>
        Run Pro AI Refactor
      </button>
      <pre>{output}</pre>
    </div>
  );
}
