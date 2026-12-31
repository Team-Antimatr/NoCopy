"use client";

import { useState } from "react";

interface AiRefactorPanelProps {
  canRefactor: boolean;
  onRunRefactor: (snippetId: string) => Promise<string>;
}

// Entitlement decision and LLM orchestration stay strictly on the server
export function AiRefactorPanel({ canRefactor, onRunRefactor }: AiRefactorPanelProps) {
  const [output, setOutput] = useState("");

  if (!canRefactor) {
    return <p role="status">Upgrade your workspace to run server-side refactoring.</p>;
  }

  async function handleClick() {
    const diff = await onRunRefactor("snip_ulid_01j");
    setOutput(diff);
  }

  return (
    <div aria-label="AI Refactor workspace">
      <button type="button" onClick={handleClick}>
        Run Server Refactor
      </button>
      <pre>{output}</pre>
    </div>
  );
}
