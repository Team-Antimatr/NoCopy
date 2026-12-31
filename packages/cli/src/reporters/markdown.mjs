/**
 * GitHub PR Comment & Markdown executive summary renderer.
 */

function badge(rating) {
  const icons = {
    critical: "🔴 CRITICAL",
    high: "🟠 HIGH",
    moderate: "🔵 MODERATE",
    low: "🟢 LOW",
  };
  return icons[rating] || rating.toUpperCase();
}

export function renderMarkdownReport(result, comparison = null) {
  const lines = [];
  lines.push(`## ◆ NoCopy Cloneability & IP Posture Report`);
  lines.push("");
  lines.push(
    `> **Zero-Source-Retention:** Executed 100% locally (${result.meta.filesScanned} files in ${result.meta.durationMs} ms) · **Stack:** ${result.meta.stack.join(
      ", "
    )} · **Automated Extraction Posture:** \`${result.effortBand}\``
  );
  lines.push("");

  if (comparison) {
    lines.push("### Before vs. After Hardening Delta");
    lines.push("");
    lines.push("| Dimension | Before | After | Findings |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (let i = 0; i < comparison.before.dimensions.length; i++) {
      const b = comparison.before.dimensions[i];
      const a = comparison.after.dimensions[i];
      lines.push(`| **${b.id}** ${b.name} | ${badge(b.rating)} | ${badge(a.rating)} | ${b.findingCount} → ${a.findingCount} |`);
    }
    lines.push("");
    lines.push(
      `**Extraction Posture:** \`${comparison.before.effortBand}\` → \`${comparison.after.effortBand}\` (**${comparison.resolvedCount}/${comparison.before.findings.length}** static & API leaks eliminated)`
    );
    lines.push("");
  } else {
    lines.push("### 6-Dimension Exposure Profile");
    lines.push("");
    lines.push("| Dimension | Area | Rating | Findings |");
    lines.push("| :--- | :--- | :--- | :---: |");
    for (const d of result.dimensions) {
      lines.push(
        `| **${d.id}** | ${d.name} | ${badge(d.rating)} | ${d.id === "D6" ? "Advisory" : d.findingCount} |`
      );
    }
    lines.push("");
  }

  if (result.findings.length > 0) {
    lines.push("<details>");
    lines.push(`<summary><strong>Actionable Findings (${result.findings.length})</strong></summary>`);
    lines.push("");
    for (const f of result.findings) {
      lines.push(`- ${badge(f.severity)} **\`${f.ruleId}\`** — **${f.title}** (\`${f.file}:${f.line}\`)`);
      lines.push(`  - *Vector:* ${f.vector}`);
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
    lines.push("");
    lines.push("</details>");
    lines.push("");
  } else {
    lines.push("✅ **Zero static IP exposure findings detected across D1–D5.**");
    lines.push("");
  }

  return lines.join("\n");
}
