/**
 * Premium ANSI terminal renderer aligned with NoCopy's dark-violet design language.
 * Automatically degrades cleanly when NO_COLOR is set or stdout is not a TTY.
 */

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  white: "\x1b[97m",
  muted: "\x1b[38;2;184;172;207m",
  violet: "\x1b[38;2;157;78;221m",
  violetSoft: "\x1b[38;2;222;183;255m",
  border: "\x1b[38;2;92;52;140m",
  red: "\x1b[38;2;252;165;165m",
  redBg: "\x1b[48;2;63;17;22m",
  amber: "\x1b[38;2;252;211;77m",
  amberBg: "\x1b[48;2;59;40;9m",
  blue: "\x1b[38;2;147;197;253m",
  blueBg: "\x1b[48;2;23;37;84m",
  green: "\x1b[38;2;134;239;172m",
  greenBg: "\x1b[48;2;16;51;32m",
};

function makePainter(useColor) {
  if (!useColor) {
    return (text) => String(text);
  }
  return (text, ...codes) => `${codes.join("")}${text}${ANSI.reset}`;
}

function severityPill(sev, paint) {
  switch (sev) {
    case "critical":
      return paint(" CRITICAL ", ANSI.bold, ANSI.redBg, ANSI.red);
    case "high":
      return paint("   HIGH   ", ANSI.bold, ANSI.amberBg, ANSI.amber);
    case "moderate":
      return paint(" MODERATE ", ANSI.bold, ANSI.blueBg, ANSI.blue);
    default:
      return paint("   LOW    ", ANSI.bold, ANSI.greenBg, ANSI.green);
  }
}

function severityBar(sev, paint) {
  const specs = {
    critical: { fill: 10, color: ANSI.red },
    high: { fill: 7, color: ANSI.amber },
    moderate: { fill: 4, color: ANSI.blue },
    low: { fill: 2, color: ANSI.green },
  };
  const { fill, color } = specs[sev] || specs.low;
  return paint("█".repeat(fill), color) + paint("░".repeat(10 - fill), ANSI.border);
}

function effortBadge(band, paint) {
  if (band === "Automated < 1 hr extraction") return paint(` ${band} `, ANSI.bold, ANSI.redBg, ANSI.red);
  if (band === "Scripted recon exposed") return paint(` ${band} `, ANSI.bold, ANSI.amberBg, ANSI.amber);
  if (band === "Partial surface exposed") return paint(` ${band} `, ANSI.bold, ANSI.blueBg, ANSI.blue);
  return paint(` ${band} `, ANSI.bold, ANSI.greenBg, ANSI.green);
}

function padRight(str, len) {
  const plain = String(str);
  return plain.length >= len ? plain.slice(0, len) : plain + " ".repeat(len - plain.length);
}

function resolveColor(options) {
  if (options && typeof options.color === "boolean") return options.color;
  if (process.env.NO_COLOR || process.env.TERM === "dumb") return false;
  return Boolean(process.stdout && process.stdout.isTTY);
}

function renderHeaderBox(subtitle, badgeText, paint, innerWidth = 76) {
  const brand = "◆ NoCopy";
  const leftPlain = `${brand}  ${subtitle}`;
  const gap = Math.max(2, innerWidth - 2 - leftPlain.length - badgeText.length);
  const totalInner = 1 + leftPlain.length + gap + badgeText.length + 1;
  return [
    paint(`╭${"─".repeat(totalInner)}╮`, ANSI.border),
    paint("│ ", ANSI.border) +
      paint(brand, ANSI.bold, ANSI.violet) +
      paint(`  ${subtitle}`, ANSI.bold, ANSI.white) +
      " ".repeat(gap) +
      paint(badgeText, ANSI.bold, ANSI.green) +
      paint(" │", ANSI.border),
    paint(`╰${"─".repeat(totalInner)}╯`, ANSI.border),
  ];
}

export function renderTerminalReport(result, options = {}) {
  const useColor = resolveColor(options);
  const paint = makePainter(useColor);
  const lines = [];
  const hr = paint("─".repeat(78), ANSI.border);

  lines.push("");
  lines.push(...renderHeaderBox("Cloneability & IP Exposure Audit", "100% LOCAL · ZERO-UPLOAD", paint));

  const kb = (result.meta.bytesScanned / 1024).toFixed(1);
  lines.push(
    `  ${paint("Target:", ANSI.muted)}  ${paint(result.meta.projectName, ANSI.bold, ANSI.white)}  ${paint(
      `(${result.meta.stack.join(" · ")})`,
      ANSI.violetSoft
    )}`
  );
  lines.push(
    `  ${paint("Scanned:", ANSI.muted)} ${paint(`${result.meta.filesScanned} files`, ANSI.white)} ${paint(
      `(${kb} KB in ${result.meta.durationMs} ms) · Zero source code transmitted`,
      ANSI.muted
    )}`
  );
  lines.push(
    `  ${paint("Extraction Posture:", ANSI.muted)} ${effortBadge(result.effortBand, paint)}  ${
      result.p0GateTriggered
        ? paint("▲ Critical Static/API Leak Present", ANSI.bold, ANSI.red)
        : paint("✓ No Critical Leaks", ANSI.bold, ANSI.green)
    }`
  );
  lines.push("");
  lines.push(`  ${paint("6-DIMENSION EXPOSURE PROFILE", ANSI.bold, ANSI.violetSoft)}`);
  lines.push(`  ${hr}`);

  for (const dim of result.dimensions) {
    const idLabel = paint(dim.id, ANSI.bold, ANSI.violet);
    const nameLabel = paint(padRight(dim.name, 28), ANSI.white);
    const bar = severityBar(dim.rating, paint);
    const pill = severityPill(dim.rating, paint);
    const countLabel =
      dim.id === "D6"
        ? paint("advisory", ANSI.muted)
        : paint(`${dim.findingCount} finding${dim.findingCount === 1 ? "" : "s"}`, ANSI.muted);
    lines.push(`  ${idLabel}  ${nameLabel} ${bar}  ${pill}  ${countLabel}`);
  }

  lines.push(`  ${hr}`);
  lines.push(
    `  ${paint("Summary:", ANSI.bold, ANSI.white)} ` +
      `${paint(`${result.counts.critical} Critical`, ANSI.red)} · ` +
      `${paint(`${result.counts.high} High`, ANSI.amber)} · ` +
      `${paint(`${result.counts.moderate} Moderate`, ANSI.blue)} · ` +
      `${paint(`${result.counts.low} Low`, ANSI.green)}`
  );
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(`  ${paint("✓ Zero static IP exposure findings detected across D1–D5.", ANSI.bold, ANSI.green)}`);
  } else {
    lines.push(`  ${paint("ACTIONABLE FINDINGS (PRIORITIZED BY ATTACKER ROI)", ANSI.bold, ANSI.violetSoft)}`);
    lines.push(`  ${hr}`);

    for (const f of result.findings) {
      lines.push(
        `  ${severityPill(f.severity, paint)} ${paint(f.ruleId, ANSI.bold, ANSI.violetSoft)}  ${paint(
          f.title,
          ANSI.bold,
          ANSI.white
        )}`
      );
      lines.push(
        `    ${paint("Location:", ANSI.muted)} ${paint(`${f.file}:${f.line}`, ANSI.white)}  ${paint(
          `[${f.vector}]`,
          ANSI.muted
        )}`
      );
      if (f.snippet) {
        lines.push(`    ${paint("Evidence:", ANSI.muted)} ${paint(f.snippet, ANSI.dim, ANSI.muted)}`);
      }
      lines.push(`    ${paint("Fix:     ", ANSI.green)} ${paint(f.remediation, ANSI.white)}`);
      lines.push("");
    }
  }

  const d6 = result.dimensions.find((d) => d.id === "D6");
  if (d6 && d6.advisory) {
    lines.push(`  ${paint("SCOPE BOUNDARY (D6 · CLIENT-SIDE & CLEAN-ROOM LIMITS)", ANSI.bold, ANSI.violetSoft)}`);
    lines.push(`  ${paint(d6.advisory, ANSI.muted)}`);
    lines.push("");
  }

  lines.push(
    `  ${paint("Next:", ANSI.bold, ANSI.violet)} Export an executive HTML report with ${paint(
      "--html nocopy-audit.html",
      ANSI.white
    )} or scaffold CI gating with ${paint("nocopy init", ANSI.white)}`
  );
  lines.push("");
  return lines.join("\n");
}

export function renderTerminalComparison(comp, options = {}) {
  const useColor = resolveColor(options);
  const paint = makePainter(useColor);
  const lines = [];
  const hr = paint("─".repeat(78), ANSI.border);

  lines.push("");
  lines.push(...renderHeaderBox("Before vs. After Hardening Comparison", "100% LOCAL · ZERO-UPLOAD", paint));

  lines.push(
    `  ${paint("Before:", ANSI.muted)} ${paint(comp.before.meta.projectName, ANSI.white)} (${
      comp.before.findings.length
    } findings)  →  ${paint("After:", ANSI.muted)} ${paint(comp.after.meta.projectName, ANSI.white)} (${
      comp.after.findings.length
    } findings)`
  );
  lines.push(
    `  ${paint("Extraction Posture:", ANSI.muted)} ${effortBadge(
      comp.before.effortBand,
      paint
    )}  ${paint("━━▶", ANSI.bold, ANSI.violet)}  ${effortBadge(comp.after.effortBand, paint)}`
  );
  lines.push(
    `  ${paint("Delta:", ANSI.muted)}  ${paint(
      `${comp.resolvedCount}/${comp.before.findings.length} static & API leaks eliminated`,
      ANSI.bold,
      ANSI.green
    )} · ${paint(`${comp.remainingCount} remaining`, ANSI.white)}`
  );
  lines.push("");
  lines.push(`  ${paint("DIMENSION-BY-DIMENSION POSTURE DELTA", ANSI.bold, ANSI.violetSoft)}`);
  lines.push(`  ${hr}`);

  for (let i = 0; i < comp.before.dimensions.length; i++) {
    const bDim = comp.before.dimensions[i];
    const aDim = comp.after.dimensions[i];
    const idLabel = paint(bDim.id, ANSI.bold, ANSI.violet);
    const nameLabel = paint(padRight(bDim.name, 28), ANSI.white);
    const countDelta =
      bDim.id === "D6" ? "(advisory)" : `(${bDim.findingCount} → ${aDim.findingCount})`;
    lines.push(
      `  ${idLabel}  ${nameLabel} ${severityPill(bDim.rating, paint)} ${paint("→", ANSI.muted)} ${severityPill(
        aDim.rating,
        paint
      )}  ${paint(countDelta, ANSI.muted)}`
    );
  }

  lines.push(`  ${hr}`);
  if (comp.resolvedRuleIds.length > 0) {
    lines.push(
      `  ${paint("Eliminated Rule Classes:", ANSI.bold, ANSI.green)} ${paint(
        comp.resolvedRuleIds.join(", "),
        ANSI.white
      )}`
    );
  }
  lines.push("");
  return lines.join("\n");
}
