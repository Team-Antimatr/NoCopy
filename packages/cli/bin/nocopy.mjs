#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";

import {
  CLI_VERSION,
  GITHUB_WORKFLOW_YAML,
  NEXT_CONFIG_SNIPPET,
  RULES,
  SEVERITY_ORDER,
  compareProjects,
  renderHtmlReport,
  renderMarkdownReport,
  renderSarifReport,
  renderTerminalComparison,
  renderTerminalReport,
  scanProject,
} from "../src/index.mjs";

function printHelp() {
  console.log(`
◆ NoCopy CLI v${CLI_VERSION} — Zero-Source-Retention Cloneability & IP Exposure Scanner

USAGE
  nocopy scan [dir] [options]               Audit a Next.js, Vite, or Web project locally
  nocopy compare <before> <after> [options] Measure hardening delta before vs. after
  nocopy init [dir] [--write]               Print or write GitHub Actions CI gate + Next.js config
  nocopy rules                              List all D1–D5 static IP exposure rules

SCAN & COMPARE OPTIONS
  --fail-on <critical|high|moderate|low>    Exit with code 2 when findings meet/exceed threshold
  --html <file>                             Write a self-contained executive HTML report
  --sarif <file>                            Write a SARIF 2.1.0 report for GitHub Code Scanning
  --markdown <file>                         Write a GitHub PR comment Markdown summary
  --json                                    Output structured JSON to stdout
  --no-color                                Disable ANSI colors
  -v, --version                             Print CLI version
  -h, --help                                Show this help message

EXAMPLES
  nocopy scan .
  nocopy scan ./benchapp/unprotected --html audit-report.html --fail-on critical
  nocopy compare ./benchapp/unprotected ./benchapp/hardened --html delta-report.html
  nocopy init . --write
`);
}

function parseArgs(argv) {
  const positionals = [];
  const flags = {
    json: false,
    write: false,
    noColor: false,
    failOn: null,
    html: null,
    sarif: null,
    markdown: null,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "--json") {
      flags.json = true;
    } else if (arg === "--write") {
      flags.write = true;
    } else if (arg === "--no-color") {
      flags.noColor = true;
    } else if (arg === "--fail-on") {
      flags.failOn = (argv[++i] || "").toLowerCase();
    } else if (arg === "--html") {
      flags.html = argv[++i] || "nocopy-audit.html";
    } else if (arg === "--sarif") {
      flags.sarif = argv[++i] || "nocopy-posture.sarif";
    } else if (arg === "--markdown") {
      flags.markdown = argv[++i] || "nocopy-posture.md";
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function ensureParentDir(filePath) {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
}

function writeArtifact(filePath, content) {
  ensureParentDir(filePath);
  fs.writeFileSync(path.resolve(filePath), content, "utf8");
}

function shouldFail(result, threshold) {
  if (!threshold) return false;
  const minRank = SEVERITY_ORDER[threshold];
  if (!minRank) {
    throw new Error(`Invalid --fail-on value '${threshold}'. Use critical, high, moderate, or low.`);
  }
  return result.findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= minRank);
}

function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(CLI_VERSION);
    return;
  }

  const cmd = positionals[0];
  if (flags.help || !cmd) {
    printHelp();
    return;
  }

  const colorOpt = flags.noColor ? { color: false } : {};

  if (cmd === "rules") {
    for (const r of Object.values(RULES)) {
      console.log(`${r.ruleId}  [${r.dimension} · ${r.severity.toUpperCase().padEnd(8)}]  ${r.title} (${r.vector})`);
    }
    return;
  }

  if (cmd === "init") {
    const targetDir = path.resolve(positionals[1] || ".");
    const workflowPath = path.join(targetDir, ".github", "workflows", "nocopy-posture.yml");
    if (flags.write) {
      writeArtifact(workflowPath, GITHUB_WORKFLOW_YAML);
      console.log(`✓ Wrote GitHub Actions workflow to ${workflowPath}`);
      console.log("\nRecommended next.config.ts snippet:\n");
      console.log(NEXT_CONFIG_SNIPPET);
    } else {
      console.log("# .github/workflows/nocopy-posture.yml\n");
      console.log(GITHUB_WORKFLOW_YAML);
      console.log("\n# Recommended next.config.ts hardening\n");
      console.log(NEXT_CONFIG_SNIPPET);
      console.log("Tip: pass --write to create .github/workflows/nocopy-posture.yml automatically.");
    }
    return;
  }

  if (cmd === "scan") {
    const targetDir = positionals[1] || ".";
    const result = scanProject(targetDir);

    if (flags.html) {
      writeArtifact(flags.html, renderHtmlReport(result));
    }
    if (flags.sarif) {
      writeArtifact(flags.sarif, renderSarifReport(result));
    }
    if (flags.markdown) {
      writeArtifact(flags.markdown, renderMarkdownReport(result));
    }

    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(renderTerminalReport(result, colorOpt));
      if (flags.html) console.log(`  ✓ Executive HTML report written to ${path.resolve(flags.html)}`);
      if (flags.sarif) console.log(`  ✓ SARIF 2.1.0 report written to ${path.resolve(flags.sarif)}`);
      if (flags.markdown) console.log(`  ✓ Markdown report written to ${path.resolve(flags.markdown)}`);
    }

    if (shouldFail(result, flags.failOn)) {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === "compare") {
    const beforeDir = positionals[1];
    const afterDir = positionals[2];
    if (!beforeDir || !afterDir) {
      throw new Error("Usage: nocopy compare <before-dir> <after-dir>");
    }
    const comp = compareProjects(beforeDir, afterDir);

    if (flags.html) {
      writeArtifact(flags.html, renderHtmlReport(comp.after, comp));
    }
    if (flags.markdown) {
      writeArtifact(flags.markdown, renderMarkdownReport(comp.after, comp));
    }
    if (flags.sarif) {
      writeArtifact(flags.sarif, renderSarifReport(comp.after));
    }

    if (flags.json) {
      console.log(JSON.stringify(comp, null, 2));
    } else {
      console.log(renderTerminalComparison(comp, colorOpt));
      if (flags.html) console.log(`  ✓ Executive Comparison HTML written to ${path.resolve(flags.html)}`);
      if (flags.markdown) console.log(`  ✓ Markdown delta written to ${path.resolve(flags.markdown)}`);
    }

    if (shouldFail(comp.after, flags.failOn)) {
      process.exitCode = 2;
    }
    return;
  }

  throw new Error(`Unknown command '${cmd}'. Run 'nocopy --help' for usage.`);
}

try {
  main();
} catch (err) {
  console.error(`NoCopy CLI Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
