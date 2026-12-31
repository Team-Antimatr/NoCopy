# `@nocopy/cli` — Zero-Source-Retention Cloneability & IP Exposure Scanner

Local-first CLI and CI gate that audits **Next.js (App Router / Pages), Vite, React, and Web API** repositories against automated AI reverse-engineering (`morluto/rea`, `alextnetto/res`), logged-off API scraping (*Meta v. Bright Data*), and DTSA / EU Trade Secrets "reasonable measures" readiness.

- **Zero-Source-Retention:** Runs 100% locally with **zero runtime npm dependencies** and zero network egress. Your source code never leaves your machine or CI runner.
- **6-Dimension Exposure Profile (`D1`–`D6`):** Reports anchored ratings (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) and an empirical **Automated Extraction Posture** (`Automated < 1 hr extraction` → `Blocked (manual rebuild required)`) instead of arbitrary single scores.
- **Multiple Output Formats:** ANSI dark-violet terminal report, self-contained executive **HTML** audit report (`--html`), **SARIF 2.1.0** for GitHub Code Scanning (`--sarif`), **Markdown** PR comments (`--markdown`), and structured **JSON** (`--json`).

## Usage

```bash
# Audit any Next.js, Vite, or Web repository locally
node packages/cli/bin/nocopy.mjs scan ./path/to/app

# Export an executive dark-mode HTML report and fail CI on Critical leaks
node packages/cli/bin/nocopy.mjs scan ./benchapp/unprotected \
  --html nocopy-audit.html \
  --sarif nocopy-posture.sarif \
  --fail-on critical

# Measure Before vs. After hardening uplift
node packages/cli/bin/nocopy.mjs compare ./benchapp/unprotected ./benchapp/hardened \
  --html nocopy-delta.html

# Scaffold a GitHub Actions CI gate and Next.js build-hardening snippet
node packages/cli/bin/nocopy.mjs init . --write

# List all D1–D5 rules
node packages/cli/bin/nocopy.mjs rules
```

## Verification

```bash
node --test packages/cli/test/cli.test.mjs
```
