/**
 * Scaffolds a Zero-Source-Retention GitHub Actions IP Posture workflow
 * and a copy-paste Next.js build-hardening config block.
 */

export const GITHUB_WORKFLOW_YAML = `name: NoCopy IP Posture Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  cloneability-posture:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"

      # Runs 100% locally inside your GitHub runner (Zero-Source-Retention)
      - name: Run NoCopy Cloneability & IP Exposure Audit
        run: |
          node packages/cli/bin/nocopy.mjs scan . \\
            --fail-on critical \\
            --sarif nocopy-posture.sarif \\
            --html nocopy-posture.html

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: nocopy-posture.sarif

      - name: Archive Posture HTML Report (DTSA Build Audit Trail)
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: nocopy-posture-report
          path: nocopy-posture.html
          retention-days: 90
`;

export const NEXT_CONFIG_SNIPPET = `// next.config.ts — Zero-latency build-time hardening (0 ms runtime overhead, 100% WCAG safe)
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Never publish production source maps to public CDN paths (upload privately to Sentry/Datadog)
  productionBrowserSourceMaps: false,
  compiler: {
    // Strip QA/telemetry selectors targeted by alextnetto/res while keeping all WCAG aria-* intact
    reactRemoveProperties: {
      properties: [
        "^data-testid$",
        "^data-test$",
        "^data-cy$",
        "^data-qa$",
        "^data-pendo-id$",
        "^data-sentry-component$",
      ],
    },
  },
};

export default nextConfig;
`;
