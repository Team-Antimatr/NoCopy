import { RULES } from "../scanner/rules.mjs";

function toSarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "moderate") return "warning";
  return "note";
}

function toSecuritySeverity(severity) {
  if (severity === "critical") return "9.3";
  if (severity === "high") return "7.5";
  if (severity === "moderate") return "5.2";
  return "2.8";
}

/**
 * Emit SARIF 2.1.0 JSON for native GitHub Code Scanning / Security tab integration.
 */
export function renderSarifReport(result) {
  const usedRuleIds = new Set(result.findings.map((f) => f.ruleId));
  const rules = [...usedRuleIds]
    .sort()
    .map((id) => {
      const r = RULES[id];
      return {
        id: r.ruleId,
        name: r.ruleId.replace(/-/g, ""),
        shortDescription: { text: r.title },
        fullDescription: { text: r.summary },
        help: {
          text: `${r.remediation}${r.fixExample ? `\n\nExample:\n${r.fixExample}` : ""}`,
        },
        properties: {
          tags: ["security", "ip-protection", r.dimension, r.vector],
          "security-severity": toSecuritySeverity(r.severity),
        },
      };
    });

  const results = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: {
      text: `${f.title}. ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file,
          },
          region: {
            startLine: Math.max(1, f.line || 1),
          },
        },
      },
    ],
    properties: {
      dimension: f.dimension,
      severity: f.severity,
      vector: f.vector,
      effortBand: result.effortBand,
    },
  }));

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "NoCopy Cloneability Scanner",
            version: result.version,
            informationUri: "https://github.com/Team-Antimatr/NoCopy",
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
