export type Severity = "critical" | "high" | "moderate" | "low";
export type DimensionId = "D1" | "D2" | "D3" | "D4" | "D5" | "D6";
export type EffortBand =
  | "Automated < 1 hr extraction"
  | "Scripted recon exposed"
  | "Partial surface exposed"
  | "Blocked (manual rebuild required)";

export interface Finding {
  ruleId: string;
  dimension: DimensionId;
  severity: Severity;
  title: string;
  vector: string;
  file: string;
  line: number;
  snippet: string;
  summary: string;
  remediation: string;
  fixExample?: string;
}

export interface DimensionSummary {
  id: DimensionId;
  name: string;
  subtitle: string;
  rating: Severity;
  findingCount: number;
  advisory?: string;
}

export interface ProjectMeta {
  targetDir: string;
  projectName: string;
  stack: string[];
  filesScanned: number;
  bytesScanned: number;
  durationMs: number;
  scannedAt: string;
  zeroSourceRetention: true;
  configSignals: {
    hasNextConfig: boolean;
    hasViteConfig: boolean;
    stripsReactTestIdsInProd: boolean;
    prodSourceMapsEnabled: boolean;
    hasCiPostureWorkflow: boolean;
  };
}

export interface ScanResult {
  version: string;
  meta: ProjectMeta;
  effortBand: EffortBand;
  p0GateTriggered: boolean;
  dimensions: DimensionSummary[];
  findings: Finding[];
  counts: Record<Severity, number>;
}

export interface ComparisonResult {
  before: ScanResult;
  after: ScanResult;
  resolvedCount: number;
  remainingCount: number;
  newCount: number;
  resolvedRuleIds: string[];
}

export function scanProject(targetDir: string): ScanResult;
export function compareProjects(beforeDir: string, afterDir: string): ComparisonResult;
export function renderTerminalReport(result: ScanResult, options?: { color?: boolean }): string;
export function renderTerminalComparison(comp: ComparisonResult, options?: { color?: boolean }): string;
export function renderHtmlReport(result: ScanResult, comparison?: ComparisonResult): string;
export function renderSarifReport(result: ScanResult): string;
export function renderMarkdownReport(result: ScanResult, comparison?: ComparisonResult): string;
