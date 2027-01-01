export interface WithNoCopyOptions {
  stripSelectors?: string[];
  disableSourceMaps?: boolean;
  securityHeaders?: boolean;
}

export type ShieldMode = "SHADOW" | "SILENT_CANARY" | "ADAPTIVE_ENFORCE";
export type ReconTier = "clean" | "watch" | "canary" | "enforce";
export type AttributionConfidence = "high" | "soft_signal" | "insufficient";

export interface ReconState {
  events: Array<{ ts: number; path: string; query: string }>;
  riskScore: number;
  updatedAt: number;
}

export interface ReconStore {
  get(key: string): Promise<ReconState | null> | ReconState | null;
  set(key: string, state: ReconState, ttlSeconds: number): Promise<void> | void;
}

export interface EdgeShieldOptions {
  tenantId: string;
  secret: string;
  mode?: ShieldMode;
  timeoutMs?: number;
  windowSeconds?: number;
  ttlSeconds?: number;
  routeCrawlThreshold?: number;
  enumThreshold?: number;
  store?: ReconStore;
  getAccountId?: (request: Request) => string | null | undefined;
}

export interface EdgeDecision {
  tenantId: string;
  identityScope: "account" | "ip32";
  tier: ReconTier;
  action: "allow" | "canary" | "throttle";
  riskScore: number;
  signals: string[];
  /** Internal request headers to forward downstream via applyInternalHeaders(); never expose on client HTTP responses. */
  internalRequestHeaders: Record<string, string>;
  failedOpen: boolean;
  latencyMs: number;
}

export interface TrapStreetOptions {
  secret: string;
  tenantId: string;
  bucketHours?: number;
}

export interface AttributionMatch {
  accountId: string;
  bucket: number;
  tag: string;
  matchType: "canary_record" | "precision_fingerprint";
  bitWidth: number;
  confidence: "high" | "soft_signal";
}

export function withNoCopy<T extends Record<string, unknown>>(
  nextConfig?: T,
  options?: WithNoCopyOptions
): T;

export class MemoryReconStore implements ReconStore {
  get(key: string): ReconState | null;
  set(key: string, state: ReconState, ttlSeconds: number): void;
  clear(): void;
}

export function applyInternalHeaders(request: Request, decision: EdgeDecision): Headers;

export function createNoCopyEdgeShield(options: EdgeShieldOptions): {
  evaluate: (request: Request, nowMs?: number) => Promise<EdgeDecision>;
};

export function createTrapStreetEngine(options: TrapStreetOptions): {
  deriveCommitment: (
    accountId: string,
    nowMs?: number
  ) => Promise<{ tag: string; bucket: number; commitmentHash: string }>;
  injectCanaryRecord: <T extends Record<string, unknown>>(
    items: T[],
    accountId: string,
    templateBuilder: (canary: { id: string; revision: string; bucket: number }) => T,
    nowMs?: number
  ) => Promise<{ items: T[]; commitmentHash: string; injectedIndex: number }>;
  embedPrecisionFingerprint: (
    values: number[],
    accountId: string,
    nowMs?: number
  ) => Promise<{
    values: number[];
    tag: string;
    bucket: number;
    bitWidth: number;
    confidence: AttributionConfidence;
  }>;
  verifyAttribution: (
    leakedPayload: string | number[] | Record<string, unknown>,
    candidateAccountIds: string[],
    lookbackBuckets?: number,
    nowMs?: number
  ) => Promise<{
    matched: boolean;
    highConfidenceMatched: boolean;
    attributions: AttributionMatch[];
  }>;
};
