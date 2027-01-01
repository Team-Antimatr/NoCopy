/**
 * Covert, schema-native per-tenant Trap-Street Watermarking Engine.
 *
 * Uses Web Crypto API (zero node:* imports) for native Edge Runtime & Cloudflare Workers support.
 * Replaces obvious "_trace_wm" debug keys with:
 *   1. Schema-native synthetic canary records (`ref_<8hex>` / 32-bit keyspace -> high confidence).
 *   2. Adaptive 24-32 bit sub-unit numeric precision fingerprints (high confidence at >= 24 bits,
 *      explicit `soft_signal` at 12-23 bits to avoid false-positive accusations on small arrays).
 */

import { createHmacSigner, sha256Hex } from "./crypto.mjs";

const MIN_SOFT_BITS = 12;
const HIGH_CONFIDENCE_BITS = 24;
const MAX_PRECISION_BITS = 32;

function computeBucket(nowMs, bucketHours) {
  return Math.floor(nowMs / (bucketHours * 3600 * 1000));
}

function digestToBitArray(hexDigest, bitCount) {
  const bits = new Array(bitCount);
  // Read up to 32 bits safely using BigInt (avoids signed 32-bit JS bitwise overflow)
  const hexChars = Math.ceil(bitCount / 4);
  const val = BigInt(`0x${hexDigest.slice(0, hexChars)}`);
  for (let i = 0; i < bitCount; i++) {
    bits[i] = Number((val >> BigInt(i)) & 1n);
  }
  return bits;
}

export function createTrapStreetEngine(options) {
  if (!options || !options.secret || !options.tenantId) {
    throw new Error("createTrapStreetEngine requires 'secret' and 'tenantId'.");
  }

  const { secret, tenantId, bucketHours = 24 } = options;
  const hmacHex = createHmacSigner(secret);

  async function deriveCommitmentForBucket(accountId, bucket) {
    const digest = await hmacHex(`trapstreet:${tenantId}:${accountId}:${bucket}`, 64);
    const tag = digest.slice(0, 8); // 32-bit schema-neutral alphanumeric identifier
    const commitmentHash = await sha256Hex(`commit:${tenantId}:${tag}:${bucket}`, 32);
    return { tag, bucket, commitmentHash, digest };
  }

  async function deriveCommitment(accountId, nowMs = Date.now()) {
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, commitmentHash } = await deriveCommitmentForBucket(accountId, bucket);
    return { tag, bucket, commitmentHash };
  }

  /**
   * Deterministically splice a single benign, schema-matching canary record into a paginated
   * API/RAG list without adding telltale debug field names.
   */
  async function injectCanaryRecord(items, accountId, templateBuilder, nowMs = Date.now()) {
    if (!Array.isArray(items)) {
      throw new Error("injectCanaryRecord expects an array of records.");
    }
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, commitmentHash, digest } = await deriveCommitmentForBucket(accountId, bucket);
    const canary = {
      id: `ref_${tag}`,
      revision: `r${tag}`,
      bucket,
    };
    const record = templateBuilder(canary);
    const copy = items.slice();
    const pos = copy.length > 0 ? parseInt(digest.slice(8, 12), 16) % (copy.length + 1) : 0;
    copy.splice(pos, 0, record);
    return {
      items: copy,
      commitmentHash,
      injectedIndex: pos,
    };
  }

  /**
   * Encode an adaptive 12-32 bit HMAC signature into harmless 1e-4 sub-unit precision digits.
   * Uses up to 32 bits when >= 24 numeric slots exist (high forensic confidence, < 0.005% collision
   * across 800 checks); shorter 12-23 element arrays are flagged as `soft_signal` confidence.
   */
  async function embedPrecisionFingerprint(values, accountId, nowMs = Date.now()) {
    if (!Array.isArray(values)) {
      throw new Error("embedPrecisionFingerprint expects an array of numbers.");
    }
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, digest } = await deriveCommitmentForBucket(accountId, bucket);
    const numericCount = values.filter((v) => typeof v === "number" && Number.isFinite(v)).length;
    const bitWidth = Math.min(MAX_PRECISION_BITS, numericCount);
    const bits = bitWidth >= MIN_SOFT_BITS ? digestToBitArray(digest, bitWidth) : [];

    let bitIdx = 0;
    const watermarked = values.map((val) => {
      if (typeof val !== "number" || !Number.isFinite(val)) return val;
      if (bitIdx >= bits.length) return val;
      const bit = bits[bitIdx++];
      const base = Math.round(val * 100) / 100;
      const delta = bit === 1 ? 0.0007 : 0.0003;
      return Number((base + delta).toFixed(4));
    });

    const confidence =
      bitWidth >= HIGH_CONFIDENCE_BITS
        ? "high"
        : bitWidth >= MIN_SOFT_BITS
        ? "soft_signal"
        : "insufficient";

    return { values: watermarked, tag, bucket, bitWidth, confidence };
  }

  /**
   * Verify whether a leaked JSON/text payload or numeric dataset contains a Trap-Street
   * canary belonging to any candidate account over the recent lookback window.
   */
  async function verifyAttribution(
    leakedPayload,
    candidateAccountIds,
    lookbackBuckets = 7,
    nowMs = Date.now()
  ) {
    const rawStr =
      typeof leakedPayload === "string" ? leakedPayload : JSON.stringify(leakedPayload || {});

    const currentBucket = computeBucket(nowMs, bucketHours);
    const attributions = [];
    const seen = new Set();

    // Extract up to 32 valid watermark bits from a leaked numeric array
    let extractedBits = null;
    if (Array.isArray(leakedPayload)) {
      const nums = leakedPayload.filter((v) => typeof v === "number" && Number.isFinite(v));
      if (nums.length >= MIN_SOFT_BITS) {
        const cap = Math.min(MAX_PRECISION_BITS, nums.length);
        const bits = [];
        for (let i = 0; i < cap; i++) {
          const frac = Math.round((nums[i] - Math.round(nums[i] * 100) / 100) * 10000);
          if (frac === 7) bits.push(1);
          else if (frac === 3) bits.push(0);
          else break;
        }
        if (bits.length >= MIN_SOFT_BITS) {
          extractedBits = bits;
        }
      }
    }

    for (const accountId of candidateAccountIds) {
      for (let offset = 0; offset <= lookbackBuckets; offset++) {
        const bucket = currentBucket - offset;
        const { tag, digest } = await deriveCommitmentForBucket(accountId, bucket);
        const key = `${accountId}:${bucket}`;

        if (!seen.has(key) && (rawStr.includes(`ref_${tag}`) || rawStr.includes(`r${tag}`))) {
          seen.add(key);
          attributions.push({
            accountId,
            bucket,
            tag,
            matchType: "canary_record",
            bitWidth: 32,
            confidence: "high",
          });
          continue;
        }

        if (extractedBits !== null && !seen.has(key)) {
          const width = extractedBits.length;
          const expectedBits = digestToBitArray(digest, width);
          let allMatch = true;
          for (let i = 0; i < width; i++) {
            if (extractedBits[i] !== expectedBits[i]) {
              allMatch = false;
              break;
            }
          }
          if (allMatch) {
            seen.add(key);
            attributions.push({
              accountId,
              bucket,
              tag,
              matchType: "precision_fingerprint",
              bitWidth: width,
              confidence: width >= HIGH_CONFIDENCE_BITS ? "high" : "soft_signal",
            });
          }
        }
      }
    }

    const highConfidenceMatched = attributions.some((a) => a.confidence === "high");
    return {
      matched: attributions.length > 0,
      highConfidenceMatched,
      attributions,
    };
  }

  return {
    deriveCommitment,
    injectCanaryRecord,
    embedPrecisionFingerprint,
    verifyAttribution,
  };
}
