/**
 * Covert, schema-native per-tenant Trap-Street Watermarking Engine.
 *
 * Replaces obvious "_trace_wm" debug keys with subtle, deterministic per-account
 * canaries embedded natively inside API catalog arrays and numeric datasets so
 * unauthorized extraction can be cryptographically attributed to the exact source account.
 */

import crypto from "node:crypto";

function computeBucket(nowMs, bucketHours) {
  return Math.floor(nowMs / (bucketHours * 3600 * 1000));
}

export function createTrapStreetEngine(options) {
  if (!options || !options.secret || !options.tenantId) {
    throw new Error("createTrapStreetEngine requires 'secret' and 'tenantId'.");
  }

  const { secret, tenantId, bucketHours = 24 } = options;

  function deriveCommitmentForBucket(accountId, bucket) {
    const digest = crypto
      .createHmac("sha256", secret)
      .update(`trapstreet:${tenantId}:${accountId}:${bucket}`)
      .digest("hex");
    // Compact, schema-neutral alphanumeric tag (looks like a normal SKU/revision/etag suffix)
    const tag = digest.slice(0, 8);
    const commitmentHash = crypto
      .createHash("sha256")
      .update(`commit:${tenantId}:${tag}:${bucket}`)
      .digest("hex")
      .slice(0, 32);
    return { tag, bucket, commitmentHash, digest };
  }

  function deriveCommitment(accountId, nowMs = Date.now()) {
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, commitmentHash } = deriveCommitmentForBucket(accountId, bucket);
    return { tag, bucket, commitmentHash };
  }

  /**
   * Deterministically splice a single benign, schema-matching canary record into a paginated
   * API/RAG list without adding telltale debug field names.
   */
  function injectCanaryRecord(items, accountId, templateBuilder, nowMs = Date.now()) {
    if (!Array.isArray(items)) {
      throw new Error("injectCanaryRecord expects an array of records.");
    }
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, commitmentHash, digest } = deriveCommitmentForBucket(accountId, bucket);
    const canary = {
      id: `ref_${tag}`,
      revision: `r${tag.slice(0, 6)}`,
      bucket,
    };
    const record = templateBuilder(canary);
    const copy = items.slice();
    const pos = copy.length > 0 ? (parseInt(digest.slice(8, 12), 16) % (copy.length + 1)) : 0;
    copy.splice(pos, 0, record);
    return {
      items: copy,
      commitmentHash,
      injectedIndex: pos,
    };
  }

  /**
   * Deterministically encode an account's 12-bit HMAC signature into harmless 1e-4 sub-unit
   * precision bits across numeric analytics/pricing arrays (imperceptible to UI, verifiable in scrapes).
   */
  function embedPrecisionFingerprint(values, accountId, nowMs = Date.now()) {
    if (!Array.isArray(values)) {
      throw new Error("embedPrecisionFingerprint expects an array of numbers.");
    }
    const bucket = computeBucket(nowMs, bucketHours);
    const { tag, digest } = deriveCommitmentForBucket(accountId, bucket);
    const bitsInt = parseInt(digest.slice(0, 3), 16); // 12-bit fingerprint

    const watermarked = values.map((val, idx) => {
      if (typeof val !== "number" || !Number.isFinite(val)) return val;
      if (idx >= 12) return val;
      const bit = (bitsInt >> idx) & 1;
      const base = Math.round(val * 100) / 100;
      const delta = bit === 1 ? 0.0007 : 0.0003;
      return Number((base + delta).toFixed(4));
    });

    return { values: watermarked, tag, bucket };
  }

  /**
   * Verify whether a leaked JSON/text payload or numeric dataset contains a Trap-Street
   * canary belonging to any candidate account over the recent lookback window.
   */
  function verifyAttribution(leakedPayload, candidateAccountIds, lookbackBuckets = 7, nowMs = Date.now()) {
    const rawStr =
      typeof leakedPayload === "string"
        ? leakedPayload
        : JSON.stringify(leakedPayload || {});

    const currentBucket = computeBucket(nowMs, bucketHours);
    const attributions = [];
    const seen = new Set();

    // Check numeric precision fingerprint if caller passed an array of numbers
    const numericSample =
      Array.isArray(leakedPayload) && leakedPayload.length >= 12 && leakedPayload.slice(0, 12).every((v) => typeof v === "number")
        ? leakedPayload.slice(0, 12)
        : null;

    let extractedBits = null;
    if (numericSample) {
      let bits = 0;
      let valid = true;
      for (let i = 0; i < 12; i++) {
        const frac = Math.round((numericSample[i] - Math.round(numericSample[i] * 100) / 100) * 10000);
        if (frac === 7) bits |= 1 << i;
        else if (frac !== 3) {
          valid = false;
          break;
        }
      }
      if (valid) extractedBits = bits;
    }

    for (const accountId of candidateAccountIds) {
      for (let offset = 0; offset <= lookbackBuckets; offset++) {
        const bucket = currentBucket - offset;
        const { tag, digest } = deriveCommitmentForBucket(accountId, bucket);
        const key = `${accountId}:${bucket}`;

        if (!seen.has(key) && (rawStr.includes(`ref_${tag}`) || rawStr.includes(`r${tag.slice(0, 6)}`))) {
          seen.add(key);
          attributions.push({ accountId, bucket, tag, matchType: "canary_record" });
          continue;
        }

        if (extractedBits !== null && !seen.has(key)) {
          const expectedBits = parseInt(digest.slice(0, 3), 16);
          if (extractedBits === expectedBits) {
            seen.add(key);
            attributions.push({ accountId, bucket, tag, matchType: "precision_fingerprint" });
          }
        }
      }
    }

    return {
      matched: attributions.length > 0,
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
