/**
 * Runtime-agnostic Web Crypto helpers (globalThis.crypto.subtle).
 * Works natively on Vercel Edge Runtime, Cloudflare Workers, Deno, Bun, and Node 20+
 * with zero node:* imports.
 */

const _encoder = new TextEncoder();

function getSubtle() {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (globalThis.crypto.subtle) is required.");
  }
  return subtle;
}

function bytesToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function createHmacSigner(secret) {
  let keyPromise = null;

  function getKey() {
    if (!keyPromise) {
      keyPromise = getSubtle().importKey(
        "raw",
        _encoder.encode(String(secret)),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
    }
    return keyPromise;
  }

  return async function hmacHex(material, hexLength = 64) {
    const key = await getKey();
    const sig = await getSubtle().sign("HMAC", key, _encoder.encode(String(material)));
    const hex = bytesToHex(sig);
    return hexLength >= hex.length ? hex : hex.slice(0, hexLength);
  };
}

export async function sha256Hex(material, hexLength = 64) {
  const digest = await getSubtle().digest("SHA-256", _encoder.encode(String(material)));
  const hex = bytesToHex(digest);
  return hexLength >= hex.length ? hex : hex.slice(0, hexLength);
}
