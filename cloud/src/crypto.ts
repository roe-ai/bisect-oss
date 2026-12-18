const HEX_64_RE = /^[0-9a-f]{64}$/i;
const encoder = new TextEncoder();

/**
 * Constant-time comparison of two equal-length byte buffers.
 * Uses Cloudflare Workers' `crypto.subtle.timingSafeEqual` when available and falls back
 * to a branchless XOR fold (for Node/Vitest environments where SubtleCrypto lacks it).
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Constant-time string comparison that hashes both inputs with SHA-256 first so
 * length mismatches never leak timing information.
 */
export async function timingSafeEqualStrings(
  provided: string,
  expected: string,
): Promise<boolean> {
  if (!provided || !expected) {
    return false;
  }
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return timingSafeEqualBytes(new Uint8Array(providedHash), new Uint8Array(expectedHash));
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    out[i] = byte;
  }
  return out;
}

/**
 * Computes `sha256=<hex>` HMAC-SHA256 signature for a payload (exported for tests).
 */
export async function computeGitHubSignature(
  payload: string | ArrayBuffer | Uint8Array,
  secret: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const bytes =
    typeof payload === "string"
      ? encoder.encode(payload)
      : payload instanceof Uint8Array
        ? payload
        : new Uint8Array(payload);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
  const hex = Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256=${hex}`;
}

/**
 * Verifies GitHub's `X-Hub-Signature-256: sha256=<hex>` header at the edge in constant time.
 */
export async function verifyGitHubWebhookSignature(
  payload: string | ArrayBuffer | Uint8Array,
  signatureHeader: string | null | undefined,
  secret: string | undefined,
): Promise<boolean> {
  if (!secret || !signatureHeader || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const hexDigest = signatureHeader.slice("sha256=".length).trim();
  if (!HEX_64_RE.test(hexDigest)) {
    return false;
  }
  const providedBytes = hexToBytes(hexDigest);
  if (!providedBytes) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const bytes =
    typeof payload === "string"
      ? encoder.encode(payload)
      : payload instanceof Uint8Array
        ? payload
        : new Uint8Array(payload);
  const expectedMac = new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
  return timingSafeEqualBytes(providedBytes, expectedMac);
}

/**
 * Verifies the `X-Bisect-Internal-Secret` header in constant time (fails closed when unset).
 */
export async function verifyInternalSecret(
  request: Request,
  expectedSecret: string | undefined,
): Promise<boolean> {
  const expected = expectedSecret?.trim() ?? "";
  if (!expected) {
    return false;
  }
  const provided = (request.headers.get("X-Bisect-Internal-Secret") ?? "").trim();
  if (!provided) {
    return false;
  }
  return timingSafeEqualStrings(provided, expected);
}
