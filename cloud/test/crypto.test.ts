import { describe, expect, it } from "vitest";
import {
  computeGitHubSignature,
  timingSafeEqualStrings,
  verifyGitHubWebhookSignature,
  verifyInternalSecret,
} from "../src/crypto";

describe("crypto helpers", () => {
  const secret = "whsec_bisect_test_secret_12345";
  const payload = JSON.stringify({ action: "opened", number: 42 });

  it("verifies a valid GitHub HMAC-SHA256 signature for string and Uint8Array payloads", async () => {
    const sig = await computeGitHubSignature(payload, secret);
    expect(sig).toMatch(/^sha256=[0-9a-f]{64}$/);
    expect(await verifyGitHubWebhookSignature(payload, sig, secret)).toBe(true);

    const bytes = new TextEncoder().encode(payload);
    expect(await verifyGitHubWebhookSignature(bytes, sig.toUpperCase().replace("SHA256=", "sha256="), secret)).toBe(true);
  });

  it("rejects invalid, tampered, missing-prefix, truncated, or missing-secret GitHub signatures", async () => {
    const validSig = await computeGitHubSignature(payload, secret);
    const bareHex = validSig.slice("sha256=".length);

    expect(await verifyGitHubWebhookSignature(payload, bareHex, secret)).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload + " ", validSig, secret)).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, validSig, "wrong_secret")).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, "sha256=deadbeef", secret)).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, "sha256=" + "z".repeat(64), secret)).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, null, secret)).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, validSig, "")).toBe(false);
    expect(await verifyGitHubWebhookSignature(payload, validSig, undefined)).toBe(false);
  });

  it("compares strings in constant time across matching, differing, and variable lengths", async () => {
    expect(await timingSafeEqualStrings("alpha-secret", "alpha-secret")).toBe(true);
    expect(await timingSafeEqualStrings("alpha-secret", "alpha-secreu")).toBe(false);
    expect(await timingSafeEqualStrings("short", "much-longer-secret")).toBe(false);
    expect(await timingSafeEqualStrings("", "")).toBe(false);
  });

  it("verifies X-Bisect-Internal-Secret header and fails closed when unconfigured", async () => {
    const req = new Request("https://cloud.bisect.example.com/internal/events/publish", {
      headers: { "X-Bisect-Internal-Secret": "  top-secret-token  " },
    });
    expect(await verifyInternalSecret(req, "top-secret-token")).toBe(true);
    expect(await verifyInternalSecret(req, "different-token")).toBe(false);
    expect(await verifyInternalSecret(req, "")).toBe(false);
    expect(await verifyInternalSecret(req, undefined)).toBe(false);

    const missingHeader = new Request("https://cloud.bisect.example.com/internal/events/publish");
    expect(await verifyInternalSecret(missingHeader, "top-secret-token")).toBe(false);
  });
});
