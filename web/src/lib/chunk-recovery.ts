const RELOAD_STORAGE_KEY = "bisect_stale_deploy_reload_at";
const RELOAD_COOLDOWN_MS = 30_000;

const CHUNK_ERROR_PATTERNS = [
  /chunkloaderror/i,
  /loading (?:css )?chunk/i,
  /failed to fetch dynamically imported module/i,
  /importing a module script failed/i,
  /error loading dynamically imported module/i,
  /failed to find server action/i,
];

function extractErrorNameAndMessage(err: unknown): { name: string; message: string } {
  if (err instanceof Error) {
    return { name: err.name || "", message: err.message || "" };
  }
  if (typeof err === "string") {
    return { name: "", message: err };
  }
  if (err && typeof err === "object") {
    const rec = err as { name?: unknown; message?: unknown; reason?: unknown };
    if (rec.reason !== undefined) {
      return extractErrorNameAndMessage(rec.reason);
    }
    return {
      name: typeof rec.name === "string" ? rec.name : "",
      message: typeof rec.message === "string" ? rec.message : "",
    };
  }
  return { name: "", message: "" };
}

/** Returns true if `err` indicates a stale Next.js bundle/chunk after a deployment. */
export function isStaleDeployChunkError(err: unknown): boolean {
  const { name, message } = extractErrorNameAndMessage(err);
  if (name === "ChunkLoadError") return true;
  if (!message) return false;
  return CHUNK_ERROR_PATTERNS.some((re) => re.test(message));
}

/**
 * Triggers at most one hard reload per 30 seconds to recover a long-lived tab from
 * stale `/_next/static/*` chunk hashes after a new deploy without risking a reload loop.
 */
export function attemptStaleDeployReload(): boolean {
  if (typeof window === "undefined") return false;
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    return false;
  }
  try {
    const raw = window.sessionStorage.getItem(RELOAD_STORAGE_KEY);
    const lastReloadAt = raw ? Number.parseInt(raw, 10) : 0;
    const now = Date.now();
    if (Number.isFinite(lastReloadAt) && lastReloadAt > 0 && now - lastReloadAt < RELOAD_COOLDOWN_MS) {
      return false;
    }
    window.sessionStorage.setItem(RELOAD_STORAGE_KEY, String(now));
  } catch {
    // Private browsing or blocked storage: skip automatic reload to guarantee no infinite loop.
    return false;
  }
  window.location.reload();
  return true;
}

/** Checks whether a captured DOM `error` event came from a missing Next.js static asset. */
export function isNextStaticAssetLoadError(event: Event): boolean {
  const target = event.target;
  if (!target || typeof target !== "object") return false;
  if ("tagName" in target) {
    const tag = String((target as { tagName?: unknown }).tagName || "").toUpperCase();
    if (tag === "SCRIPT") {
      const src = String((target as { src?: unknown }).src || "");
      return src.includes("/_next/static/");
    }
    if (tag === "LINK") {
      const href = String((target as { href?: unknown }).href || "");
      return href.includes("/_next/static/");
    }
  }
  return false;
}
