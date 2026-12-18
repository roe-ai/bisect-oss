/**
 * Headless Mermaid v11 syntax validator invoked by `roe_bisect.kb.quality`.
 *
 * Reads JSON `{ "blocks": ["flowchart LR\n...", ...] }` from stdin, runs the exact
 * `mermaid.parse()` grammar used by the Next.js dashboard, and writes JSON
 * `{ "results": [{ "index": 0, "ok": true }, ...] }` to stdout.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function findExisting(candidates) {
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

async function main() {
  const baseDir = process.argv[2];
  if (!baseDir) {
    throw new Error("Missing node_modules root directory argument.");
  }
  const nodeModulesDir =
    path.basename(baseDir) === "node_modules" ? baseDir : path.join(baseDir, "node_modules");

  const mermaidEntry = findExisting([
    path.join(nodeModulesDir, "mermaid", "dist", "mermaid.core.mjs"),
    path.join(nodeModulesDir, "mermaid", "dist", "mermaid.esm.min.mjs"),
  ]);
  if (!mermaidEntry) {
    throw new Error(`Could not locate mermaid ESM bundle under ${nodeModulesDir}`);
  }

  const dompurifyEntry = findExisting([
    path.join(nodeModulesDir, "dompurify", "dist", "purify.es.mjs"),
    path.join(nodeModulesDir, "mermaid", "node_modules", "dompurify", "dist", "purify.es.mjs"),
  ]);
  if (dompurifyEntry) {
    const dpMod = await import(pathToFileURL(dompurifyEntry).href);
    const dp = dpMod.default || dpMod;
    if (dp && (typeof dp === "function" || typeof dp === "object")) {
      dp.sanitize = (s) => String(s ?? "");
      dp.addHook = () => {};
      dp.removeAllHooks = () => {};
    }
  }

  globalThis.window = globalThis;
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  globalThis.DOMParser = class {
    parseFromString() {
      return { documentElement: { textContent: "" } };
    }
  };
  globalThis.document = {
    nodeType: 9,
    createElement: () => ({
      style: {},
      setAttribute: () => {},
      appendChild: () => {},
      getElementsByTagName: () => [],
      getBoundingClientRect: () => ({ width: 100, height: 20 }),
    }),
    createElementNS: () => ({
      style: {},
      setAttribute: () => {},
      appendChild: () => {},
      getBBox: () => ({ x: 0, y: 0, width: 100, height: 20 }),
    }),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    head: { appendChild: () => {} },
    body: { appendChild: () => {} },
    implementation: { createHTMLDocument: () => ({ createElement: () => ({}) }) },
  };

  const { default: mermaid } = await import(pathToFileURL(mermaidEntry).href);
  mermaid.initialize({
    startOnLoad: false,
    securityLevel: "strict",
    suppressErrorRendering: true,
  });

  const rawInput = await readStdin();
  const payload = JSON.parse(rawInput || "{}");
  const blocks = Array.isArray(payload.blocks) ? payload.blocks : [];
  const results = [];

  for (let i = 0; i < blocks.length; i += 1) {
    const code = typeof blocks[i] === "string" ? blocks[i] : "";
    if (!code.trim()) {
      results.push({ index: i, ok: false, error: "Empty Mermaid diagram block." });
      continue;
    }
    try {
      await mermaid.parse(code);
      results.push({ index: i, ok: true });
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String(err.message)
          : String(err);
      results.push({ index: i, ok: false, error: msg.slice(0, 800) });
    }
  }

  process.stdout.write(JSON.stringify({ results }) + "\n");
}

main().catch((err) => {
  process.stderr.write(String(err?.stack || err) + "\n");
  process.exit(1);
});
