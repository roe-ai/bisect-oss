import fs from "node:fs";
import path from "node:path";
import { Worker } from "node:worker_threads";

import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_DIAGRAMS = 100;
const MAX_DIAGRAM_CHARS = 100_000;
const WORKER_TIMEOUT_MS = 4_000;

interface ValidationResult {
  ok: boolean;
  error?: string;
}

interface MermaidBundlePaths {
  mermaidEntry: string;
  dompurifyEntry: string | null;
}

function findExisting(candidates: string[]): string | null {
  for (const candidate of candidates) {
    try {
      if (candidate && fs.existsSync(candidate)) {
        return candidate;
      }
    } catch {
      // Ignore inaccessible candidate paths.
    }
  }
  return null;
}

function locateMermaidBundle(): MermaidBundlePaths | null {
  const cwd = process.cwd();
  const nodeModulesDirs = Array.from(
    new Set([
      path.join(cwd, "node_modules"),
      path.join(cwd, "..", "node_modules"),
      path.join(cwd, "web", "node_modules"),
    ])
  );

  for (const dir of nodeModulesDirs) {
    const mermaidEntry = findExisting([
      path.join(dir, "mermaid", "dist", "mermaid.core.mjs"),
      path.join(dir, "mermaid", "dist", "mermaid.esm.min.mjs"),
    ]);
    if (mermaidEntry) {
      const dompurifyEntry = findExisting([
        path.join(dir, "dompurify", "dist", "purify.es.mjs"),
        path.join(dir, "mermaid", "node_modules", "dompurify", "dist", "purify.es.mjs"),
      ]);
      return { mermaidEntry, dompurifyEntry };
    }
  }
  return null;
}

// Execute Mermaid's headless DOM shim inside an isolated worker_threads Worker so
// globalThis.window / globalThis.document are NEVER mutated on the Next.js server thread.
const MERMAID_WORKER_SCRIPT = `
const { parentPort, workerData } = require("node:worker_threads");
const { pathToFileURL } = require("node:url");

(async () => {
  const { mermaidEntry, dompurifyEntry, diagrams } = workerData;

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

  const results = [];
  for (const item of diagrams) {
    if (typeof item !== "string") {
      results.push({ ok: false, error: "Diagram entry must be a string." });
      continue;
    }
    const trimmed = item.trim();
    if (!trimmed) {
      results.push({ ok: false, error: "Empty Mermaid diagram block." });
      continue;
    }
    try {
      await mermaid.parse(trimmed);
      results.push({ ok: true });
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String(err.message)
          : String(err);
      results.push({ ok: false, error: msg.slice(0, 800) });
    }
  }
  parentPort.postMessage({ ok: true, results });
})().catch((err) => {
  parentPort.postMessage({ ok: false, error: String(err) });
});
`;

function validateWithMermaidWorker(
  bundle: MermaidBundlePaths,
  diagrams: unknown[]
): Promise<ValidationResult[] | null> {
  return new Promise((resolve) => {
    let settled = false;
    let worker: Worker;
    try {
      worker = new Worker(MERMAID_WORKER_SCRIPT, {
        eval: true,
        workerData: {
          mermaidEntry: bundle.mermaidEntry,
          dompurifyEntry: bundle.dompurifyEntry,
          diagrams,
        },
      });
    } catch {
      resolve(null);
      return;
    }

    const finish = (results: ValidationResult[] | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      void worker.terminate().catch(() => {});
      resolve(results);
    };

    const timer = setTimeout(() => {
      finish(null);
    }, WORKER_TIMEOUT_MS);

    worker.on("message", (msg: { ok?: boolean; results?: ValidationResult[] }) => {
      if (msg && msg.ok && Array.isArray(msg.results)) {
        finish(msg.results);
      } else {
        finish(null);
      }
    });
    worker.on("error", () => finish(null));
    worker.on("exit", () => finish(null));
  });
}

// Deterministic fallback validator matching `roe_bisect.kb.quality` Mermaid v11 checks.
const MERMAID_HEADER_RE =
  /^(?:flowchart(?:\s+(?:TB|TD|BT|RL|LR))?|graph(?:\s+(?:TB|TD|BT|RL|LR))?|sequenceDiagram|stateDiagram(?:-v2)?|classDiagram(?:-v2)?|erDiagram|gantt|pie|mindmap|timeline|gitGraph|journey|quadrantChart|requirementDiagram|C4Context|C4Container|C4Component|C4Dynamic|C4Deployment|xychart-beta|block-beta|architecture-beta|packet-beta|kanban|sankey-beta|zenuml)\b/i;

const SEQ_MSG_OR_NOTE_RE =
  /^(\s*(?:Note\s+(?:left\s+of|right\s+of|over)\s+[^:\n]+:\s*|[^\s:%][^:\n]*?(?:<<-->>|<<->>|-->>|->>|-->|->|--\)|-\)|--x|-x)[^:\n]+:\s*|(?:par|and|alt|else|opt|loop|critical|option)\s+))(.+)$/;

const HTML_ENTITY_BEFORE_SEMI_RE = /&(?:#[0-9]{1,6}|#x[0-9a-fA-F]{1,6}|[a-zA-Z]{2,10})$/;

const FLOW_SKIP_PREFIXES = [
  "%%",
  "subgraph ",
  "classdef ",
  "class ",
  "style ",
  "linkstyle ",
  "click ",
  "direction ",
  "acctitle",
  "accdescr",
];

const FLOW_PIPE_EDGE_RE =
  /(?:<--?>|-->|---|-\.->|-\.-|==>|===|--o|--x|o--o|x--x|~~~)\s*(?:\|"[^"\n]*"\||\|([^|\n]+)\|)/g;
const RISKY_UNQUOTED_LABEL_RE = /[()[\]{}/*:<>;#&\\"']/;

function stripFrontmatterAndComments(code: string): {
  header: string;
  headerLineIdx: number;
  body: string[];
} {
  const lines = code.replace(/\r\n?/g, "\n").split("\n");
  let idx = 0;
  while (idx < lines.length) {
    const s = lines[idx].trim();
    if (!s || s.startsWith("%%")) {
      idx += 1;
      continue;
    }
    if (s === "---") {
      idx += 1;
      while (idx < lines.length && lines[idx].trim() !== "---") {
        idx += 1;
      }
      if (idx < lines.length) idx += 1;
      continue;
    }
    break;
  }
  if (idx >= lines.length) return { header: "", headerLineIdx: -1, body: [] };
  return { header: lines[idx].trim(), headerLineIdx: idx, body: lines.slice(idx + 1) };
}

function hasUnescapedSemicolon(payload: string): boolean {
  const withoutBrSemi = payload.replace(/;\s*(?=<br\s*\/?>)/gi, "");
  for (let i = 0; i < withoutBrSemi.length; i += 1) {
    if (withoutBrSemi[i] === ";") {
      const lookback = withoutBrSemi.slice(Math.max(0, i - 12), i);
      if (!HTML_ENTITY_BEFORE_SEMI_RE.test(lookback)) {
        return true;
      }
    }
  }
  return false;
}

function validateBracketsOnLine(line: string, lineNumber: number): string | null {
  let inQuote = false;
  const stack: string[] = [];
  const matching: Record<string, string> = { ")": "(", "]": "[", "}": "{" };

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"' && line[i - 1] !== "\\") {
      inQuote = !inQuote;
      continue;
    }
    if (inQuote) continue;
    if (ch === "(" || ch === "[" || ch === "{") {
      stack.push(ch);
    } else if (ch === ")" || ch === "]" || ch === "}") {
      const expected = matching[ch];
      if (stack.length > 0 && stack[stack.length - 1] === expected) {
        stack.pop();
      } else if (ch === "]" && line.slice(0, i).includes(">")) {
        continue;
      } else {
        return `Line ${lineNumber} has an unmatched closing '${ch}'.`;
      }
    }
  }

  if (inQuote) {
    return `Line ${lineNumber} has an unclosed double quote.`;
  }
  if (stack.length > 0) {
    return `Line ${lineNumber} has an unclosed '${stack[stack.length - 1]}'.`;
  }
  return null;
}

function validateMermaidDeterministic(rawCode: string): ValidationResult {
  const code = rawCode.trim();
  if (!code) {
    return { ok: false, error: "Mermaid diagram block is empty." };
  }
  if (code.includes("```")) {
    return { ok: false, error: "Mermaid diagram contains an embedded markdown code fence." };
  }

  const { header, headerLineIdx, body } = stripFrontmatterAndComments(code);
  if (!header) {
    return {
      ok: false,
      error: "Mermaid diagram is missing a diagram type header (e.g. flowchart LR or sequenceDiagram).",
    };
  }
  if (!MERMAID_HEADER_RE.test(header)) {
    return { ok: false, error: `Unrecognized Mermaid diagram header: ${header}` };
  }

  const nonEmptyBody = body.filter((ln) => {
    const t = ln.trim();
    return Boolean(t) && !t.startsWith("%%");
  });
  if (nonEmptyBody.length === 0) {
    return { ok: false, error: `Mermaid diagram (${header}) has no nodes or statements.` };
  }

  const lines = code.replace(/\r\n?/g, "\n").split("\n");
  const lowerHeader = header.toLowerCase();
  const isFlowchart = lowerHeader.startsWith("flowchart") || lowerHeader.startsWith("graph");
  const isSequence = lowerHeader.startsWith("sequencediagram");

  if (isSequence) {
    let blockDepth = 0;
    for (let i = headerLineIdx + 1; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("%%")) continue;
      if (/^(?:alt|opt|loop|par|critical|break|rect)\b/i.test(trimmed)) {
        blockDepth += 1;
      } else if (/^end\b/i.test(trimmed)) {
        blockDepth -= 1;
        if (blockDepth < 0) {
          return { ok: false, error: `Line ${i + 1} has an unexpected 'end' in sequenceDiagram.` };
        }
      }
      const m = SEQ_MSG_OR_NOTE_RE.exec(line);
      if (m && hasUnescapedSemicolon(m[2])) {
        return {
          ok: false,
          error: `Line ${i + 1} of sequenceDiagram contains an unescaped semicolon ';'.`,
        };
      }
    }
    if (blockDepth !== 0) {
      return { ok: false, error: "Unclosed sequenceDiagram block (missing 'end')." };
    }
  } else if (isFlowchart) {
    let subgraphDepth = 0;
    for (let i = headerLineIdx + 1; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      const lower = trimmed.toLowerCase();
      if (!trimmed || lower.startsWith("%%")) continue;
      if (lower.startsWith("subgraph ") || lower === "subgraph") {
        subgraphDepth += 1;
        continue;
      }
      if (lower === "end") {
        subgraphDepth -= 1;
        if (subgraphDepth < 0) {
          return { ok: false, error: `Line ${i + 1} has an unexpected 'end' with no matching subgraph.` };
        }
        continue;
      }
      if (FLOW_SKIP_PREFIXES.some((p) => lower.startsWith(p))) {
        continue;
      }
      FLOW_PIPE_EDGE_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = FLOW_PIPE_EDGE_RE.exec(line)) !== null) {
        const unquotedEdgeLabel = match[1];
        if (unquotedEdgeLabel && RISKY_UNQUOTED_LABEL_RE.test(unquotedEdgeLabel.trim())) {
          return {
            ok: false,
            error: `Line ${i + 1} has an unquoted edge label with special syntax characters: |${unquotedEdgeLabel}|.`,
          };
        }
      }
      const bracketErr = validateBracketsOnLine(line, i + 1);
      if (bracketErr) {
        return { ok: false, error: bracketErr };
      }
    }
    if (subgraphDepth !== 0) {
      return { ok: false, error: "Unclosed Mermaid subgraph block (missing 'end')." };
    }
  }

  return { ok: true };
}

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { detail: "Invalid JSON payload." },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  const rawDiagrams =
    body && typeof body === "object" && "diagrams" in body
      ? (body as { diagrams?: unknown }).diagrams
      : null;

  if (!Array.isArray(rawDiagrams)) {
    return NextResponse.json(
      { detail: "Request body must include a 'diagrams' array of strings." },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  if (rawDiagrams.length > MAX_DIAGRAMS) {
    return NextResponse.json(
      { detail: `Too many diagrams in a single request (max ${MAX_DIAGRAMS}).` },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  // Enforce per-diagram size caps before invoking any parser.
  const oversizeIndexes = new Set<number>();
  const sanitizedInputs: unknown[] = rawDiagrams.map((item, idx) => {
    if (typeof item === "string" && item.length > MAX_DIAGRAM_CHARS) {
      oversizeIndexes.add(idx);
      return "";
    }
    return item;
  });

  const bundle = locateMermaidBundle();
  let results: ValidationResult[] | null = null;
  if (bundle && rawDiagrams.length > 0) {
    results = await validateWithMermaidWorker(bundle, sanitizedInputs);
  }

  if (!results) {
    results = sanitizedInputs.map((item) => {
      if (typeof item !== "string") {
        return { ok: false, error: "Diagram entry must be a string." };
      }
      return validateMermaidDeterministic(item);
    });
  }

  for (const idx of oversizeIndexes) {
    results[idx] = {
      ok: false,
      error: `Diagram exceeds maximum supported length (${MAX_DIAGRAM_CHARS} chars).`,
    };
  }

  return NextResponse.json(
    { results },
    { status: 200, headers: { "Cache-Control": "no-store" } }
  );
}
