export interface HeadingOutlineItem {
  id: string;
  text: string;
  level: 2 | 3;
  line: number;
}

const VALID_SECTIONS = new Set(["docs", "reverts", "learnings"]);
const FENCE_RE = /^\s*(`{3,}|~{3,})/;
const HEADING_RE = /^(#{2,3})\s+(.+?)\s*#*$/;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

export function stripInlineMarkdown(raw: string): string {
  return raw
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/(\*\*|__)(.*?)\1/g, "$2")
    .replace(/(\*|_)(.*?)\1/g, "$2")
    .replace(/~~(.*?)~~/g, "$1")
    .replace(/\\([\\`*_{}[\]()#+\-.!])/g, "$1")
    .trim();
}

export function slugifyHeading(text: string): string {
  const cleaned = text
    .toLowerCase()
    .replace(/['’]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "section";
}

export function extractMarkdownHeadings(markdown: string): {
  items: HeadingOutlineItem[];
  idByLine: Map<number, string>;
} {
  const items: HeadingOutlineItem[] = [];
  const idByLine = new Map<number, string>();
  const seen = new Map<string, number>();

  const lines = markdown.split(/\r?\n/);
  let fenceChar: string | null = null;
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const fence = FENCE_RE.exec(line);
    if (fence) {
      const marker = fence[1];
      if (fenceChar === null) {
        fenceChar = marker[0];
        fenceLen = marker.length;
      } else if (marker[0] === fenceChar && marker.length >= fenceLen) {
        fenceChar = null;
        fenceLen = 0;
      }
      continue;
    }
    if (fenceChar !== null) continue;

    const match = HEADING_RE.exec(line);
    if (!match) continue;
    const level = match[1].length as 2 | 3;
    const text = stripInlineMarkdown(match[2]);
    if (!text) continue;

    const base = slugifyHeading(text);
    const count = (seen.get(base) ?? 0) + 1;
    seen.set(base, count);
    const id = count === 1 ? base : `${base}-${count}`;
    const lineNum = i + 1;
    items.push({ id, text, level, line: lineNum });
    idByLine.set(lineNum, id);
  }

  return { items, idByLine };
}

export function resolveRelativeKbHref(
  currentDocPath: string,
  rawHref: string
): { path: string; hash: string | null } | null {
  const trimmed = rawHref.trim();
  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("/") ||
    trimmed.startsWith("\\") ||
    trimmed.includes("\\") ||
    SCHEME_RE.test(trimmed)
  ) {
    return null;
  }

  const hashIdx = trimmed.indexOf("#");
  const rawPath = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).split("?", 1)[0];
  const rawHash = hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : null;
  if (!rawPath || !rawPath.endsWith(".md")) {
    return null;
  }

  let decodedPath = rawPath;
  try {
    decodedPath = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (decodedPath.includes("\\") || decodedPath.includes("\0")) {
    return null;
  }

  const baseParts = currentDocPath.split("/");
  baseParts.pop();
  const stack = baseParts.filter(Boolean);
  for (const seg of decodedPath.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) return null;
      stack.pop();
    } else {
      stack.push(seg);
    }
  }

  const normalized = stack.join("/");
  if (normalized !== "index.md" && !(stack.length >= 2 && VALID_SECTIONS.has(stack[0]))) {
    return null;
  }

  let hash: string | null = null;
  if (rawHash) {
    try {
      hash = decodeURIComponent(rawHash);
    } catch {
      hash = rawHash;
    }
  }
  return { path: normalized, hash };
}

export function isSafeExternalHref(rawHref: string): boolean {
  const trimmed = rawHref.trim().toLowerCase();
  return (
    trimmed.startsWith("https://") ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("mailto:")
  );
}

export function formatReadEstimate(characterCount: number): string {
  if (characterCount <= 0) return "1 min read";
  const minutes = Math.max(1, Math.round(characterCount / 1200));
  return `${minutes} min read`;
}
