"use client";

import { useEffect, useId, useState } from "react";

type MermaidModule = (typeof import("mermaid"))["default"];

let mermaidPromise: Promise<MermaidModule> | null = null;
let renderSeq = 0;

function getMermaid(): Promise<MermaidModule> {
  if (!mermaidPromise) {
    mermaidPromise = import("mermaid")
      .then((mod) => {
        const mermaid = mod.default;
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: "strict",
          suppressErrorRendering: true,
          theme: "neutral",
          fontFamily: "var(--font-jakarta), system-ui, sans-serif",
        });
        return mermaid;
      })
      .catch((err) => {
        mermaidPromise = null;
        throw err;
      });
  }
  return mermaidPromise;
}

function cleanupMermaidTempNodes(renderId: string): void {
  if (typeof document === "undefined") return;
  document.getElementById(`d${renderId}`)?.remove();
  document.getElementById(renderId)?.remove();
}

function isMermaidErrorSvg(svg: string): boolean {
  return (
    svg.includes('aria-roledescription="error"') ||
    svg.includes("Syntax error in text")
  );
}

export function MermaidBlock({ code }: { code: string }) {
  const reactId = useId().replace(/[^a-zA-Z0-9]/g, "");
  const [svg, setSvg] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    const trimmed = code.trim();
    if (!trimmed) {
      setFailed(true);
      setSvg(null);
      return;
    }

    const renderId = `mmd-${reactId}-${++renderSeq}`;
    setFailed(false);
    setSvg(null);

    getMermaid()
      .then(async (mermaid) => {
        const out = await mermaid.render(renderId, trimmed);
        if (!active) return;
        if (!out?.svg || isMermaidErrorSvg(out.svg)) {
          setFailed(true);
          return;
        }
        setSvg(out.svg);
      })
      .catch(() => {
        if (active) setFailed(true);
      })
      .finally(() => {
        cleanupMermaidTempNodes(renderId);
      });

    return () => {
      active = false;
      cleanupMermaidTempNodes(renderId);
    };
  }, [code, reactId]);

  if (failed) {
    return (
      <div className="my-4 overflow-hidden rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
        <div className="border-b border-[var(--border-hairline)] px-3 py-1.5 text-[11px] font-medium text-[var(--ink-muted)]">
          Diagram source
        </div>
        <pre className="!m-0 overflow-x-auto !border-0 !bg-transparent p-3 font-mono text-[12px] text-[var(--ink-secondary)]">
          <code>{code}</code>
        </pre>
      </div>
    );
  }

  if (!svg) {
    return (
      <div className="my-4 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-6 text-[12.5px] text-[var(--ink-muted)]">
        Rendering diagram...
      </div>
    );
  }

  return (
    <div
      className="my-4 overflow-x-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4 [&_svg]:mx-auto [&_svg]:h-auto [&_svg]:max-w-full"
      dangerouslySetInnerHTML={{ __html: svg }}
    />
  );
}
