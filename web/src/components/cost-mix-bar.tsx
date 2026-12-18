"use client";

import { formatUsdCompact } from "@/lib/api";

export const COST_SEGMENT_COLORS = {
  uncached: "#2b5b84",
  cached: "#0f766e",
  output: "#64748b",
  thinking: "#fe661a",
} as const;

interface CostMixBarProps {
  uncachedUsd: number;
  cachedUsd: number;
  outputUsd: number;
  thinkingUsd: number;
  compact?: boolean;
  showLegend?: boolean;
}

export function CostMixBar({
  uncachedUsd,
  cachedUsd,
  outputUsd,
  thinkingUsd,
  compact = false,
  showLegend = true,
}: CostMixBarProps) {
  const segments = [
    { key: "uncached", label: "Uncached input", value: Math.max(0, uncachedUsd), color: COST_SEGMENT_COLORS.uncached },
    { key: "cached", label: "Cached input", value: Math.max(0, cachedUsd), color: COST_SEGMENT_COLORS.cached },
    { key: "output", label: "Output", value: Math.max(0, outputUsd), color: COST_SEGMENT_COLORS.output },
    { key: "thinking", label: "Thinking", value: Math.max(0, thinkingUsd), color: COST_SEGMENT_COLORS.thinking },
  ];
  const total = segments.reduce((acc, s) => acc + s.value, 0);

  return (
    <div className={compact ? "space-y-1.5" : "space-y-2"}>
      <div
        className={`flex w-full overflow-hidden rounded-full bg-[var(--bg-subtle)] ${compact ? "h-1.5" : "h-2.5"}`}
        role="img"
        aria-label={
          total > 0
            ? segments
                .map((s) => `${s.label}: ${formatUsdCompact(s.value)} (${Math.round((s.value / total) * 100)}%)`)
                .join(", ")
            : "No token cost recorded"
        }
      >
        {total > 0 &&
          segments.map((s) => {
            const pct = (s.value / total) * 100;
            if (pct <= 0) return null;
            return (
              <div
                key={s.key}
                style={{ width: `${pct}%`, backgroundColor: s.color }}
                title={`${s.label}: ${formatUsdCompact(s.value)} (${pct.toFixed(1)}%)`}
              />
            );
          })}
      </div>

      {showLegend && (
        <div className={`flex flex-wrap items-center gap-x-4 gap-y-1 ${compact ? "text-[11px]" : "text-[12px]"}`}>
          {segments.map((s) => {
            const pct = total > 0 ? (s.value / total) * 100 : 0;
            return (
              <div key={s.key} className="inline-flex items-center gap-1.5 text-[var(--ink-secondary)]">
                <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
                <span>{s.label}</span>
                <span className="tabular font-medium text-[var(--ink-primary)]">{formatUsdCompact(s.value)}</span>
                {total > 0 && <span className="tabular text-[var(--ink-muted)]">({pct.toFixed(0)}%)</span>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
