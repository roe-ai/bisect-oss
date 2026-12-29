"use client";

import {
  formatModelLabel,
  getLlmProviderMeta,
  inferModelProvider,
  type LlmProviderKey,
} from "@/lib/api";

export function SeverityBadge({ severity, security }: { severity: string; security?: boolean }) {
  const cls =
    severity === "P0"
      ? "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
      : severity === "P1"
        ? "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]"
        : "border-[var(--border-hairline)] bg-[var(--p2-soft)] text-[var(--p2)]";
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${cls}`}>
        {severity}
      </span>
      {security && (
        <span className="inline-flex items-center rounded border border-[#fecdca] bg-[var(--p0-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--p0)]">
          Security
        </span>
      )}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    addressed: {
      label: "Addressed",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    dismissed: {
      label: "Dismissed",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    open: {
      label: "Open",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    claimed: {
      label: "Claimed",
      cls: "border-[#c7d7fe] bg-[#eef4ff] text-[#3538cd]",
    },
    in_pr: {
      label: "In PR",
      cls: "border-[#fed7aa] bg-[var(--accent-soft)] text-[var(--accent-ink)]",
    },
    resolved: {
      label: "Resolved",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    snoozed: {
      label: "Snoozed",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    queued: {
      label: "Queued",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    running: {
      label: "Running",
      cls: "border-[#fed7aa] bg-[var(--accent-soft)] text-[var(--accent-ink)]",
    },
    completed: {
      label: "Completed",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    failed: {
      label: "Failed",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
    awaiting_gates: {
      label: "Checking gates",
      cls: "border-[#c7d7fe] bg-[#eef4ff] text-[#3538cd]",
    },
    ready_for_review: {
      label: "Ready to merge",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    needs_human: {
      label: "Needs human",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    handed_off: {
      label: "Handed off",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    merged: {
      label: "Merged",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    closed: {
      label: "Closed",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    passed: {
      label: "Passed",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    pending: {
      label: "Pending",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    skipped_no_ci: {
      label: "Local only",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
  };
  const style = map[status] || {
    label: status,
    cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11.5px] font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

export function ConfidencePill({ score }: { score: number | null }) {
  if (score === null) return <span className="text-[var(--ink-muted)]">—</span>;
  const cls =
    score === 5
      ? "bg-emerald-50 text-[var(--positive)]"
      : score >= 4
        ? "bg-[#eef4ff] text-[#3538cd]"
        : score === 3
          ? "bg-[var(--p1-soft)] text-[var(--p1)]"
          : "bg-[var(--p0-soft)] text-[var(--p0)]";
  return (
    <span className={`tabular inline-flex rounded px-1.5 py-0.5 text-[12px] font-semibold ${cls}`}>
      {score}/5
    </span>
  );
}

export function ReachabilityBadge({ reachability }: { reachability: string | null }) {
  if (!reachability) return <span className="text-[12px] text-[var(--ink-muted)]">—</span>;
  const map: Record<string, { label: string; cls: string }> = {
    reachable: {
      label: "Reachable",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
    needs_review: {
      label: "Needs review",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    unlikely: {
      label: "Unlikely",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    dev_only: {
      label: "Dev only",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-muted)]",
    },
  };
  const style = map[reachability] || {
    label: reachability,
    cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

export function VerificationBadge({ status }: { status: string | null | undefined }) {
  if (!status) return null;
  const map: Record<string, { label: string; cls: string }> = {
    reproduced_in_test: {
      label: "Reproduced",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
    code_verified: {
      label: "Code verified",
      cls: "border-[#c7d7fe] bg-[#eef4ff] text-[#3538cd]",
    },
    static_only: {
      label: "Static",
      cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
    },
    refuted: {
      label: "Refuted",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
  };
  const style = map[status] || {
    label: status,
    cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

export function RestrictedBadge() {
  return (
    <span className="inline-flex items-center rounded border border-[#fecdca] bg-[var(--p0-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p0)]">
      Restricted
    </span>
  );
}

export function RiskBadge({ risk }: { risk: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    low: {
      label: "Low risk",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    medium: {
      label: "Med risk",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    high: {
      label: "High risk",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
  };
  const style = map[risk] || {
    label: risk,
    cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

export function ActionBadge({ action }: { action: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    remove: {
      label: "Remove",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
    consolidate: {
      label: "Consolidate",
      cls: "border-[#c7d7fe] bg-[#eef4ff] text-[#3538cd]",
    },
    rewrite: {
      label: "Rewrite",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    speed_up: {
      label: "Speed up",
      cls: "border-[#fed7aa] bg-[var(--accent-soft)] text-[var(--accent-ink)]",
    },
    optimize_ci: {
      label: "Optimize CI",
      cls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    },
    upgrade: {
      label: "Upgrade",
      cls: "border-[#c7d7fe] bg-[#eef4ff] text-[#3538cd]",
    },
    patch: {
      label: "Patch",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
    rotate_secret: {
      label: "Rotate secret",
      cls: "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]",
    },
    pin_action: {
      label: "Pin action",
      cls: "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]",
    },
  };
  const style = map[action] || {
    label: action,
    cls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

export function ProviderBadge({
  provider,
  compact = false,
}: {
  provider: LlmProviderKey;
  compact?: boolean;
}) {
  const meta = getLlmProviderMeta(provider);
  return (
    <span
      title={meta.label}
      className={`inline-flex shrink-0 items-center gap-1 rounded border font-medium leading-none ${
        compact ? "px-1.5 py-[2px] text-[10px]" : "px-1.5 py-0.5 text-[10.5px]"
      } ${meta.badgeCls}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotCls}`} aria-hidden="true" />
      {meta.shortLabel}
    </span>
  );
}

export function ModelPill({
  model,
  provider,
  compact = false,
}: {
  model: string | null | undefined;
  provider?: string | null;
  compact?: boolean;
}) {
  const label = formatModelLabel(model);
  if (label === "—") {
    return <span className="text-[12px] text-[var(--ink-muted)]">—</span>;
  }
  const resolvedProvider = inferModelProvider(model, provider);
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <ProviderBadge provider={resolvedProvider} compact={compact} />
      <span
        className={`truncate font-mono ${
          compact ? "text-[11.5px] text-[var(--ink-secondary)]" : "text-[12px] text-[var(--ink-primary)]"
        }`}
        title={label}
      >
        {label}
      </span>
    </span>
  );
}
