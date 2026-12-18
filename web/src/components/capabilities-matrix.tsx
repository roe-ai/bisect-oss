"use client";

import { CheckCircle2, Lock, RefreshCw, ShieldCheck } from "lucide-react";

import { buttonSecondaryCls, StatusPill } from "@/components/ui";
import type { InstallationCapabilities } from "@/lib/types";

export interface CapabilitiesMatrixProps {
  capabilities: InstallationCapabilities | null | undefined;
  accountType?: string | null;
  canSync?: boolean;
  syncing?: boolean;
  onSync?: () => void;
  compact?: boolean;
}

const CAPABILITY_ITEMS: Array<{
  key: keyof Pick<
    InstallationCapabilities,
    "pr_reviews" | "check_runs" | "kb_sync" | "ci_telemetry" | "autofix_prs" | "branch_gate_sync"
  >;
  label: string;
  enabledDetail: string;
  disabledDetail: string;
}> = [
  {
    key: "pr_reviews",
    label: "PR Reviews & Inline Comments",
    enabledDetail: "Pull requests: Write · Contents: Read",
    disabledDetail: "Requires Pull requests: Write & Contents: Read",
  },
  {
    key: "check_runs",
    label: "Bisect Review 5/5 Check Run",
    enabledDetail: "Checks: Write",
    disabledDetail: "Requires Checks: Write",
  },
  {
    key: "kb_sync",
    label: "Codebase Knowledge Base & MCP",
    enabledDetail: "Contents: Read",
    disabledDetail: "Requires Contents: Read",
  },
  {
    key: "ci_telemetry",
    label: "CI Failure Forensics & Audits",
    enabledDetail: "Actions: Read",
    disabledDetail: "Optional — requires Actions: Read",
  },
  {
    key: "autofix_prs",
    label: "Auto-PRs & @bisect fix",
    enabledDetail: "Contents: Write · Pull requests: Write",
    disabledDetail: "Read-only mode — requires Contents: Read & Write",
  },
  {
    key: "branch_gate_sync",
    label: "Auto-Sync 5/5 Branch Ruleset",
    enabledDetail: "Administration: Write",
    disabledDetail: "Optional — requires Administration: Write (or configure manually in GitHub)",
  },
];

export function permissionTierLabel(tier: string | null | undefined): {
  label: string;
  kind: "success" | "info" | "warning" | "neutral";
} {
  const norm = (tier || "").toLowerCase();
  if (norm === "full") return { label: "Full permissions", kind: "success" };
  if (norm === "autofix") return { label: "Reviews + Auto-PRs", kind: "success" };
  if (norm === "read_only") return { label: "Read-only code", kind: "info" };
  if (norm === "limited") return { label: "Limited permissions", kind: "warning" };
  return { label: "Permissions not synced", kind: "neutral" };
}

export function CapabilitiesMatrix({
  capabilities,
  accountType,
  canSync = false,
  syncing = false,
  onSync,
  compact = false,
}: CapabilitiesMatrixProps) {
  const tier = permissionTierLabel(capabilities?.permission_tier);
  const known = Boolean(capabilities?.permissions_known);
  const isPersonal = (accountType || "").toLowerCase() === "user";

  return (
    <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldCheck className="h-4 w-4 shrink-0 text-[var(--accent)]" />
          <span className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
            GitHub App permissions
          </span>
          <StatusPill kind={tier.kind}>{tier.label}</StatusPill>
        </div>
        {canSync && onSync && (
          <button
            type="button"
            disabled={syncing}
            onClick={onSync}
            className={buttonSecondaryCls}
          >
            <RefreshCw className={`h-3 w-3 ${syncing ? "animate-spin" : ""}`} />
            {syncing ? "Syncing…" : "Refresh permissions"}
          </button>
        )}
      </div>

      <p className="mt-1.5 text-[12px] text-[var(--ink-secondary)]">
        {known ? (
          capabilities?.autofix_prs ? (
            "Bisect adapts automatically to the permissions granted on this GitHub App installation."
          ) : (
            "Code access is read-only — Bisect can review PRs, post inline feedback, build your Knowledge Base, and run security/CI audits without write access to your source code."
          )
        ) : (
          <>
            Permissions will sync automatically on the next GitHub webhook
            {canSync && onSync ? " or when you click Refresh permissions" : ""}.
            {isPersonal ? " Personal accounts are supported with full owner access." : ""}
          </>
        )}
      </p>

      <div
        className={`mt-3 grid grid-cols-1 gap-2 ${
          compact ? "sm:grid-cols-2" : "sm:grid-cols-2 lg:grid-cols-3"
        }`}
      >
        {CAPABILITY_ITEMS.map((item) => {
          const enabled = capabilities ? Boolean(capabilities[item.key]) : true;
          return (
            <div
              key={item.key}
              className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] ${
                enabled
                  ? "border-[var(--border-hairline)] bg-[var(--bg-surface)]"
                  : "border-[var(--border-hairline)]/80 bg-[var(--bg-subtle)]/60 opacity-85"
              }`}
            >
              {enabled ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
              ) : (
                <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
              )}
              <div className="min-w-0">
                <div className="font-medium text-[var(--ink-primary)]">{item.label}</div>
                <div className="mt-0.5 text-[11px] leading-snug text-[var(--ink-muted)]">
                  {enabled ? item.enabledDetail : item.disabledDetail}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
