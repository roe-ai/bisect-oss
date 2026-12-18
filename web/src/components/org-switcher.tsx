"use client";

import {
  AlertCircle,
  Building2,
  Check,
  ChevronsUpDown,
  ExternalLink,
  Loader2,
  Plus,
  User,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { ApiError, safeGithubUrl } from "@/lib/api";
import type { OrgSummary } from "@/lib/types";

function roleLabel(role: string | null | undefined, accountType?: string | null): string {
  if ((accountType || "").toLowerCase() === "user") return "Personal";
  return (role || "").toLowerCase() === "admin" ? "Admin" : "Member";
}

function isAdminRole(role: string | null | undefined): boolean {
  return (role || "").toLowerCase() === "admin";
}

function statusDotCls(status: string | null | undefined): string | null {
  const normalized = (status || "active").toLowerCase();
  if (normalized === "suspended") return "bg-amber-500";
  if (normalized === "uninstalled") return "bg-[var(--p0)]";
  return null;
}

export function OrgSwitcher({ onSwitched }: { onSwitched?: () => void }) {
  const {
    orgs,
    activeOrg,
    deploymentMode,
    githubAppInstallUrl,
    switchingOrg,
    switchOrg,
  } = useAuth();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  const visible = orgs.length > 1 || deploymentMode === "saas";

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  if (!visible) {
    return null;
  }

  const safeInstallUrl = safeGithubUrl(githubAppInstallUrl);
  const currentOrg: OrgSummary | null = activeOrg ?? (orgs.length > 0 ? orgs[0] : null);
  const activeDot = statusDotCls(currentOrg?.installation_status);

  const handleSelect = async (org: OrgSummary) => {
    setError(null);
    if (currentOrg && org.id === currentOrg.id) {
      setOpen(false);
      return;
    }
    try {
      await switchOrg(org.id);
      setOpen(false);
      onSwitched?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.detail
          : "Could not switch organization. Please try again."
      );
    }
  };

  return (
    <div ref={containerRef} className="relative px-2.5 pt-3">
      <button
        type="button"
        disabled={switchingOrg}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={
          currentOrg
            ? `Active GitHub workspace ${currentOrg.github_login}. Switch workspace`
            : "Connect or switch GitHub workspace"
        }
        onClick={() => {
          setError(null);
          setOpen((prev) => !prev);
        }}
        className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-left shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/20 disabled:cursor-wait disabled:opacity-70"
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded bg-[var(--bg-subtle)] text-[var(--ink-secondary)]">
            {currentOrg?.account_type === "User" ? (
              <User className="h-3.5 w-3.5" strokeWidth={1.75} />
            ) : (
              <Building2 className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-mono text-[12px] font-medium leading-tight text-[var(--ink-primary)]">
                {currentOrg ? currentOrg.github_login : "No workspace connected"}
              </span>
              {activeDot && (
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${activeDot}`}
                  title={`Installation ${currentOrg?.installation_status}`}
                />
              )}
            </div>
            {currentOrg && (
              <div className="mt-0.5 flex items-center gap-1.5">
                <span
                  className={`inline-flex items-center rounded px-1 py-[1px] text-[9.5px] font-semibold uppercase tracking-[0.02em] ${
                    isAdminRole(currentOrg.role)
                      ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                      : "bg-[var(--bg-subtle)] text-[var(--ink-muted)]"
                  }`}
                >
                  {roleLabel(currentOrg.role, currentOrg.account_type)}
                </span>
                {currentOrg.installation_status !== "active" && (
                  <span className="truncate text-[10px] capitalize text-[var(--ink-muted)]">
                    {currentOrg.installation_status}
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
        {switchingOrg ? (
          <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-[var(--ink-muted)]" />
        ) : (
          <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
        )}
      </button>

      {open && (
        <div
          role="listbox"
          aria-label="GitHub organizations"
          className="absolute left-2.5 right-2.5 top-full z-40 mt-1.5 overflow-hidden rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-lg"
        >
          <div className="px-2 py-1 text-[10.5px] font-semibold uppercase tracking-[0.03em] text-[var(--ink-muted)]">
            Workspaces
          </div>

          {orgs.length === 0 ? (
            <div className="px-2 py-2.5 text-[12px] text-[var(--ink-muted)]">
              No GitHub accounts or organizations connected yet.
            </div>
          ) : (
            <div className="max-h-56 space-y-0.5 overflow-y-auto">
              {orgs.map((org) => {
                const selected = currentOrg?.id === org.id;
                const dot = statusDotCls(org.installation_status);
                return (
                  <button
                    key={org.id}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    disabled={switchingOrg}
                    onClick={() => void handleSelect(org)}
                    className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left transition-colors ${
                      selected
                        ? "bg-[var(--accent-soft)]/70 text-[var(--ink-primary)]"
                        : "text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {org.account_type === "User" ? (
                        <User className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                      ) : (
                        <Building2 className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                      )}
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-mono text-[12px] font-medium text-[var(--ink-primary)]">
                            {org.github_login}
                          </span>
                          {dot && (
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`}
                              title={`Installation ${org.installation_status}`}
                            />
                          )}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-[var(--ink-muted)]">
                          <span
                            className={`rounded px-1 py-[0.5px] font-medium ${
                              isAdminRole(org.role)
                                ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                                : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                            }`}
                          >
                            {roleLabel(org.role, org.account_type)}
                          </span>
                          {org.installation_status !== "active" && (
                            <span className="capitalize">{org.installation_status}</span>
                          )}
                        </div>
                      </div>
                    </div>
                    {selected && (
                      <Check className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" strokeWidth={2.25} />
                    )}
                  </button>
                );
              })}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mx-1 mt-1 flex items-start gap-1.5 rounded border border-[#fecdca] bg-[var(--p0-soft)] px-2 py-1.5 text-[11px] text-[var(--p0)]"
            >
              <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="mt-1 border-t border-[var(--border-hairline)] pt-1">
            {safeInstallUrl ? (
              <a
                href={safeInstallUrl}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setOpen(false)}
                className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-[12px] font-medium text-[var(--accent-ink)] transition-colors hover:bg-[var(--accent-soft)]/70"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Plus className="h-3.5 w-3.5" />
                  Connect Account or Org
                </span>
                <ExternalLink className="h-3 w-3 shrink-0 opacity-75" />
              </a>
            ) : (
              <Link
                href={deploymentMode === "saas" ? "/onboarding" : "/setup"}
                onClick={() => {
                  setOpen(false);
                  onSwitched?.();
                }}
                className="flex w-full items-center gap-1.5 rounded-md px-2 py-1.5 text-[12px] font-medium text-[var(--accent-ink)] transition-colors hover:bg-[var(--accent-soft)]/70"
              >
                <Plus className="h-3.5 w-3.5" />
                Connect Account or Org
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
