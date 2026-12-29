"use client";

import {
  BarChart3,
  BookOpen,
  Bug,
  Coins,
  CreditCard,
  FlaskConical,
  FolderGit2,
  Gauge,
  GitPullRequest,
  Plug,
  Scale,
  Search,
  Settings,
  ShieldAlert,
  Sparkles,
  Users,
} from "lucide-react";
import { useRouter } from "next/navigation";
import { type ComponentType, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { apiFetchCached, shortRepo } from "@/lib/api";
import type { KbRepoItem, RuleItem } from "@/lib/types";

interface PaletteItem {
  id: string;
  group: "Pages" | "Knowledge Base" | "Rules";
  label: string;
  subtitle?: string;
  href: string;
  icon: ComponentType<{ className?: string }>;
  agyOnly?: boolean;
  saasOnly?: boolean;
}

const STATIC_PAGES: PaletteItem[] = [
  { id: "p-analytics", group: "Pages", label: "Analytics Overview", subtitle: "KPIs, trends & leaderboards", href: "/analytics", icon: BarChart3 },
  { id: "p-bugs", group: "Pages", label: "Bugs Caught", subtitle: "Browse all P0/P1/P2 findings", href: "/analytics/bugs", icon: Bug },
  { id: "p-users", group: "Pages", label: "GitHub Users", subtitle: "Per-developer stats & review pause toggles", href: "/analytics/users", icon: Users },
  { id: "p-usage", group: "Pages", label: "Usage & Spend", subtitle: "Token & API cost breakdown", href: "/analytics/usage", icon: Coins },
  { id: "p-pulls", group: "Pages", label: "Code Reviews (PR Cockpit)", subtitle: "Live reviews, Code Tour, Diff & PR Chat", href: "/pulls", icon: GitPullRequest },
  { id: "p-security", group: "Pages", label: "Security Audits", subtitle: "CVEs, SAST & Auto-PR remediation", href: "/security", icon: ShieldAlert },
  { id: "p-ci", group: "Pages", label: "CI/CD & Test Health", subtitle: "Flaky tests, slow workflows & test bloat", href: "/ci-tests", icon: Gauge },
  { id: "p-kb", group: "Pages", label: "Knowledge Base", subtitle: "Browse & edit knowledge base architecture docs", href: "/kb", icon: BookOpen },
  { id: "p-rules", group: "Pages", label: "Rules & Clusters", subtitle: "Scoped rules, @bisect remember & cross-repo clusters", href: "/rules", icon: Scale },
  { id: "p-evals", group: "Pages", label: "Backtest Evals", subtitle: "Replay benchmarks & blinded votes", href: "/evals", icon: FlaskConical, agyOnly: true },
  { id: "p-mcp", group: "Pages", label: "Connect MCP", subtitle: "IDE local pre-review setup", href: "/mcp", icon: Plug },
  { id: "p-changelog", group: "Pages", label: "Changelog", subtitle: "Versioned release history & shipped PRs", href: "/changelog", icon: Sparkles, agyOnly: true },
  { id: "p-billing", group: "Pages", label: "Billing & Seats", subtitle: "$5/seat BYOK plan, pooled PR quota & Stripe invoices", href: "/settings?tab=billing", icon: CreditCard, saasOnly: true },
  { id: "p-settings", group: "Pages", label: "Settings", subtitle: "Repos, Linear integration, notifications & audit log", href: "/settings", icon: Settings },
];

export function CommandPalette({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const { agyEnabled, deploymentMode, activeOrg } = useAuth();
  const isSaas = deploymentMode === "saas";
  const activeOrgId = activeOrg?.id ?? null;
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [kbRepos, setKbRepos] = useState<KbRepoItem[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const kbLoadedRef = useRef(false);
  const rulesLoadedRef = useRef(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    kbLoadedRef.current = false;
    rulesLoadedRef.current = false;
    setKbRepos([]);
    setRules([]);
  }, [activeOrgId]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setActiveIndex(0);
      return;
    }
    const timer = window.setTimeout(() => inputRef.current?.focus(), 20);
    let cancelled = false;
    if (!kbLoadedRef.current) {
      apiFetchCached<{ items: KbRepoItem[] }>("/api/kb/repos", "/api/kb/repos", {
        freshMs: 60_000,
      })
        .then((res) => {
          if (cancelled) return;
          kbLoadedRef.current = true;
          setKbRepos(res.items || []);
        })
        .catch(() => {});
    }
    if (!rulesLoadedRef.current) {
      apiFetchCached<{ items: RuleItem[] }>("/api/rules", "/api/rules", {
        freshMs: 60_000,
      })
        .then((res) => {
          if (cancelled) return;
          rulesLoadedRef.current = true;
          setRules((res.items || []).slice(0, 40));
        })
        .catch(() => {});
    }
    return () => {
      window.clearTimeout(timer);
      cancelled = true;
    };
  }, [open, activeOrgId]);

  const allItems = useMemo<PaletteItem[]>(() => {
    const visiblePages = STATIC_PAGES.filter(
      (p) => (agyEnabled || !p.agyOnly) && (isSaas || !p.saasOnly)
    ).map((p) =>
      p.id === "p-usage" && agyEnabled
        ? { ...p, subtitle: "Token, quota & API cost breakdown" }
        : p
    );
    const dynamicKb: PaletteItem[] = kbRepos.map((r) => ({
      id: `kb-${r.slug}`,
      group: "Knowledge Base",
      label: shortRepo(r.full_name),
      subtitle: `${r.tier} KB`,
      href: `/kb?repo=${encodeURIComponent(r.slug)}`,
      icon: FolderGit2,
    }));
    const dynamicRules: PaletteItem[] = rules.map((r) => ({
      id: `rule-${r.id}`,
      group: "Rules",
      label: r.title,
      subtitle: r.repository === "All repositories" ? "Org-wide rule" : shortRepo(r.repository),
      href: "/rules",
      icon: Scale,
    }));
    return [...visiblePages, ...dynamicKb, ...dynamicRules];
  }, [agyEnabled, isSaas, kbRepos, rules]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems.slice(0, 14);
    return allItems
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          (item.subtitle || "").toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)
      )
      .slice(0, 14);
  }, [allItems, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  const choose = (item: PaletteItem) => {
    onClose();
    router.push(item.href);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/35 px-4 pt-[12vh]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-[var(--border-hairline)] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[var(--ink-muted)]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                onClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((prev) =>
                  filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0
                );
              } else if (e.key === "Enter" && filtered[activeIndex]) {
                e.preventDefault();
                choose(filtered[activeIndex]);
              }
            }}
            placeholder="Jump to page, repository KB, or rule…"
            className="w-full bg-transparent text-[13.5px] text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:outline-none"
          />
          <kbd className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
            ESC
          </kbd>
        </div>

        <div className="max-h-[340px] overflow-y-auto py-1.5">
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center text-[12.5px] text-[var(--ink-muted)]">
              No matching pages, KB repos, or rules.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => choose(item)}
                  className={`flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2 text-left text-[13px] transition-colors ${
                    active ? "bg-[var(--accent-soft)] text-[var(--ink-primary)]" : "text-[var(--ink-secondary)] hover:bg-[var(--bg-canvas)]"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Icon className={`h-4 w-4 shrink-0 ${active ? "text-[var(--accent-ink)]" : "text-[var(--ink-muted)]"}`} />
                    <div className="min-w-0">
                      <div className="truncate font-medium text-[var(--ink-primary)]">{item.label}</div>
                      {item.subtitle && (
                        <div className="truncate text-[11.5px] text-[var(--ink-muted)]">{item.subtitle}</div>
                      )}
                    </div>
                  </div>
                  <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-muted)]">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
