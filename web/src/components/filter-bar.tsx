"use client";

import { Download } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { buttonSecondaryCls, PageHeader, Select, Switch } from "@/components/ui";
import {
  apiFetchCached,
  filtersToSearchParams,
  getCachedApiEntry,
  shortRepo,
} from "@/lib/api";
import type { FilterOptions, FilterState, PeriodPreset, SourceFilter } from "@/lib/types";

const PERIOD_OPTIONS: Array<{ value: PeriodPreset; label: string }> = [
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "month", label: "This month" },
  { value: "30d", label: "Last 30 days" },
  { value: "90d", label: "Last 90 days" },
  { value: "180d", label: "Last 180 days" },
  { value: "all", label: "All time" },
];

interface FilterBarProps {
  title: string;
  subtitle?: string;
  titleBadge?: ReactNode;
  tabs?: ReactNode;
  filters: FilterState;
  onChange: (next: FilterState) => void;
  showAuthor?: boolean;
  exportDataset?: "users" | "findings" | "runs" | "kb";
  exportExtra?: Record<string, string | number | boolean | undefined | null>;
}

export function FilterBar({
  title,
  subtitle,
  titleBadge,
  tabs,
  filters,
  onChange,
  showAuthor = true,
  exportDataset,
  exportExtra,
}: FilterBarProps) {
  const { agyEnabled } = useAuth();
  const [options, setOptions] = useState<FilterOptions | null>(
    () => getCachedApiEntry<FilterOptions>("/api/analytics/filters")?.data ?? null
  );

  useEffect(() => {
    let active = true;
    apiFetchCached<FilterOptions>("/api/analytics/filters", "/api/analytics/filters", {
      freshMs: 60_000,
    })
      .then((res) => {
        if (active) setOptions(res);
      })
      .catch(() => {
        if (active) setOptions((prev) => prev);
      });
    return () => {
      active = false;
    };
  }, []);

  const buildExportUrl = () =>
    exportDataset
      ? `/api/analytics/export?${filtersToSearchParams(filters, {
          dataset: exportDataset,
          fmt: "csv",
          ...exportExtra,
        }).toString()}`
      : null;

  const exportUrl = buildExportUrl();

  return (
    <PageHeader
      title={title}
      subtitle={subtitle}
      titleBadge={titleBadge}
      tabs={tabs}
      actions={
        <>
          <Select
            aria-label="Time period"
            value={filters.preset}
            options={PERIOD_OPTIONS}
            onChange={(e) => onChange({ ...filters, preset: e.target.value as PeriodPreset })}
          />

          <Select
            aria-label="Repository filter"
            value={filters.repo}
            wrapperClassName="max-w-[190px]"
            onChange={(e) => onChange({ ...filters, repo: e.target.value })}
          >
            <option value="">All repositories</option>
            {options?.repositories.map((r) => (
              <option key={r.full_name} value={r.full_name}>
                {shortRepo(r.full_name)}
              </option>
            ))}
          </Select>

          {options && options.teams.length > 0 && (
            <Select
              aria-label="Team filter"
              value={filters.team}
              wrapperClassName="max-w-[170px]"
              onChange={(e) => onChange({ ...filters, team: e.target.value })}
            >
              <option value="">All teams</option>
              {options.teams.map((t) => (
                <option key={t.slug} value={t.slug}>
                  {t.name}
                </option>
              ))}
            </Select>
          )}

          {showAuthor && (
            <Select
              aria-label="Author filter"
              value={filters.author}
              wrapperClassName="max-w-[170px]"
              onChange={(e) => onChange({ ...filters, author: e.target.value })}
            >
              <option value="">All authors</option>
              {options?.authors
                .filter((a) => !filters.excludeBots || !a.is_bot)
                .map((a) => (
                  <option key={a.login} value={a.login}>
                    {a.login}
                  </option>
                ))}
            </Select>
          )}

          {agyEnabled && (
            <Select
              aria-label="Review source"
              value={filters.source}
              onChange={(e) => onChange({ ...filters, source: e.target.value as SourceFilter })}
            >
              <option value="all">All reviewers</option>
              <option value="bisect">bisect</option>
              <option value="greptile">Greptile</option>
            </Select>
          )}

          <label
            htmlFor="filter-hide-bots"
            className="inline-flex h-8 cursor-pointer select-none items-center gap-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[12px] font-medium text-[var(--ink-secondary)]"
          >
            <Switch
              id="filter-hide-bots"
              ariaLabel="Hide bot authors"
              checked={filters.excludeBots}
              onChange={(excludeBots) => onChange({ ...filters, excludeBots })}
            />
            <span>Hide bots</span>
          </label>

          {exportUrl && (
            <a
              href={exportUrl}
              onClick={(e) => {
                const fresh = buildExportUrl();
                if (fresh) {
                  e.currentTarget.href = fresh;
                }
              }}
              className={buttonSecondaryCls}
            >
              <Download className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
              Export CSV
            </a>
          )}
        </>
      }
    />
  );
}
