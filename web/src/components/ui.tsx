"use client";

import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Lock,
  Minus,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import type { ComponentType, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from "react";
import { useEffect, useRef } from "react";

/** Shared class tokens mirroring Bisect's control, button, header, and table language. */
export const controlFocusCls =
  "focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/20";

const inputBaseCls =
  `rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-primary)] shadow-[var(--shadow-control)] placeholder:text-[var(--ink-muted)] transition-colors hover:border-[var(--border-hover)] ${controlFocusCls} disabled:cursor-not-allowed disabled:bg-[var(--bg-canvas)] disabled:text-[var(--ink-muted)]`;

export const inputCls = `h-8 px-2.5 text-[12.5px] ${inputBaseCls}`;

export const inputLgCls = `h-9 px-3 text-[12.5px] ${inputBaseCls}`;

export const textareaCls = `px-3 py-2 text-[12.5px] ${inputBaseCls}`;

export const buttonPrimarySmCls =
  "inline-flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-md bg-[var(--accent)] px-2.5 text-[12px] font-medium text-white shadow-[var(--shadow-control)] transition-colors hover:bg-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-50";

export const buttonPrimaryCls =
  "inline-flex h-8 cursor-pointer items-center justify-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 text-[12.5px] font-medium text-white shadow-[var(--shadow-control)] transition-colors hover:bg-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-50";

export const buttonPrimaryLgCls =
  "inline-flex h-9 cursor-pointer items-center justify-center gap-1.5 rounded-md bg-[var(--accent)] px-4 text-[12.5px] font-medium text-white shadow-[var(--shadow-control)] transition-colors hover:bg-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-50";

export const buttonSecondarySmCls =
  "inline-flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 text-[12px] font-medium text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-45";

export const buttonSecondaryCls =
  "inline-flex h-8 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 text-[12px] font-medium text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-45";

export const buttonSecondaryLgCls =
  "inline-flex h-9 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3.5 text-[12.5px] font-medium text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-45";

export const buttonDangerCls =
  "inline-flex h-8 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3 text-[12px] font-medium text-[var(--p0)] shadow-[var(--shadow-control)] transition-colors hover:border-[#fda29b] hover:bg-[#fee4e2] disabled:cursor-not-allowed disabled:opacity-50";

export const buttonDangerSmCls =
  "inline-flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-2.5 text-[11.5px] font-medium text-[var(--p0)] shadow-[var(--shadow-control)] transition-colors hover:border-[#fda29b] hover:bg-[#fee4e2] disabled:cursor-not-allowed disabled:opacity-50";

export const buttonIconCls =
  "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-45";

export const buttonIconSmCls =
  "inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-45";

export const kpiStripCellCls = "px-6 py-4";

export const stickyHeaderCls =
  "sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]/95 px-6 py-3 backdrop-blur-sm";

export const toolbarCls =
  "flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3";

export const tableHeaderRowCls =
  "border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[11.5px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]";

export const tableHeaderRowCompactCls =
  "border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]";

export const tableRowHoverCls = "transition-colors hover:bg-[var(--bg-canvas)]/70";

export type SortDirection = "asc" | "desc";

export function ariaSortValue(
  active: boolean,
  direction: SortDirection
): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return direction === "asc" ? "ascending" : "descending";
}

export interface SortHeaderButtonProps {
  label: ReactNode;
  active: boolean;
  direction: SortDirection;
  onClick: () => void;
  title?: string;
  className?: string;
}

export function SortHeaderButton({
  label,
  active,
  direction,
  onClick,
  title,
  className = "",
}: SortHeaderButtonProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      className={[
        "group inline-flex cursor-pointer items-center gap-1 whitespace-nowrap rounded-sm uppercase tracking-[0.02em] transition-colors hover:text-[var(--ink-primary)]",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]",
        active ? "text-[var(--ink-primary)]" : "",
        className,
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <span>{label}</span>
      {active ? (
        direction === "asc" ? (
          <ArrowUp
            aria-hidden="true"
            className="h-3 w-3 shrink-0 text-[var(--accent)]"
          />
        ) : (
          <ArrowDown
            aria-hidden="true"
            className="h-3 w-3 shrink-0 text-[var(--accent)]"
          />
        )
      ) : (
        <ArrowUpDown
          aria-hidden="true"
          className="h-3 w-3 shrink-0 opacity-45 transition-opacity group-hover:opacity-85"
        />
      )}
    </button>
  );
}

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
}

type NativeSelectProps = Omit<SelectHTMLAttributes<HTMLSelectElement>, "size">;

export interface SelectProps extends NativeSelectProps {
  size?: "sm" | "md" | "lg";
  muted?: boolean;
  wrapperClassName?: string;
  options?: Array<SelectOption<string>>;
  children?: ReactNode;
}

const SELECT_SIZE_CLS: Record<NonNullable<SelectProps["size"]>, string> = {
  sm: "h-7 pl-2.5 pr-7 text-[12px]",
  md: "h-8 pl-2.5 pr-7 text-[12px]",
  lg: "h-9 pl-3 pr-8 text-[12.5px]",
};

export function Select({
  size = "md",
  muted = false,
  wrapperClassName = "",
  className = "",
  style,
  title,
  options,
  children,
  ...rest
}: SelectProps) {
  return (
    <div className={`relative inline-flex items-center ${wrapperClassName}`} title={title}>
      <select
        {...rest}
        style={{
          WebkitAppearance: "none",
          MozAppearance: "none",
          appearance: "none",
          backgroundImage: "none",
          ...style,
        }}
        className={[
          "w-full cursor-pointer appearance-none truncate whitespace-nowrap rounded-md border font-medium leading-tight shadow-[var(--shadow-control)] transition-colors",
          SELECT_SIZE_CLS[size],
          controlFocusCls,
          "disabled:cursor-not-allowed disabled:border-[var(--border-hairline)] disabled:bg-[var(--bg-canvas)] disabled:text-[var(--ink-muted)] disabled:opacity-65 disabled:hover:border-[var(--border-hairline)] disabled:hover:bg-[var(--bg-canvas)] disabled:hover:text-[var(--ink-muted)]",
          muted
            ? "border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-muted)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-surface)] hover:text-[var(--ink-secondary)]"
            : "border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-primary)] hover:border-[var(--border-hover)] hover:bg-[var(--bg-canvas)]/50",
          className,
        ].join(" ")}
      >
        {options
          ? options.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))
          : children}
      </select>
      <ChevronDown
        aria-hidden="true"
        className={[
          "pointer-events-none absolute right-2 h-3.5 w-3.5 transition-colors",
          muted ? "text-[var(--border-hover)]" : "text-[var(--ink-muted)]",
        ].join(" ")}
      />
    </div>
  );
}

export interface SearchInputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "size"> {
  size?: "sm" | "md";
  wrapperClassName?: string;
}

export function SearchInput({
  size = "md",
  wrapperClassName = "w-full max-w-sm",
  className = "",
  ...rest
}: SearchInputProps) {
  const compact = size === "sm";
  return (
    <div className={`relative ${wrapperClassName}`}>
      <Search
        aria-hidden="true"
        className={`pointer-events-none absolute left-2.5 text-[var(--ink-muted)] ${
          compact ? "top-[7px] h-3.5 w-3.5" : "top-2 h-4 w-4"
        }`}
      />
      <input
        type="search"
        {...rest}
        className={[
          inputBaseCls,
          "w-full",
          compact ? "h-7 pl-7 pr-2.5 text-[12px]" : "h-8 pl-8 pr-3 text-[12.5px]",
          className,
        ].join(" ")}
      />
    </div>
  );
}

export interface SwitchProps {
  id?: string;
  checked: boolean;
  ariaLabel: string;
  onChange: (checked: boolean) => void;
  title?: string;
  disabled?: boolean;
}

export function Switch({ id, checked, ariaLabel, onChange, title, disabled = false }: SwitchProps) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      title={title}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={[
        "relative inline-flex h-[19px] w-[34px] shrink-0 cursor-pointer items-center rounded-full border transition-colors",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]",
        "disabled:cursor-not-allowed disabled:opacity-50",
        checked
          ? "border-[var(--accent)] bg-[var(--accent)]"
          : "border-[#cfd5df] bg-[#d8dde6] enabled:hover:bg-[#c8cfd9]",
      ].join(" ")}
    >
      <span
        aria-hidden="true"
        className={[
          "pointer-events-none inline-block h-[15px] w-[15px] rounded-full bg-white shadow-[0_1px_2px_rgba(16,24,40,0.22)] transition-transform",
          checked ? "translate-x-[16px]" : "translate-x-[1px]",
        ].join(" ")}
      />
    </button>
  );
}

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
  indicator?: ReactNode;
  badge?: ReactNode;
  title?: string;
}

export interface SegmentedControlProps<T extends string> {
  value: T;
  options: Array<SegmentedOption<T>>;
  onChange: (value: T) => void;
  className?: string;
  ariaLabel?: string;
  disabled?: boolean;
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  className = "",
  ariaLabel,
  disabled = false,
}: SegmentedControlProps<T>) {
  return (
    <div
      role={ariaLabel ? "group" : undefined}
      aria-label={ariaLabel}
      className={`inline-flex h-8 items-center rounded-md border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 text-[12px] ${className}`}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            disabled={disabled}
            aria-pressed={active}
            title={opt.title}
            onClick={() => onChange(opt.value)}
            className={[
              "inline-flex h-7 items-center gap-1.5 whitespace-nowrap rounded-[5px] px-2.5 font-medium transition-colors",
              disabled ? "cursor-default" : "cursor-pointer",
              active
                ? "bg-[var(--bg-surface)] text-[var(--ink-primary)] shadow-[var(--shadow-segment)]"
                : disabled
                  ? "text-[var(--ink-muted)]"
                  : "text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]",
            ].join(" ")}
          >
            {opt.indicator}
            <span>{opt.label}</span>
            {opt.badge}
            {typeof opt.count === "number" && (
              <span className="tabular text-[11px] text-[var(--ink-muted)]">{opt.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export type StatusPillKind = "success" | "error" | "warning" | "info" | "neutral";

const STATUS_PILL_STYLES: Record<StatusPillKind, string> = {
  success: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  error: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]",
  warning: "bg-[var(--p1-soft)] text-[var(--p1)] ring-[#fedf89]",
  info: "bg-[#eef4ff] text-[#3538cd] ring-[#c7d7fe]",
  neutral: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-[var(--border-hairline)]",
};

export function StatusPill({ kind, children }: { kind: StatusPillKind; children: ReactNode }) {
  return (
    <span
      role={kind === "error" ? "alert" : "status"}
      className={[
        "inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[12px] font-medium ring-1",
        STATUS_PILL_STYLES[kind],
      ].join(" ")}
    >
      {kind === "success" ? (
        <Check className="h-3.5 w-3.5 shrink-0" />
      ) : kind === "warning" ? (
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
      ) : kind === "info" ? (
        <Clock className="h-3.5 w-3.5 shrink-0" />
      ) : kind === "neutral" ? (
        <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ink-muted)]" aria-hidden="true" />
      ) : (
        <AlertCircle className="h-3.5 w-3.5 shrink-0" />
      )}
      {children}
    </span>
  );
}

export interface CheckboxProps {
  checked: boolean;
  indeterminate?: boolean;
  disabled?: boolean;
  ariaLabel: string;
  title?: string;
  onChange: (checked: boolean) => void;
}

export function Checkbox({
  checked,
  indeterminate = false,
  disabled = false,
  ariaLabel,
  title,
  onChange,
}: CheckboxProps) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) {
      ref.current.indeterminate = indeterminate && !checked;
    }
  }, [indeterminate, checked]);
  const active = checked || indeterminate;
  return (
    <label
      title={title}
      className={`relative inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-[4px] border transition-colors ${
        disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"
      } ${
        active
          ? "border-[var(--accent)] bg-[var(--accent)] text-white"
          : "border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
      } has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-[var(--accent)]`}
    >
      <input
        ref={ref}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-label={ariaLabel}
        onChange={(e) => onChange(e.target.checked)}
        className="sr-only"
      />
      {checked ? (
        <Check className="h-3 w-3" strokeWidth={2.75} aria-hidden="true" />
      ) : indeterminate ? (
        <Minus className="h-3 w-3" strokeWidth={2.75} aria-hidden="true" />
      ) : null}
    </label>
  );
}

export function ReadOnlyPill({
  label = "View only · Org admins can edit",
  title,
}: {
  label?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className="inline-flex items-center gap-1.5 rounded-full bg-[var(--bg-subtle)] px-3 py-1 text-[12px] font-medium text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]"
    >
      <Lock className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
      {label}
    </span>
  );
}

export interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  pageSizeOptions?: number[];
  itemLabel?: string;
  disabled?: boolean;
  onPageChange: (nextPage: number) => void;
  onPageSizeChange?: (nextPageSize: number) => void;
}

function buildPageNumbers(current: number, totalPages: number): Array<number | "ellipsis"> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages: Array<number | "ellipsis"> = [1];
  if (current <= 3) {
    pages.push(2, 3, 4, "ellipsis", totalPages);
  } else if (current >= totalPages - 2) {
    pages.push("ellipsis", totalPages - 3, totalPages - 2, totalPages - 1, totalPages);
  } else {
    pages.push("ellipsis", current - 1, current, current + 1, "ellipsis", totalPages);
  }
  return pages;
}

export function Pagination({
  page,
  pageSize,
  total,
  pageSizeOptions = [10, 20, 50, 100],
  itemLabel,
  disabled = false,
  onPageChange,
  onPageSizeChange,
}: PaginationProps) {
  if (total <= 0) return null;
  const safeSize = Math.max(1, pageSize);
  const totalPages = Math.max(1, Math.ceil(total / safeSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = (safePage - 1) * safeSize + 1;
  const end = Math.min(safePage * safeSize, total);
  const pageButtons = buildPageNumbers(safePage, totalPages);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-2.5 text-[12px] text-[var(--ink-muted)]">
      <div className="flex items-center gap-2.5">
        {onPageSizeChange && (
          <Select
            size="sm"
            aria-label="Rows per page"
            value={String(safeSize)}
            disabled={disabled}
            wrapperClassName="w-[64px]"
            onChange={(e) => {
              const next = Number(e.target.value);
              if (Number.isFinite(next) && next > 0) {
                onPageSizeChange(next);
              }
            }}
          >
            {pageSizeOptions.map((opt) => (
              <option key={opt} value={String(opt)}>
                {opt}
              </option>
            ))}
          </Select>
        )}
        <span className="tabular text-[12px] text-[var(--ink-secondary)]">
          {start.toLocaleString("en-US")}–{end.toLocaleString("en-US")} of{" "}
          {total.toLocaleString("en-US")}
          {itemLabel ? ` ${itemLabel}` : ""}
        </span>
      </div>

      {totalPages > 1 && (
        <nav aria-label="Pagination" className="flex items-center gap-1">
          <button
            type="button"
            disabled={disabled || safePage <= 1}
            onClick={() => onPageChange(safePage - 1)}
            aria-label="Previous page"
            className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>

          {pageButtons.map((entry, idx) =>
            entry === "ellipsis" ? (
              <span
                key={`ellipsis-${idx}`}
                className="inline-flex h-7 min-w-[24px] select-none items-center justify-center px-1 text-[12px] text-[var(--ink-muted)]"
                aria-hidden="true"
              >
                …
              </span>
            ) : (
              <button
                key={entry}
                type="button"
                disabled={disabled}
                aria-current={entry === safePage ? "page" : undefined}
                onClick={() => onPageChange(entry)}
                className={`tabular inline-flex h-7 min-w-[28px] cursor-pointer items-center justify-center rounded-md px-2 text-[12px] transition-colors ${
                  entry === safePage
                    ? "border border-[var(--border-strong)] bg-[var(--bg-surface)] font-semibold text-[var(--ink-primary)] shadow-[var(--shadow-segment)]"
                    : "border border-transparent text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                } disabled:cursor-not-allowed disabled:opacity-50`}
              >
                {entry}
              </button>
            )
          )}

          <button
            type="button"
            disabled={disabled || safePage >= totalPages}
            onClick={() => onPageChange(safePage + 1)}
            aria-label="Next page"
            className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:text-[var(--ink-primary)] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </nav>
      )}
    </div>
  );
}

export interface PageHeaderProps {
  title: ReactNode;
  subtitle?: ReactNode;
  titleBadge?: ReactNode;
  breadcrumb?: ReactNode;
  actions?: ReactNode;
  tabs?: ReactNode;
  className?: string;
}

export function PageHeader({
  title,
  subtitle,
  titleBadge,
  breadcrumb,
  actions,
  tabs,
  className = "",
}: PageHeaderProps) {
  return (
    <div
      className={`sticky top-0 z-20 bg-[var(--bg-surface)]/95 backdrop-blur-sm ${className}`}
    >
      <header
        className={`flex flex-wrap items-center justify-between gap-x-4 gap-y-2.5 px-6 py-3 ${
          tabs ? "" : "border-b border-[var(--border-hairline)]"
        }`}
      >
        <div className="min-w-0 grow basis-[260px]">
          {breadcrumb && (
            <div className="mb-1 flex items-center gap-1.5 text-[12px] text-[var(--ink-muted)]">
              {breadcrumb}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[17px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {title}
            </h1>
            {titleBadge}
          </div>
          {subtitle && (
            <p className="mt-0.5 text-[12.5px] text-[var(--ink-muted)]">{subtitle}</p>
          )}
        </div>
        {actions && (
          <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{actions}</div>
        )}
      </header>
      {tabs}
    </div>
  );
}

export type PageTabHighlightDot = boolean | "accent" | "positive" | "warning";

export interface PageTabItem<T extends string> {
  value: T;
  label: string;
  icon?: ComponentType<{ className?: string }>;
  count?: number;
  highlightDot?: PageTabHighlightDot;
  badge?: ReactNode;
  disabled?: boolean;
}

export interface PageTabsProps<T extends string> {
  ariaLabel: string;
  value: T;
  tabs: Array<PageTabItem<T>>;
  onChange: (next: T) => void;
  rightSlot?: ReactNode;
  className?: string;
}

function tabDotClass(dot: PageTabHighlightDot | undefined): string | null {
  if (!dot) return null;
  if (dot === "accent") {
    return "h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-[var(--accent)]";
  }
  if (dot === "warning") {
    return "h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500";
  }
  return "h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500";
}

export function PageTabs<T extends string>({
  ariaLabel,
  value,
  tabs,
  onChange,
  rightSlot,
  className = "",
}: PageTabsProps<T>) {
  return (
    <nav
      aria-label={ariaLabel}
      className={`flex items-center justify-between gap-4 overflow-x-auto px-6 shadow-[inset_0_-1px_0_0_var(--border-hairline)] ${className}`}
    >
      <div className="flex items-center gap-5">
        {tabs.map((tab) => {
          const active = tab.value === value;
          const Icon = tab.icon;
          const dotCls = tabDotClass(tab.highlightDot);
          return (
            <button
              key={tab.value}
              type="button"
              disabled={tab.disabled}
              aria-current={active ? "page" : undefined}
              onClick={() => onChange(tab.value)}
              className={[
                "inline-flex shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap border-b-2 px-0.5 py-2.5 text-[13px] transition-colors",
                "focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--accent)]",
                "disabled:cursor-not-allowed disabled:opacity-45",
                active
                  ? "border-[var(--accent)] font-semibold text-[var(--ink-primary)]"
                  : "border-transparent font-medium text-[var(--ink-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--ink-primary)]",
              ].join(" ")}
            >
              {Icon && (
                <Icon
                  className={`h-3.5 w-3.5 shrink-0 ${
                    active ? "text-[var(--accent)]" : "text-[var(--ink-muted)]"
                  }`}
                />
              )}
              <span>{tab.label}</span>
              {typeof tab.count === "number" ? (
                <span
                  className={`tabular inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[10.5px] font-medium ${
                    active
                      ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                      : "bg-[var(--bg-subtle)] text-[var(--ink-muted)]"
                  }`}
                >
                  {dotCls && <span className={dotCls} aria-hidden="true" />}
                  {tab.count.toLocaleString("en-US")}
                </span>
              ) : dotCls ? (
                <span className={dotCls} aria-hidden="true" />
              ) : null}
              {tab.badge}
            </button>
          );
        })}
      </div>
      {rightSlot && <div className="flex shrink-0 items-center gap-2 py-1.5">{rightSlot}</div>}
    </nav>
  );
}

export interface TableSectionHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  count?: number | string;
  badge?: ReactNode;
  actions?: ReactNode;
  surface?: "canvas" | "surface";
  className?: string;
}

export function TableSectionHeader({
  title,
  description,
  count,
  badge,
  actions,
  surface = "canvas",
  className = "",
}: TableSectionHeaderProps) {
  return (
    <div
      className={[
        "flex flex-wrap items-center justify-between gap-x-4 gap-y-2.5 border-b border-[var(--border-hairline)] px-6 py-3",
        surface === "surface" ? "bg-[var(--bg-surface)]" : "bg-[var(--bg-canvas)]",
        className,
      ].join(" ")}
    >
      <div className="min-w-0 grow basis-[240px]">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-[14px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)]">
            {title}
          </h2>
          {count !== undefined && count !== null && (
            <span className="tabular inline-flex items-center rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
              {typeof count === "number" ? count.toLocaleString("en-US") : count}
            </span>
          )}
          {badge}
        </div>
        {description && (
          <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">{description}</p>
        )}
      </div>
      {actions && (
        <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{actions}</div>
      )}
    </div>
  );
}

export interface PageContainerProps {
  size?: "md" | "lg" | "wide" | "full";
  align?: "left" | "center";
  children: ReactNode;
  className?: string;
  innerClassName?: string;
}

const PAGE_CONTAINER_SIZE_CLS: Record<NonNullable<PageContainerProps["size"]>, string> = {
  md: "max-w-4xl",
  lg: "max-w-5xl",
  wide: "max-w-6xl",
  full: "w-full",
};

export function PageContainer({
  size = "md",
  align = "left",
  children,
  className = "",
  innerClassName = "",
}: PageContainerProps) {
  return (
    <div className={`px-6 py-6 ${className}`}>
      <div
        className={[
          "space-y-6",
          PAGE_CONTAINER_SIZE_CLS[size],
          align === "center" ? "mx-auto" : "",
          innerClassName,
        ]
          .filter(Boolean)
          .join(" ")}
      >
        {children}
      </div>
    </div>
  );
}

export interface SectionCardProps {
  title?: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  badge?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  bodyClassName?: string;
  children: ReactNode;
  className?: string;
}

export function SectionCard({
  title,
  description,
  icon,
  badge,
  actions,
  footer,
  bodyClassName = "space-y-4 p-5",
  children,
  className = "",
}: SectionCardProps) {
  const hasHeader = Boolean(title || description || icon || badge || actions);
  return (
    <section
      className={`overflow-hidden rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] ${className}`}
    >
      {hasHeader && (
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2.5 border-b border-[var(--border-hairline)] px-5 py-4">
          <div className="min-w-0 grow basis-[240px]">
            {(title || icon || badge) && (
              <div className="flex flex-wrap items-center gap-2">
                {icon && <span className="shrink-0 text-[var(--ink-secondary)]">{icon}</span>}
                {title && (
                  <h2 className="text-[14.5px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)]">
                    {title}
                  </h2>
                )}
                {badge}
              </div>
            )}
            {description && (
              <p className="mt-0.5 max-w-2xl text-[12.5px] text-[var(--ink-muted)]">
                {description}
              </p>
            )}
          </div>
          {actions && (
            <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{actions}</div>
          )}
        </div>
      )}
      <div className={bodyClassName}>{children}</div>
      {footer && (
        <div className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-5 py-3 text-[12px] text-[var(--ink-muted)]">
          {footer}
        </div>
      )}
    </section>
  );
}

export interface ErrorBannerProps {
  title?: ReactNode;
  message: ReactNode;
  variant?: "banner" | "card";
  onRetry?: () => void;
  retryLabel?: string;
  onDismiss?: () => void;
  className?: string;
}

export function ErrorBanner({
  title,
  message,
  variant = "banner",
  onRetry,
  retryLabel = "Retry",
  onDismiss,
  className = "",
}: ErrorBannerProps) {
  if (variant === "card") {
    return (
      <div
        role="alert"
        className={`rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-6 ${className}`}
      >
        <div className="flex items-start gap-3">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p0)]" aria-hidden="true" />
          <div className="min-w-0 flex-1">
            {title && (
              <div className="text-[13.5px] font-semibold text-[var(--ink-primary)]">{title}</div>
            )}
            <p className={`${title ? "mt-1" : ""} text-[12.5px] text-[var(--ink-secondary)]`}>
              {message}
            </p>
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className={`mt-3.5 ${buttonSecondaryCls}`}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {retryLabel}
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      role="alert"
      className={`flex flex-wrap items-center justify-between gap-3 border-b border-[#fecdca] bg-[var(--p0-soft)] px-6 py-2.5 text-[12.5px] text-[var(--p0)] ${className}`}
    >
      <div className="flex min-w-0 grow basis-[220px] items-center gap-2">
        <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span className="min-w-0">
          {title && <strong className="mr-1.5 font-semibold">{title}</strong>}
          {message}
        </span>
      </div>
      {(onRetry || onDismiss) && (
        <div className="flex shrink-0 items-center gap-2">
          {onRetry && (
            <button type="button" onClick={onRetry} className={buttonSecondarySmCls}>
              <RefreshCw className="h-3 w-3" />
              {retryLabel}
            </button>
          )}
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Dismiss error"
              className="cursor-pointer rounded p-1 text-[var(--p0)] transition-colors hover:bg-black/5"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export interface EmptyStateProps {
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
}

export function EmptyState({
  title,
  description,
  icon,
  action,
  compact = false,
  className = "",
}: EmptyStateProps) {
  return (
    <div
      className={`flex flex-col items-center justify-center text-center ${
        compact ? "px-6 py-8" : "px-6 py-12"
      } ${className}`}
    >
      {icon && (
        <div className="mb-2.5 flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
          {icon}
        </div>
      )}
      <div className="text-[13.5px] font-medium text-[var(--ink-primary)]">{title}</div>
      {description && (
        <p className="mt-1 max-w-md text-[12.5px] text-[var(--ink-muted)]">{description}</p>
      )}
      {action && (
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">{action}</div>
      )}
    </div>
  );
}
