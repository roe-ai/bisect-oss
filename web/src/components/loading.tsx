"use client";

/** Branded geometric loaders and hairline skeletons matching web/STYLE_GUIDE.md. */

export function RoeMarkAnimated({
  size = "md",
  className = "",
}: {
  size?: "xs" | "sm" | "md" | "lg";
  className?: string;
}) {
  const sizeCls =
    size === "xs"
      ? "h-3 w-auto"
      : size === "sm"
        ? "h-3.5 w-auto"
        : size === "lg"
          ? "h-7 w-auto"
          : "h-5 w-auto";
  return (
    <svg
      viewBox="0 0 177 119"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={`${sizeCls} shrink-0 ${className}`}
    >
      <path
        className="roe-facet-3"
        d="M118.154 118.582C150.558 118.582 176.827 92.1479 176.827 59.5404C176.827 26.9328 150.558 0.499084 118.154 0.499084C85.7504 0.499084 59.4819 26.9328 59.4819 59.5404C59.4819 92.1479 85.7504 118.582 118.154 118.582Z"
        fill="#FE661A"
      />
      <path
        className="roe-facet-1"
        d="M59.4823 59.5404V118.582H0.826663C0.824479 110.829 2.33993 103.152 5.28668 95.9888C8.23343 88.8256 12.5537 82.3169 18.0006 76.8342C23.4475 71.3515 29.9143 67.0023 37.0319 64.035C44.1494 61.0677 51.7781 59.5404 59.4823 59.5404Z"
        fill="#FE661A"
      />
      <path
        className="roe-facet-2"
        d="M59.4823 0.499161V59.5403C43.927 59.527 29.0129 53.3018 18.0152 42.2318C7.01752 31.1618 0.835463 16.1523 0.82666 0.499161H59.4823Z"
        fill="#FE661A"
      />
      <path
        className="roe-facet-2"
        d="M118.154 0.499146V118.582C102.593 118.582 87.6698 112.361 76.6666 101.289C65.6634 90.2165 59.4819 75.199 59.4819 59.5403C59.4819 43.8816 65.6634 28.8643 76.6666 17.7919C87.6698 6.71951 102.593 0.499146 118.154 0.499146Z"
        fill="#FE661A"
      />
    </svg>
  );
}

export function RoePageLoader({
  label = "Loading",
  fullScreen = false,
}: {
  label?: string;
  fullScreen?: boolean;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex flex-col items-center justify-center gap-3 bg-[var(--bg-canvas)] ${
        fullScreen ? "min-h-screen" : "min-h-[320px] py-16"
      }`}
    >
      <RoeMarkAnimated size="lg" />
      <div className="h-[2px] w-24 overflow-hidden rounded-full bg-[var(--border-hairline)]">
        <div className="roe-progress-sweep h-full w-1/2 rounded-full bg-[var(--accent)]" />
      </div>
      <span className="text-[12px] font-medium tracking-[-0.01em] text-[var(--ink-muted)]">
        {label}
      </span>
    </div>
  );
}

export function RevalidatingPill({ label = "Updating" }: { label?: string }) {
  return (
    <span
      role="status"
      aria-live="polite"
      className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-muted)] shadow-[var(--shadow-control)]"
    >
      <RoeMarkAnimated size="xs" />
      <span>{label}</span>
    </span>
  );
}

export function DashboardSkeleton({
  variant = "overview",
  label = "Loading dashboard",
}: {
  variant?: "overview" | "usage" | "table";
  label?: string;
}) {
  if (variant === "table") {
    return (
      <div role="status" aria-live="polite" className="bg-[var(--bg-surface)]">
        <div className="flex items-center justify-center gap-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/70 px-6 py-3">
          <RoeMarkAnimated size="sm" />
          <span className="text-[12px] font-medium text-[var(--ink-muted)]">{label}</span>
        </div>
        <div className="divide-y divide-[var(--border-hairline)]">
          {Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="flex items-center gap-4 px-6 py-3.5">
              <div className="roe-skeleton h-3.5 w-32 rounded" />
              <div className="roe-skeleton h-3.5 flex-1 rounded" />
              <div className="roe-skeleton hidden h-3.5 w-20 rounded sm:block" />
              <div className="roe-skeleton h-3.5 w-16 rounded" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  const kpiCols = variant === "usage" ? 5 : 6;
  return (
    <div role="status" aria-live="polite" className="pb-10">
      <div
        className={`grid grid-cols-2 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] ${
          kpiCols === 5 ? "lg:grid-cols-5" : "lg:grid-cols-6"
        }`}
      >
        {Array.from({ length: kpiCols }).map((_, i) => (
          <div key={i} className="bg-[var(--bg-surface)] px-6 py-4">
            <div className="roe-skeleton h-3 w-24 rounded" />
            <div className="roe-skeleton mt-2.5 h-7 w-20 rounded" />
            <div className="roe-skeleton mt-2 h-3 w-28 rounded" />
          </div>
        ))}
      </div>

      {variant === "usage" && (
        <div className="grid grid-cols-1 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] lg:grid-cols-[1.2fr_1.2fr_1fr]">
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="bg-[var(--bg-surface)] px-6 py-5">
              <div className="roe-skeleton h-3 w-36 rounded" />
              <div className="roe-skeleton mt-3 h-7 w-28 rounded" />
              <div className="roe-skeleton mt-3 h-2 w-full rounded-full" />
              <div className="roe-skeleton mt-3 h-3 w-44 rounded" />
            </div>
          ))}
        </div>
      )}

      <div className="relative grid grid-cols-1 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] lg:grid-cols-2">
        {Array.from({ length: 2 }).map((_, i) => (
          <div key={i} className="bg-[var(--bg-surface)] p-6">
            <div className="roe-skeleton h-4 w-44 rounded" />
            <div className="roe-skeleton mt-2 h-3 w-64 rounded" />
            <div className="mt-6 flex h-52 items-end gap-3">
              {[42, 68, 55, 84, 62, 76, 48, 90, 58, 72].map((h, j) => (
                <div
                  key={j}
                  className="roe-skeleton flex-1 rounded-t"
                  style={{ height: `${h}%` }}
                />
              ))}
            </div>
          </div>
        ))}
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <div className="inline-flex items-center gap-2.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)]/95 px-4 py-2 shadow-sm backdrop-blur-sm">
            <RoeMarkAnimated size="sm" />
            <span className="text-[12px] font-medium text-[var(--ink-secondary)]">{label}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
