"use client";

import { AlertTriangle, RefreshCw } from "lucide-react";
import { useEffect } from "react";

import { buttonPrimaryCls, buttonSecondaryCls } from "@/components/ui";
import { attemptStaleDeployReload, isStaleDeployChunkError } from "@/lib/chunk-recovery";

export default function AppErrorBoundary({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const isChunkError = isStaleDeployChunkError(error);

  useEffect(() => {
    if (isChunkError) {
      attemptStaleDeployReload();
    }
  }, [isChunkError]);

  return (
    <div className="flex min-h-[60vh] items-center justify-center px-6 py-12">
      <div className="w-full max-w-md rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-6 shadow-[var(--shadow-control)]">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]">
            <AlertTriangle className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <h1 className="text-[15px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)]">
              {isChunkError ? "Bisect was updated" : "Something went wrong"}
            </h1>
            <p className="mt-1 text-[13px] leading-relaxed text-[var(--ink-secondary)]">
              {isChunkError
                ? "A newer version of the dashboard was deployed while this tab was open. Reload to pick up the latest assets."
                : "This view hit an unexpected client error. You can retry rendering or reload the page."}
            </p>
            {!isChunkError && error?.message && (
              <p className="mt-2 truncate rounded bg-[var(--bg-canvas)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                {error.message}
              </p>
            )}
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => window.location.reload()}
                className={buttonPrimaryCls}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Reload page
              </button>
              {!isChunkError && (
                <button type="button" onClick={() => reset()} className={buttonSecondaryCls}>
                  Try again
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
