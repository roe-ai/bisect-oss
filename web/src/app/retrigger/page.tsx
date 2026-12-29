"use client";

import { ArrowLeft, CheckCircle2, ExternalLink, GitPullRequest, RefreshCw } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { RoePageLoader } from "@/components/loading";
import { ConfidencePill } from "@/components/severity-badge";
import {
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  buttonSecondaryLgCls,
  EmptyState,
  ErrorBanner,
  PageContainer,
  PageHeader,
  SectionCard,
  StatusPill,
  textareaCls,
} from "@/components/ui";
import { apiFetch, formatUsdCompact, githubCommitUrl, githubPrUrl, shortRepo } from "@/lib/api";
import { formatLocalDateTime, formatLocalDateTimeFull } from "@/lib/time";
import type { ReviewRunSummary } from "@/lib/types";

interface RetriggerResult {
  status: "queued" | "already_queued";
  job_id: number;
  repository: string;
  pr_number: number;
  head_sha: string;
}

function readableError(err: unknown): string {
  if (!(err instanceof Error)) return "Failed to retrigger review.";
  try {
    const parsed = JSON.parse(err.message) as { detail?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
  } catch {
    // Plain-text error message.
  }
  return err.message || "Failed to retrigger review.";
}

const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

export default function RetriggerPage() {
  const [repo, setRepo] = useState<string>("");
  const [prNumber, setPrNumber] = useState<number | null>(null);
  const [parsedParams, setParsedParams] = useState(false);
  const [latestRun, setLatestRun] = useState<ReviewRunSummary | null>(null);
  const [activeJob, setActiveJob] = useState<{ id: number; status: string } | null>(null);
  const [loadingMeta, setLoadingMeta] = useState(false);
  const [hint, setHint] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<RetriggerResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const sp = new URLSearchParams(window.location.search);
    const rawRepo = (sp.get("repo") || "").trim();
    const rawPr = Number(sp.get("pr"));
    setRepo(rawRepo);
    setPrNumber(Number.isInteger(rawPr) && rawPr > 0 ? rawPr : null);
    setParsedParams(true);
  }, []);

  const valid = Boolean(REPO_SLUG_RE.test(repo) && prNumber !== null);

  useEffect(() => {
    if (!valid || prNumber === null) return;
    const ctrl = new AbortController();
    setLoadingMeta(true);
    const sp = new URLSearchParams({
      repo,
      pr: String(prNumber),
      source: "bisect",
      limit: "1",
      include_total: "false",
    });
    apiFetch<{ items: ReviewRunSummary[]; active_jobs?: Array<{ id: number; status: string }> }>(
      `/api/pulls?${sp.toString()}`,
      { signal: ctrl.signal }
    )
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setLatestRun(res.items[0] || null);
        setActiveJob(res.active_jobs?.[0] || null);
        setLoadingMeta(false);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) setLoadingMeta(false);
      });
    return () => ctrl.abort();
  }, [valid, repo, prNumber]);
  const prUrl = valid && prNumber !== null ? githubPrUrl(repo, prNumber, latestRun?.pr_url) : "";
  const pullsHref =
    valid && prNumber !== null
      ? `/pulls?${new URLSearchParams({ repo, pr: String(prNumber) }).toString()}`
      : "/pulls";

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!valid || prNumber === null || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch<RetriggerResult>("/api/pulls/retrigger", {
        method: "POST",
        body: JSON.stringify({
          repo,
          pr_number: prNumber,
          hint: hint.trim() || null,
        }),
      });
      setResult(res);
    } catch (err: unknown) {
      setError(readableError(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Retrigger review"
        subtitle="Queues a fresh review against the pull request's current head commit on GitHub."
        breadcrumb={
          <Link
            href="/pulls"
            className="inline-flex items-center gap-1 transition-colors hover:text-[var(--ink-primary)]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Code reviews
          </Link>
        }
        actions={
          result ? (
            <StatusPill kind="success">
              {result.status === "already_queued"
                ? `Job #${result.job_id} active`
                : `Queued job #${result.job_id}`}
            </StatusPill>
          ) : undefined
        }
      />

      {!parsedParams ? (
        <RoePageLoader label="Loading pull request details…" />
      ) : (
        <PageContainer size="md">
          {!valid || prNumber === null ? (
            <SectionCard bodyClassName="p-0">
              <EmptyState
                icon={<GitPullRequest className="h-4 w-4" />}
                title="Missing or invalid pull request link"
                description="Provide valid repo and pr query parameters to queue a fresh Bisect review."
                action={
                  <Link href="/pulls" className={buttonSecondaryCls}>
                    Browse code reviews
                  </Link>
                }
              />
            </SectionCard>
          ) : (
            <SectionCard
              title="Target pull request"
              description="Review the pull request context below and optionally add a focus note for Bisect."
              badge={latestRun ? <ConfidencePill score={latestRun.confidence_score} /> : undefined}
            >
              <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <a
                      href={prUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 text-[14px] font-semibold text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                    >
                      <span>
                        {shortRepo(repo)} #{prNumber}
                      </span>
                      <ExternalLink className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                    </a>
                    <div className="mt-0.5 font-mono text-[11.5px] text-[var(--ink-muted)]">{repo}</div>
                    {latestRun?.pr_title && (
                      <p className="mt-1.5 text-[13px] text-[var(--ink-secondary)]">{latestRun.pr_title}</p>
                    )}
                  </div>
                </div>
                {!loadingMeta && latestRun && (
                  <div className="tabular mt-2.5 flex flex-wrap gap-x-4 gap-y-1 border-t border-[var(--border-hairline)] pt-2 text-[11.5px] text-[var(--ink-muted)]">
                    <span>Last round: #{latestRun.round_number}</span>
                    {latestRun.head_sha && <span>SHA: {latestRun.head_sha.slice(0, 7)}</span>}
                    <span>Cost: {formatUsdCompact(latestRun.cost_usd)}</span>
                    {latestRun.pr_author && <span>Author: {latestRun.pr_author}</span>}
                    {latestRun.started_at && (
                      <span title={formatLocalDateTimeFull(latestRun.started_at)}>
                        Ran: {formatLocalDateTime(latestRun.started_at, { includeTz: true })}
                      </span>
                    )}
                  </div>
                )}
                {!loadingMeta && activeJob && !result && (
                  <div className="mt-2.5 rounded border border-amber-200 bg-amber-50 px-3 py-1.5 text-[12px] text-amber-900">
                    A review job (#{activeJob.id}) is currently <span className="font-semibold">{activeJob.status}</span> for this pull request.
                  </div>
                )}
              </div>

              {result ? (
                <div className="space-y-4">
                  <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 px-3.5 py-3 text-[13px] text-emerald-900">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
                    <div>
                      <div className="font-medium">
                        {result.status === "already_queued"
                          ? `Review already queued or running (job #${result.job_id})`
                          : `Review queued (job #${result.job_id})`}
                      </div>
                      <div className="mt-0.5 text-[12px] text-emerald-800">
                        Target commit{" "}
                        <a
                          href={githubCommitUrl(result.repository, result.head_sha)}
                          target="_blank"
                          rel="noreferrer"
                          className="font-mono underline"
                        >
                          {result.head_sha.slice(0, 7)}
                        </a>
                        . The PR summary comment will update in place once complete.
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <a href={prUrl} target="_blank" rel="noreferrer" className={buttonPrimaryLgCls}>
                      Back to PR on GitHub
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                    <Link href={pullsHref} className={buttonSecondaryLgCls}>
                      View review rounds
                    </Link>
                  </div>
                </div>
              ) : (
                <form onSubmit={handleSubmit} className="space-y-4">
                  <div>
                    <label
                      htmlFor="retrigger-hint"
                      className="block text-[12px] font-medium text-[var(--ink-secondary)]"
                    >
                      Focus note <span className="font-normal text-[var(--ink-muted)]">(optional)</span>
                    </label>
                    <textarea
                      id="retrigger-hint"
                      rows={2}
                      maxLength={2000}
                      value={hint}
                      onChange={(e) => setHint(e.target.value)}
                      placeholder="e.g. double-check transaction isolation or retry behavior"
                      className={`mt-1.5 w-full ${textareaCls}`}
                    />
                  </div>

                  {error && (
                    <ErrorBanner
                      message={error}
                      onDismiss={() => setError(null)}
                      className="rounded-md border border-[#fecdca] !px-3.5"
                    />
                  )}

                  <div className="flex flex-wrap items-center gap-2.5">
                    <button type="submit" disabled={submitting} className={buttonPrimaryLgCls}>
                      <RefreshCw className={`h-3.5 w-3.5 ${submitting ? "animate-spin" : ""}`} />
                      {submitting ? "Queueing…" : "Retrigger review"}
                    </button>
                    <Link href={pullsHref} className={buttonSecondaryLgCls}>
                      View in Bisect
                    </Link>
                  </div>
                </form>
              )}
            </SectionCard>
          )}
        </PageContainer>
      )}
    </div>
  );
}
