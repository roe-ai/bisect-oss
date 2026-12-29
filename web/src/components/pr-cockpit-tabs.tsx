"use client";

import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCode2,
  GitBranch,
  HelpCircle,
  Loader2,
  MessageSquare,
  Send,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { buttonPrimaryCls, Checkbox, EmptyState, ErrorBanner, inputCls, SearchInput } from "@/components/ui";
import { apiFetch, isAbortError, safeGithubUrl } from "@/lib/api";
import type {
  AssessedRiskItem,
  CodeTourStepItem,
  PrLiveFileItem,
  PrLiveState,
  ReviewRunDetail,
} from "@/lib/types";

export function PrLiveStrip({
  live,
  loading,
}: {
  live: PrLiveState | null;
  loading: boolean;
}) {
  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-[12px] text-[var(--ink-muted)]">
        <Loader2 className="h-3.5 w-3.5 animate-spin" />
        Loading live GitHub mergeability &amp; CI checks…
      </div>
    );
  }
  if (!live || !live.available) {
    return null;
  }

  const passed = live.checks.filter((c) =>
    ["success", "skipped", "neutral"].includes((c.conclusion || "").toLowerCase())
  ).length;
  const failed = live.checks.filter((c) =>
    ["failure", "timed_out", "cancelled", "action_required", "error"].includes(
      (c.conclusion || "").toLowerCase()
    )
  ).length;
  const pending = live.checks.length - passed - failed;

  const stateBadge = live.merged
    ? { label: "Merged", cls: "bg-purple-50 text-purple-700 ring-purple-200" }
    : live.state === "CLOSED"
      ? { label: "Closed", cls: "bg-[var(--bg-subtle)] text-[var(--ink-muted)] ring-[var(--border-hairline)]" }
      : live.draft
        ? { label: "Draft", cls: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-[var(--border-hairline)]" }
        : live.mergeable === false
          ? { label: "Merge conflicts", cls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]" }
          : failed > 0
            ? { label: "Checks failing", cls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]" }
            : pending > 0
              ? { label: "Checks running", cls: "bg-[var(--p1-soft)] text-[var(--p1)] ring-[#fedf89]" }
              : { label: "Ready to merge", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200" };

  return (
    <section className="space-y-2.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-medium ring-1 ${stateBadge.cls}`}>
            {stateBadge.label}
          </span>
          {live.head_ref && live.base_ref && (
            <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-[var(--ink-secondary)]">
              <GitBranch className="h-3 w-3 text-[var(--ink-muted)]" />
              {live.head_ref} → {live.base_ref}
            </span>
          )}
        </div>
        <div className="tabular flex items-center gap-2 font-mono text-[11.5px]">
          <span className="text-emerald-700">+{live.additions ?? 0}</span>
          <span className="text-[var(--p0)]">-{live.deletions ?? 0}</span>
          <span className="text-[var(--ink-muted)]">· {live.changed_files_count ?? live.files.length} files</span>
        </div>
      </div>

      {live.checks.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {live.checks.slice(0, 12).map((chk, idx) => {
            const concl = (chk.conclusion || "").toLowerCase();
            const isOk = ["success", "skipped", "neutral"].includes(concl);
            const isFail = ["failure", "timed_out", "cancelled", "action_required", "error"].includes(concl);
            const href = safeGithubUrl(chk.html_url);
            const pill = (
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${
                  isOk
                    ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                    : isFail
                      ? "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                      : "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]"
                }`}
              >
                {isOk ? (
                  <CheckCircle2 className="h-3 w-3 shrink-0" />
                ) : isFail ? (
                  <AlertCircle className="h-3 w-3 shrink-0" />
                ) : (
                  <Clock className="h-3 w-3 shrink-0" />
                )}
                <span className="max-w-[180px] truncate">{chk.name}</span>
              </span>
            );
            return href ? (
              <a key={`${chk.name}-${idx}`} href={href} target="_blank" rel="noreferrer" className="hover:opacity-85">
                {pill}
              </a>
            ) : (
              <span key={`${chk.name}-${idx}`}>{pill}</span>
            );
          })}
          {(live.checks_total ?? live.checks.length) > 12 && (
            <span className="tabular inline-flex items-center rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-muted)]">
              +{(live.checks_total ?? live.checks.length) - 12} more
            </span>
          )}
        </div>
      )}
    </section>
  );
}

export function AssessedRisksCard({ risks }: { risks: AssessedRiskItem[] }) {
  if (!risks || risks.length === 0) return null;
  return (
    <section className="space-y-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
      <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--ink-primary)]">
        <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent)]" />
        Assessed Risks ({risks.length})
      </div>
      <ul className="space-y-2">
        {risks.map((r, i) => {
          const isSafe = r.verdict === "safe";
          const isConcern = r.verdict === "concern";
          return (
            <li
              key={i}
              className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-[12px]"
            >
              <div className="flex items-start justify-between gap-2">
                <span className="font-medium text-[var(--ink-primary)]">{r.question}</span>
                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] font-semibold ${
                    isSafe
                      ? "bg-emerald-50 text-emerald-700"
                      : isConcern
                        ? "bg-[var(--p0-soft)] text-[var(--p0)]"
                        : "bg-[var(--p1-soft)] text-[var(--p1)]"
                  }`}
                >
                  {isSafe ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : isConcern ? (
                    <AlertTriangle className="h-3 w-3" />
                  ) : (
                    <HelpCircle className="h-3 w-3" />
                  )}
                  {isSafe ? "Verified safe" : isConcern ? "Concern" : "Needs check"}
                </span>
              </div>
              {r.evidence && (
                <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--ink-secondary)]">
                  {r.evidence}
                </p>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

export function CodeTourPanel({
  detail,
  live,
  onSelectFile,
}: {
  detail: ReviewRunDetail;
  live: PrLiveState | null;
  onSelectFile: (filename: string) => void;
}) {
  const storageKey = `bisect:reviewed:${detail.repository}#${detail.pr_number}@${detail.head_sha || detail.id}`;
  const [reviewed, setReviewed] = useState<Record<string, boolean>>({});

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, boolean>;
        if (parsed && typeof parsed === "object") {
          setReviewed(parsed);
          return;
        }
      }
    } catch {
      // ignore storage errors
    }
    setReviewed({});
  }, [storageKey]);

  const toggleReviewed = (file: string, next: boolean) => {
    setReviewed((prev) => {
      const updated = { ...prev, [file]: next };
      try {
        window.localStorage.setItem(storageKey, JSON.stringify(updated));
      } catch {
        // ignore quota errors
      }
      return updated;
    });
  };

  const steps: CodeTourStepItem[] = useMemo(() => {
    if (detail.code_tour && detail.code_tour.length > 0) {
      return detail.code_tour;
    }
    const files = live?.files || [];
    if (files.length === 0) return [];
    const byDir = new Map<string, PrLiveFileItem[]>();
    for (const f of files) {
      const parts = f.filename.split("/");
      const group = parts.length > 1 ? parts.slice(0, 2).join("/") : "Root files";
      const list = byDir.get(group) || [];
      list.push(f);
      byDir.set(group, list);
    }
    return Array.from(byDir.entries()).map(([dir, groupFiles]) => {
      const churn = groupFiles.reduce((acc, f) => acc + f.additions + f.deletions, 0);
      return {
        title: `Changes in ${dir}`,
        severity: churn >= 150 ? "high" : churn >= 40 ? "medium" : "low",
        summary: `${groupFiles.length} file${groupFiles.length === 1 ? "" : "s"} modified (+${groupFiles.reduce((a, f) => a + f.additions, 0)} / -${groupFiles.reduce((a, f) => a + f.deletions, 0)} lines).`,
        files: groupFiles.map((f) => f.filename),
      };
    });
  }, [detail.code_tour, live?.files]);

  const allFiles = useMemo(() => {
    const s = new Set<string>();
    for (const step of steps) {
      for (const f of step.files) s.add(f);
    }
    return Array.from(s);
  }, [steps]);

  const reviewedCount = allFiles.filter((f) => reviewed[f]).length;
  const pct = allFiles.length > 0 ? Math.round((100 * reviewedCount) / allFiles.length) : 0;

  if (steps.length === 0) {
    return (
      <EmptyState
        compact
        icon={<FileCode2 className="h-4 w-4" />}
        title="No code tour available"
        description="No grouped code tour steps are available for this review round yet."
        className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]"
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
        <div className="flex items-center justify-between text-[12px]">
          <span className="font-medium text-[var(--ink-primary)]">Walkthrough progress</span>
          <span className="tabular font-mono text-[var(--ink-secondary)]">
            {reviewedCount} / {allFiles.length} files reviewed ({pct}%)
          </span>
        </div>
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
          <div
            className="h-full rounded-full bg-[var(--accent)] transition-all"
            style={{ width: `${pct}%` }}
          />
        </div>
      </div>

      <ol className="space-y-3">
        {steps.map((step, idx) => {
          const sevCls =
            step.severity === "high"
              ? "bg-[var(--p0-soft)] text-[var(--p0)]"
              : step.severity === "medium"
                ? "bg-[var(--p1-soft)] text-[var(--p1)]"
                : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]";
          return (
            <li
              key={idx}
              className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="tabular inline-flex h-5 w-5 items-center justify-center rounded-full bg-[var(--bg-subtle)] font-mono text-[11px] font-semibold text-[var(--ink-secondary)]">
                    {idx + 1}
                  </span>
                  <h4 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                    {step.title}
                  </h4>
                </div>
                <span className={`rounded px-1.5 py-0.5 text-[10.5px] font-semibold uppercase ${sevCls}`}>
                  {step.severity} impact
                </span>
              </div>
              {step.summary && (
                <p className="mt-1.5 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                  {step.summary}
                </p>
              )}
              {step.files.length > 0 && (
                <ul className="mt-3 divide-y divide-[var(--border-hairline)] rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
                  {step.files.map((fname) => {
                    const fFindings = detail.findings.filter((f) => f.path === fname);
                    return (
                      <li
                        key={fname}
                        className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <Checkbox
                            checked={Boolean(reviewed[fname])}
                            ariaLabel={`Mark ${fname} reviewed`}
                            onChange={(next) => toggleReviewed(fname, next)}
                          />
                          <button
                            type="button"
                            onClick={() => onSelectFile(fname)}
                            className="cursor-pointer truncate font-mono text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                          >
                            {fname}
                          </button>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          {fFindings.length > 0 && (
                            <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]">
                              {fFindings.length} {fFindings.length === 1 ? "finding" : "findings"}
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={() => onSelectFile(fname)}
                            className="cursor-pointer text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                          >
                            Diff →
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

export function DiffViewerPanel({
  detail,
  live,
  loading,
  selectedFile,
  onSelectFile,
}: {
  detail: ReviewRunDetail;
  live: PrLiveState | null;
  loading: boolean;
  selectedFile: string | null;
  onSelectFile: (filename: string) => void;
}) {
  const [filter, setFilter] = useState("");
  const files = live?.files || [];

  const filteredFiles = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => f.filename.toLowerCase().includes(q));
  }, [files, filter]);

  const activeFile = useMemo(() => {
    if (selectedFile) {
      const hit = files.find((f) => f.filename === selectedFile);
      if (hit) return hit;
    }
    return filteredFiles[0] || files[0] || null;
  }, [files, filteredFiles, selectedFile]);

  const findingsByPath = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of detail.findings) {
      counts.set(item.path, (counts.get(item.path) ?? 0) + 1);
    }
    return counts;
  }, [detail.findings]);

  const fileFindings = useMemo(
    () => (activeFile ? detail.findings.filter((f) => f.path === activeFile.filename) : []),
    [activeFile, detail.findings]
  );

  const patchLines = useMemo(
    () => (activeFile?.patch ? activeFile.patch.split("\n") : []),
    [activeFile?.patch]
  );

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 py-12 text-[12.5px] text-[var(--ink-muted)]">
        <Loader2 className="h-4 w-4 animate-spin" />
        Fetching live PR diff from GitHub…
      </div>
    );
  }
  if (!live?.available || files.length === 0) {
    if (live?.error) {
      return (
        <ErrorBanner
          variant="card"
          title="Could not load live PR diff"
          message={live.error}
        />
      );
    }
    return (
      <EmptyState
        compact
        icon={<FileCode2 className="h-4 w-4" />}
        title="No file diffs available"
        description="GitHub did not return any changed file diffs for this pull request."
        className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]"
      />
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SearchInput
          size="sm"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter changed files…"
          wrapperClassName="w-full max-w-xs"
        />
        <span className="tabular text-[11.5px] text-[var(--ink-muted)]">
          Showing {filteredFiles.length} of {live?.changed_files_count ?? files.length} files
          {live?.files_truncated ? ` (first ${files.length} loaded)` : ""}
        </span>
      </div>

      <div className="flex max-h-40 flex-wrap gap-1.5 overflow-y-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2">
        {filteredFiles.map((f) => {
          const active = activeFile?.filename === f.filename;
          const count = findingsByPath.get(f.filename) ?? 0;
          return (
            <button
              key={f.filename}
              type="button"
              onClick={() => onSelectFile(f.filename)}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded px-2 py-1 font-mono text-[11.5px] transition-colors ${
                active
                  ? "bg-[var(--accent)] text-white"
                  : "bg-[var(--bg-surface)] text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)] hover:text-[var(--ink-primary)]"
              }`}
            >
              <FileCode2 className="h-3 w-3 shrink-0" />
              <span className="max-w-[240px] truncate">{f.filename}</span>
              <span className={active ? "text-white/80" : "text-emerald-700"}>+{f.additions}</span>
              <span className={active ? "text-white/80" : "text-[var(--p0)]"}>-{f.deletions}</span>
              {count > 0 && (
                <span
                  className={`rounded px-1 text-[10px] font-sans font-semibold ${
                    active ? "bg-white/20 text-white" : "bg-[var(--p1-soft)] text-[var(--p1)]"
                  }`}
                >
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {activeFile && (
        <div className="overflow-hidden rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
          <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2">
            <span className="font-mono text-[12px] font-medium text-[var(--ink-primary)]">
              {activeFile.filename}
            </span>
            <span className="font-mono text-[11px] text-[var(--ink-muted)]">
              {activeFile.status} · +{activeFile.additions} / -{activeFile.deletions}
            </span>
          </div>

          {fileFindings.length > 0 && (
            <div className="divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--p1-soft)]/35">
              {fileFindings.map((f) => {
                const url = safeGithubUrl(f.url);
                return (
                  <div key={f.id} className="px-3.5 py-2.5 text-[12px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} security={f.is_security} />
                        <span className="font-semibold text-[var(--ink-primary)]">{f.title}</span>
                        {f.start_line && (
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                            L{f.start_line}
                            {f.end_line && f.end_line > f.start_line ? `–L${f.end_line}` : ""}
                          </span>
                        )}
                      </div>
                      {url && (
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-[var(--accent-ink)] hover:underline"
                        >
                          GitHub <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                    <p className="mt-1 text-[12px] text-[var(--ink-secondary)]">{f.body}</p>
                  </div>
                );
              })}
            </div>
          )}

          {activeFile.patch ? (
            <>
              {activeFile.truncated && (
                <div className="border-b border-[var(--border-hairline)] bg-[var(--p1-soft)] px-3.5 py-1.5 text-[11.5px] text-[var(--p1)]">
                  Diff patch truncated to 16 KB for fast rendering — view the full file on GitHub.
                </div>
              )}
              <pre className="max-h-[420px] overflow-auto p-0 font-mono text-[11.5px] leading-[1.55]">
                {patchLines.map((line, i) => {
                  const cls = line.startsWith("@@")
                    ? "bg-sky-50 text-sky-800"
                    : line.startsWith("+")
                      ? "bg-emerald-50/90 text-emerald-950"
                      : line.startsWith("-")
                        ? "bg-rose-50/90 text-rose-950"
                        : "text-[var(--ink-secondary)]";
                  return (
                    <div key={i} className={`whitespace-pre px-3.5 ${cls}`}>
                      {line || " "}
                    </div>
                  );
                })}
              </pre>
            </>
          ) : (
            <EmptyState compact title="Binary file or empty diff patch" />
          )}
        </div>
      )}
    </div>
  );
}

interface ChatTurn {
  role: "user" | "assistant";
  content: string;
  cited_files?: string[];
}

const STARTER_QUESTIONS = [
  "What is the highest-risk change in this PR?",
  "Are there any auth, permission, or tenant isolation edge cases?",
  "How should I prioritize fixing the open findings?",
];

export function PrAgentChatPanel({
  runId,
  onSelectFile,
}: {
  runId: number;
  onSelectFile: (filename: string) => void;
}) {
  const [messages, setMessages] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chatCtrlRef = useRef<AbortController | null>(null);

  useEffect(() => {
    chatCtrlRef.current?.abort();
    chatCtrlRef.current = null;
    setMessages([]);
    setInput("");
    setError(null);
    setSending(false);
    return () => {
      chatCtrlRef.current?.abort();
      chatCtrlRef.current = null;
    };
  }, [runId]);

  const ask = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || sending) return;
    chatCtrlRef.current?.abort();
    const ctrl = new AbortController();
    chatCtrlRef.current = ctrl;
    setSending(true);
    setError(null);
    const historyPayload = messages.slice(-6).map((m) => ({ role: m.role, content: m.content }));
    setMessages((prev) => [...prev, { role: "user", content: q }]);
    setInput("");
    try {
      const res = await apiFetch<{
        answer: string;
        cited_files?: string[];
      }>(`/api/pulls/${runId}/chat`, {
        method: "POST",
        body: JSON.stringify({ question: q, history: historyPayload }),
        signal: ctrl.signal,
        timeoutMs: 90_000,
        skipCacheInvalidation: true,
      });
      if (ctrl.signal.aborted) return;
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: res.answer,
          cited_files: res.cited_files || [],
        },
      ]);
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted) return;
      setError(err instanceof Error ? err.message : "Could not reach PR chat assistant.");
    } finally {
      if (chatCtrlRef.current === ctrl) {
        chatCtrlRef.current = null;
      }
      if (!ctrl.signal.aborted) {
        setSending(false);
      }
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void ask(input);
  };

  return (
    <div className="flex flex-col space-y-3">
      <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 text-[12px] text-[var(--ink-secondary)]">
        <div className="flex items-center gap-1.5 font-medium text-[var(--ink-primary)]">
          <Sparkles className="h-3.5 w-3.5 text-[var(--accent)]" />
          Chat with PR
        </div>
        <p className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
          Ask grounded questions about this PR&apos;s diff, review findings, and CI failures.
        </p>
      </div>

      {messages.length === 0 && (
        <div className="flex flex-wrap gap-1.5">
          {STARTER_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={sending}
              onClick={() => void ask(q)}
              className="cursor-pointer rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1 text-[11.5px] text-[var(--ink-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--ink-primary)]"
            >
              {q}
            </button>
          ))}
        </div>
      )}

      <div className="max-h-[380px] space-y-2.5 overflow-y-auto">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`rounded-md border px-3.5 py-2.5 text-[12.5px] leading-relaxed ${
              m.role === "user"
                ? "ml-8 border-[var(--accent)]/30 bg-[var(--accent-soft)]/50 text-[var(--ink-primary)]"
                : "mr-4 border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--ink-primary)]"
            }`}
          >
            <div className="mb-1 flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-[0.03em] text-[var(--ink-muted)]">
              {m.role === "user" ? (
                "You"
              ) : (
                <>
                  <MessageSquare className="h-3 w-3 text-[var(--accent)]" />
                  Bisect Assistant
                </>
              )}
            </div>
            <div className="whitespace-pre-wrap">{m.content}</div>
            {m.cited_files && m.cited_files.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1">
                {m.cited_files.map((fname) => (
                  <button
                    key={fname}
                    type="button"
                    onClick={() => onSelectFile(fname)}
                    className="cursor-pointer rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--accent-ink)] hover:underline"
                  >
                    {fname}
                  </button>
                ))}
              </div>
            )}
          </div>
        ))}
        {sending && (
          <div className="flex items-center gap-2 px-2 py-1 text-[12px] text-[var(--ink-muted)]">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            Analyzing PR diff and findings…
          </div>
        )}
      </div>

      {error && (
        <ErrorBanner
          message={error}
          onDismiss={() => setError(null)}
          className="rounded-md border border-[#fecdca] !px-3 !py-2 !text-[12px]"
        />
      )}

      <form onSubmit={handleSubmit} className="flex items-center gap-2">
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask anything about this PR…"
          aria-label="Ask a question about this PR"
          className={`flex-1 ${inputCls}`}
        />
        <button type="submit" disabled={sending || !input.trim()} className={buttonPrimaryCls}>
          <Send className="h-3.5 w-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
