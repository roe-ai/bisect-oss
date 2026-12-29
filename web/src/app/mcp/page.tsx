"use client";

import {
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  ExternalLink,
  KeyRound,
  Plug,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { RoePageLoader } from "@/components/loading";
import {
  buttonDangerSmCls,
  buttonPrimaryCls,
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  inputLgCls,
  PageContainer,
  PageHeader,
  PageTabs,
  Pagination,
  SectionCard,
  SegmentedControl,
  Select,
  StatusPill,
  tableHeaderRowCls,
  tableRowHoverCls,
  TableSectionHeader,
} from "@/components/ui";
import { apiFetch, githubCommitUrl, githubPrUrl, shortRepo } from "@/lib/api";
import {
  formatLocalDate,
  formatLocalDateTimeFull,
  formatRelativeTime,
} from "@/lib/time";
import type { McpStatusResponse } from "@/lib/types";

type McpTab = "setup" | "tokens" | "prereviews";
type ClientId = "antigravity" | "claude-code" | "codex" | "cursor";
type TransportMode = "stdio" | "http";

const VALID_MCP_TABS: ReadonlySet<string> = new Set(["setup", "tokens", "prereviews"]);

const CLIENTS: Array<{ id: ClientId; label: string; configPath: string }> = [
  { id: "antigravity", label: "Antigravity", configPath: "~/.gemini/config/mcp_config.json" },
  { id: "claude-code", label: "Claude Code", configPath: "Claude Code user MCP config" },
  { id: "codex", label: "ChatGPT / Codex", configPath: "~/.codex/config.toml" },
  { id: "cursor", label: "Cursor", configPath: "~/.cursor/mcp.json" },
];

const TTL_OPTIONS = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days (recommended)" },
  { days: 180, label: "180 days" },
];

const SLASH_PROMPTS = [
  { key: "slash-prompt", command: "/mcp:bisect:bisect_local_review" },
  { key: "sec-prompt", command: "/mcp:bisect:bisect_fix_security" },
  { key: "tests-prompt", command: "/mcp:bisect:bisect_clean_tests" },
] as const;

interface MintedSetupCode {
  code: string;
  label: string;
  ttl_days: number;
  expires_at: string;
  prompt: string;
}

interface MintedToken {
  id: number;
  token: string;
  token_prefix: string;
  label: string;
  expires_at: string;
}

function formatRelative(iso: string | null): string {
  return formatRelativeTime(iso);
}

function formatShortDate(iso: string | null): string {
  return formatLocalDate(iso);
}

function buildManualSnippet(
  client: ClientId,
  mode: TransportMode,
  serverUrl: string,
  tokenValue: string
): string {
  const endpoint = `${serverUrl}/api/mcp`;
  if (client === "claude-code") {
    if (mode === "stdio") {
      return `claude mcp add --transport stdio --scope user -e BISECT_SERVER_URL=${serverUrl} bisect -- bisect mcp`;
    }
    return `claude mcp add --transport http --scope user --header "Authorization: Bearer ${tokenValue}" bisect ${endpoint}`;
  }
  if (client === "codex") {
    if (mode === "stdio") {
      return [
        "[mcp_servers.bisect]",
        'command = "bisect"',
        'args = ["mcp"]',
        "",
        "[mcp_servers.bisect.env]",
        `BISECT_SERVER_URL = "${serverUrl}"`,
        'PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"',
      ].join("\n");
    }
    return [
      "# Export in your shell profile (~/.zshrc or ~/.bashrc):",
      `export BISECT_TOKEN="${tokenValue}"`,
      "",
      `# Add to ~/.codex/config.toml (or run: codex mcp add bisect --url ${endpoint} --bearer-token-env-var BISECT_TOKEN):`,
      "[mcp_servers.bisect]",
      `url = "${endpoint}"`,
      'bearer_token_env_var = "BISECT_TOKEN"',
    ].join("\n");
  }
  if (mode === "stdio") {
    return JSON.stringify(
      {
        mcpServers: {
          bisect: {
            command: "bisect",
            args: ["mcp"],
            env: {
              BISECT_SERVER_URL: serverUrl,
              PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            },
          },
        },
      },
      null,
      2
    );
  }
  return JSON.stringify(
    {
      mcpServers: {
        bisect: {
          url: endpoint,
          headers: {
            Authorization: `Bearer ${tokenValue}`,
          },
        },
      },
    },
    null,
    2
  );
}

function buildStdioSetupPrompt(
  client: ClientId,
  serverUrl: string,
  code: string,
  ttlDays: number
): string {
  const meta = CLIENTS.find((c) => c.id === client) ?? CLIENTS[0];
  const configInstruction =
    client === "claude-code"
      ? `Register it with: claude mcp add --transport stdio --scope user -e BISECT_SERVER_URL=${serverUrl} bisect -- <BISECT_BIN> mcp`
      : client === "codex"
        ? `Add (without removing existing entries) these TOML sections to ~/.codex/config.toml:\n   [mcp_servers.bisect]\n   command = "<BISECT_BIN>"\n   args = ["mcp"]\n\n   [mcp_servers.bisect.env]\n   BISECT_SERVER_URL = "${serverUrl}"\n   PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"`
        : `Add (without removing existing entries) a "bisect" server to ${meta.configPath} pointing "command" to "<BISECT_BIN>", "args" to ["mcp"], and "env" to {"BISECT_SERVER_URL": "${serverUrl}", "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}.`;

  return [
    `Set up the Bisect MCP server for ${meta.label} on my machine:`,
    `1. Locate the \`bisect\` CLI binary (e.g. via \`which bisect\` or your local Bisect install's \`api/.venv/bin/bisect\`, installing dependencies with \`uv sync\` if needed). Note the absolute path as <BISECT_BIN>.`,
    `2. Exchange this single-use setup code (writes a ${ttlDays}-day personal token straight to ~/.config/bisect/credentials.json with 0600 permissions; do NOT print the contents of credentials.json):`,
    `   \`<BISECT_BIN> mcp-login --server ${serverUrl} --code ${code}\``,
    `3. ${configInstruction}`,
    `4. Verify the connection right away by sending an MCP \`whoami\` tool call over stdio to \`<BISECT_BIN> mcp\` (with \`BISECT_SERVER_URL=${serverUrl}\`) so ${serverUrl}/mcp flips to Connected, then let me know to reload MCP servers if needed.`,
  ].join("\n");
}

function buildHttpSetupPrompt(client: ClientId, serverUrl: string, token: string): string {
  const meta = CLIENTS.find((c) => c.id === client) ?? CLIENTS[0];
  const snippet = buildManualSnippet(client, "http", serverUrl, token);
  const instruction =
    client === "claude-code"
      ? `Run this command to register the remote Bisect MCP server in Claude Code:`
      : client === "codex"
        ? `Set \`BISECT_TOKEN\` in my shell profile and add (without overwriting existing entries) the \`[mcp_servers.bisect]\` block below to ~/.codex/config.toml:`
        : `Add (without overwriting existing servers) this "bisect" MCP server entry to ${meta.configPath}:`;
  return `${instruction}\n\n\`\`\`\n${snippet}\n\`\`\`\n\nThen call the \`whoami\` tool on the \`bisect\` MCP server (after I reload MCP servers if needed) to verify connection.`;
}

async function copyText(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}

export default function McpSetupPage() {
  const [activeTab, setActiveTab] = useState<McpTab>("setup");
  const [status, setStatus] = useState<McpStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tokensPage, setTokensPage] = useState(1);
  const [tokensPageSize, setTokensPageSize] = useState(25);
  const [prereviewsPage, setPrereviewsPage] = useState(1);
  const [prereviewsPageSize, setPrereviewsPageSize] = useState(10);

  const [client, setClient] = useState<ClientId>("antigravity");
  const [mode, setMode] = useState<TransportMode>("stdio");
  const [ttlDays, setTtlDays] = useState(90);
  const [tokenLabel, setTokenLabel] = useState("");

  const [mintingCode, setMintingCode] = useState(false);
  const [mintedCode, setMintedCode] = useState<MintedSetupCode | null>(null);
  const [mintingToken, setMintingToken] = useState(false);
  const [mintedToken, setMintedToken] = useState<MintedToken | null>(null);
  const [revokingId, setRevokingId] = useState<number | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "success" | "error"; text: string } | null>(
    null
  );
  const [waitingForConnect, setWaitingForConnect] = useState(false);
  const baselineSeenRef = useRef<string | null>(null);
  const pollStartedRef = useRef<number>(0);

  const selectTab = useCallback((next: McpTab) => {
    setActiveTab(next);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (next === "setup") {
        url.searchParams.delete("tab");
      } else {
        url.searchParams.set("tab", next);
      }
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  }, []);

  useEffect(() => {
    const param = new URLSearchParams(window.location.search).get("tab");
    if (param && VALID_MCP_TABS.has(param)) {
      setActiveTab(param as McpTab);
    }
  }, []);

  const serverUrl = useMemo(() => {
    const raw =
      status?.server_url ||
      (typeof window !== "undefined" ? window.location.origin : "");
    return raw.replace(/\/+$/, "");
  }, [status?.server_url]);

  const statusReqIdRef = useRef(0);
  const loadStatus = useCallback(
    async (opts?: { mode?: "initial" | "refresh" | "background"; signal?: AbortSignal }) => {
      const reqId = ++statusReqIdRef.current;
      const fetchMode = opts?.mode ?? "refresh";
      if (fetchMode === "refresh") {
        setRefreshing(true);
        setFeedback((prev) => (prev?.kind === "error" ? null : prev));
      } else if (fetchMode === "initial") {
        setLoading(true);
      }
      if (fetchMode !== "background") {
        setLoadError(null);
      }
      try {
        const sp = new URLSearchParams({
          tokens_limit: String(tokensPageSize),
          tokens_offset: String(Math.max(0, tokensPage - 1) * tokensPageSize),
          prereviews_limit: String(prereviewsPageSize),
          prereviews_offset: String(Math.max(0, prereviewsPage - 1) * prereviewsPageSize),
        });
        const data = await apiFetch<McpStatusResponse>(`/api/mcp/status?${sp.toString()}`, {
          signal: opts?.signal,
          timeoutMs: fetchMode === "background" ? 10_000 : 20_000,
        });
        if (opts?.signal?.aborted || reqId !== statusReqIdRef.current) return null;
        setStatus(data);
        setLoadError(null);
        return data;
      } catch (err) {
        if (opts?.signal?.aborted || reqId !== statusReqIdRef.current) return null;
        const msg =
          err instanceof Error ? err.message : "Could not load MCP connection status.";
        if (fetchMode !== "background") {
          setLoadError(msg);
        }
        return null;
      } finally {
        if (!opts?.signal?.aborted && reqId === statusReqIdRef.current) {
          setLoading(false);
          if (fetchMode === "refresh") setRefreshing(false);
        }
      }
    },
    [tokensPage, tokensPageSize, prereviewsPage, prereviewsPageSize]
  );

  const hasLoadedStatusRef = useRef(false);
  useEffect(() => {
    const ctrl = new AbortController();
    const mode = hasLoadedStatusRef.current ? "refresh" : "initial";
    hasLoadedStatusRef.current = true;
    void loadStatus({ mode, signal: ctrl.signal });
    return () => ctrl.abort();
  }, [loadStatus]);

  useEffect(() => {
    if (!waitingForConnect) return;
    let cancelled = false;
    let activeCtrl: AbortController | null = null;
    let timer: number | null = null;

    const tick = async () => {
      if (cancelled) return;
      if (Date.now() - pollStartedRef.current > 180_000) {
        setWaitingForConnect(false);
        return;
      }
      if (document.visibilityState === "visible") {
        const ctrl = new AbortController();
        activeCtrl = ctrl;
        try {
          const fresh = await loadStatus({ mode: "background", signal: ctrl.signal });
          if (!cancelled && fresh?.last_seen_at && fresh.last_seen_at !== baselineSeenRef.current) {
            setWaitingForConnect(false);
            setFeedback({
              kind: "success",
              text: "Connection verified — Bisect MCP is live",
            });
            return;
          }
        } finally {
          if (activeCtrl === ctrl) activeCtrl = null;
        }
      }
      if (!cancelled) {
        timer = window.setTimeout(() => void tick(), 6_000);
      }
    };

    timer = window.setTimeout(() => void tick(), 5_000);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      activeCtrl?.abort();
    };
  }, [waitingForConnect, loadStatus]);

  const flashCopied = (key: string) => {
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 2200);
  };

  const startConnectionWatch = () => {
    baselineSeenRef.current = status?.last_seen_at ?? null;
    pollStartedRef.current = Date.now();
    setWaitingForConnect(true);
  };

  const handleCopyStdioPrompt = async () => {
    setMintingCode(true);
    setFeedback(null);
    try {
      const clientLabel = CLIENTS.find((c) => c.id === client)?.label ?? client;
      const res = await apiFetch<{
        auth_required?: boolean;
        code: string | null;
        label?: string;
        ttl_days?: number;
        expires_at?: string;
      }>("/api/auth/mcp-codes", {
        method: "POST",
        body: JSON.stringify({
          label: `${clientLabel} (stdio)`,
          ttl_days: ttlDays,
        }),
      });
      if (!res.code) {
        setFeedback({
          kind: "error",
          text: "Authentication is disabled on this server — no setup code required",
        });
        return;
      }
      const effectiveDays = res.ttl_days || ttlDays;
      const prompt = buildStdioSetupPrompt(
        client,
        serverUrl,
        res.code,
        effectiveDays
      );
      setMintedCode({
        code: res.code,
        label: res.label || `${clientLabel} (stdio)`,
        ttl_days: effectiveDays,
        expires_at: res.expires_at || "",
        prompt,
      });
      const ok = await copyText(prompt);
      if (ok) {
        flashCopied("stdio-prompt");
        setFeedback({
          kind: "success",
          text: `Setup prompt copied for ${clientLabel} (valid 10 min)`,
        });
      } else {
        setFeedback({
          kind: "success",
          text: "Setup prompt ready below — copy manually",
        });
      }
      startConnectionWatch();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Failed to generate setup code.",
      });
    } finally {
      setMintingCode(false);
    }
  };

  const handleGenerateToken = async () => {
    setMintingToken(true);
    setFeedback(null);
    try {
      const clientLabel = CLIENTS.find((c) => c.id === client)?.label ?? client;
      const label = tokenLabel.trim() || `${clientLabel} (remote HTTP)`;
      const res = await apiFetch<{
        auth_required?: boolean;
        id?: number;
        token: string | null;
        token_prefix?: string;
        label?: string;
        expires_at?: string;
      }>("/api/auth/token", {
        method: "POST",
        body: JSON.stringify({ label, ttl_days: ttlDays }),
      });
      if (!res.token || !res.id) {
        setFeedback({
          kind: "error",
          text: "Authentication is disabled on this server — no token required",
        });
        return;
      }
      setMintedToken({
        id: res.id,
        token: res.token,
        token_prefix: res.token_prefix || res.token.slice(0, 13),
        label: res.label || label,
        expires_at: res.expires_at || "",
      });
      setTokenLabel("");
      setFeedback({
        kind: "success",
        text: "Personal MCP token created — copy snippet now",
      });
      startConnectionWatch();
      await loadStatus({ mode: "background" });
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Failed to create MCP token.",
      });
    } finally {
      setMintingToken(false);
    }
  };

  const handleRevoke = async (id: number) => {
    setRevokingId(id);
    setFeedback(null);
    try {
      await apiFetch(`/api/mcp/tokens/${id}`, { method: "DELETE" });
      if (mintedToken?.id === id) setMintedToken(null);
      await loadStatus({ mode: "background" });
      setFeedback({ kind: "success", text: "Token revoked" });
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Failed to revoke token.",
      });
    } finally {
      setRevokingId(null);
    }
  };

  const activeClientMeta = CLIENTS.find((c) => c.id === client) ?? CLIENTS[0];
  const displayToken = mintedToken?.token || "<YOUR_BISECT_MCP_TOKEN>";
  const manualSnippet = useMemo(
    () => buildManualSnippet(client, mode, serverUrl, displayToken),
    [client, mode, serverUrl, displayToken]
  );

  const activeTokenCount = useMemo(() => {
    if (!status) return 0;
    if (typeof status.active_token_count === "number") return status.active_token_count;
    return status.tokens.filter((t) => t.active).length;
  }, [status]);
  const tokensTotal = status?.tokens_total ?? status?.tokens.length ?? 0;

  const mcpTabs = useMemo(
    () => [
      {
        value: "setup" as const,
        label: "Setup",
        icon: Plug,
        highlightDot: status?.connected
          ? ("positive" as const)
          : waitingForConnect
            ? ("accent" as const)
            : undefined,
      },
      {
        value: "tokens" as const,
        label: "Tokens",
        icon: KeyRound,
        count: status ? activeTokenCount : undefined,
      },
      {
        value: "prereviews" as const,
        label: "Pre-reviews",
        icon: CheckCircle2,
        count: status ? status.prereview_count : undefined,
      },
    ],
    [status, waitingForConnect, activeTokenCount]
  );

  const openHttpTokenGenerator = () => {
    setMode("http");
    selectTab("setup");
  };

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Connect MCP"
        subtitle={
          <>
            Run Bisect&apos;s 4-step code review locally in your IDE, search your knowledge base,
            and inspect PR stats — tied directly to{" "}
            {status?.org ? (
              <>
                your <code className="font-mono text-[12px]">{status.org}</code> GitHub org
                membership
              </>
            ) : (
              "your GitHub organization membership"
            )}
          </>
        }
        actions={
          <>
            {feedback && <StatusPill kind={feedback.kind}>{feedback.text}</StatusPill>}
            <button
              type="button"
              onClick={() => void loadStatus({ mode: "refresh" })}
              disabled={refreshing}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh status
            </button>
          </>
        }
        tabs={
          <PageTabs
            ariaLabel="Connect MCP sections"
            value={activeTab}
            tabs={mcpTabs}
            onChange={selectTab}
          />
        }
      />

      {loading && !status ? (
        <RoePageLoader label="Loading MCP connection status" />
      ) : !status ? (
        <PageContainer size="md">
          <ErrorBanner
            variant="card"
            title="MCP connection status is unavailable"
            message={loadError || "Could not load MCP connection status from the server."}
            onRetry={() => void loadStatus({ mode: "initial" })}
          />
        </PageContainer>
      ) : (
        <>
          {loadError && (
            <ErrorBanner
              variant="banner"
              message={loadError}
              onRetry={() => void loadStatus({ mode: "refresh" })}
              onDismiss={() => setLoadError(null)}
            />
          )}

          {activeTab === "setup" && (
            <PageContainer size="md">
              {/* Card 1: Connection status */}
              <SectionCard
                title="Connection status"
                badge={
                  <>
                    {status.connected ? (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 ring-1 ring-emerald-200">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        Connected
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--bg-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]">
                        <span className="h-1.5 w-1.5 rounded-full bg-[var(--border-hover)]" />
                        Not connected yet
                      </span>
                    )}
                    {waitingForConnect && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-[#eef4ff] px-2.5 py-0.5 text-[11px] font-medium text-[#3538cd] ring-1 ring-[#c7d7fe]">
                        <RefreshCw className="h-2.5 w-2.5 animate-spin" />
                        Waiting for first call…
                      </span>
                    )}
                  </>
                }
                description={
                  status.connected
                    ? "Your coding agent is connected to Bisect MCP. Status updates automatically on every tool call."
                    : "Copy the setup prompt below and paste it into your coding agent. Status updates automatically once it connects."
                }
                actions={
                  <span className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--ink-muted)]">
                    <ShieldCheck className="h-3.5 w-3.5 text-[var(--ink-secondary)]" />
                    GitHub org membership re-checked every 6h
                  </span>
                }
              >
                <div className="grid gap-4 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3 text-[12.5px] sm:grid-cols-3">
                  <div>
                    <div className="text-[11px] font-medium text-[var(--ink-muted)]">Account</div>
                    <div className="mt-0.5 font-mono text-[12px] font-medium text-[var(--ink-primary)]">
                      {status.user?.login ? `@${status.user.login}` : "Signed in"}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
                      {status.org ? `Org: ${status.org}` : "GitHub organization"}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-medium text-[var(--ink-muted)]">
                      Last seen &amp; transport
                    </div>
                    <div
                      className="mt-0.5 font-medium text-[var(--ink-primary)]"
                      title={formatLocalDateTimeFull(status.last_seen_at)}
                    >
                      {status.last_seen_at
                        ? `${formatRelative(status.last_seen_at)}${status.last_transport ? ` · ${status.last_transport}` : ""}`
                        : "No calls yet"}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
                      {status.last_tool ? (
                        <code className="font-mono text-[11px]">{status.last_tool}</code>
                      ) : (
                        "Run whoami to verify"
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-medium text-[var(--ink-muted)]">
                      Pre-reviews submitted
                    </div>
                    <div className="tabular mt-0.5 font-medium text-[var(--ink-primary)]">
                      {status.prereview_count.toLocaleString("en-US")}{" "}
                      {status.prereview_count === 1 ? "receipt" : "receipts"}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
                      <span className="tabular">
                        {activeTokenCount} active {activeTokenCount === 1 ? "token" : "tokens"}
                      </span>
                      {" · "}
                      <button
                        type="button"
                        onClick={() => selectTab("tokens")}
                        className="cursor-pointer font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        Manage
                      </button>
                    </div>
                  </div>
                </div>
              </SectionCard>

              {/* Card 2: IDE & agent setup */}
              <SectionCard
                title="IDE & agent setup"
                description="Pick your client, token lifetime, and transport mode to generate a one-click handoff prompt or manual MCP config snippet."
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <SegmentedControl
                    ariaLabel="Select MCP client"
                    value={client}
                    options={CLIENTS.map((c) => ({ value: c.id, label: c.label }))}
                    onChange={(next) => {
                      setClient(next);
                      setMintedCode(null);
                    }}
                  />

                  <div className="flex flex-wrap items-center gap-2.5">
                    <Select
                      aria-label="Token lifetime"
                      value={String(ttlDays)}
                      onChange={(e) => {
                        setTtlDays(Number(e.target.value));
                        setMintedCode(null);
                      }}
                    >
                      {TTL_OPTIONS.map((opt) => (
                        <option key={opt.days} value={opt.days}>
                          Expires in {opt.label}
                        </option>
                      ))}
                    </Select>
                    <SegmentedControl
                      ariaLabel="Select MCP transport"
                      value={mode}
                      options={[
                        { value: "stdio", label: "Local stdio (recommended)" },
                        { value: "http", label: "Remote HTTP" },
                      ]}
                      onChange={setMode}
                    />
                  </div>
                </div>

                {mode === "stdio" ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
                      <div className="max-w-xl">
                        <div className="inline-flex items-center gap-1.5 text-[13.5px] font-semibold text-[var(--ink-primary)]">
                          <Sparkles className="h-4 w-4 text-[var(--accent)]" />
                          One-click setup for {activeClientMeta.label}
                        </div>
                        <p className="mt-1 text-[12.5px] text-[var(--ink-secondary)]">
                          Generates a <strong>single-use 10-minute handoff code</strong> tied to
                          your GitHub login — no reusable token lands in chat history. Your agent
                          swaps it once for a <strong>{ttlDays}-day token</strong> saved at{" "}
                          <code className="font-mono text-[11.5px]">
                            ~/.config/bisect/credentials.json
                          </code>{" "}
                          (no re-auth needed afterward; if{" "}
                          <code className="font-mono text-[11.5px]">gh</code> is signed in, it also
                          refreshes silently).
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleCopyStdioPrompt()}
                        disabled={mintingCode}
                        className={`${buttonPrimaryLgCls} shrink-0`}
                      >
                        {copiedKey === "stdio-prompt" ? (
                          <>
                            <Check className="h-4 w-4" />
                            Copied setup prompt
                          </>
                        ) : (
                          <>
                            <Copy className="h-4 w-4" />
                            {mintingCode ? "Preparing…" : "Copy setup prompt"}
                          </>
                        )}
                      </button>
                    </div>

                    {mintedCode && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-[11.5px] text-[var(--ink-muted)]">
                          <span>
                            Generated prompt for <strong>{mintedCode.label}</strong> (code
                            single-use, valid 10 min)
                          </span>
                          <button
                            type="button"
                            onClick={async () => {
                              if (await copyText(mintedCode.prompt)) flashCopied("stdio-raw");
                            }}
                            className="inline-flex cursor-pointer items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
                          >
                            {copiedKey === "stdio-raw" ? "Copied" : "Copy again"}
                          </button>
                        </div>
                        <pre className="overflow-x-auto whitespace-pre-wrap rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--ink-primary)]">
                          {mintedCode.prompt}
                        </pre>
                      </div>
                    )}

                    <p className="text-[12px] text-[var(--ink-muted)]">
                      Why local stdio? It reads your branch diff, scoped{" "}
                      <code className="font-mono">AGENTS.md</code>/
                      <code className="font-mono">CLAUDE.md</code> rules, and deterministic
                      pre-checks (plus Semgrep when installed) straight from disk. You can also sign
                      in directly anytime with <code className="font-mono">bisect mcp-login</code>{" "}
                      if <code className="font-mono">gh auth status</code> has{" "}
                      <code className="font-mono">read:org</code>.
                    </p>
                  </>
                ) : (
                  <div className="space-y-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
                    <div className="text-[13.5px] font-semibold text-[var(--ink-primary)]">
                      Remote Streamable HTTP ({serverUrl}/api/mcp)
                    </div>
                    <p className="text-[12.5px] text-[var(--ink-secondary)]">
                      Zero local repo install needed. Best for quick KB lookups and PR stats — for
                      local pre-reviews, your agent passes{" "}
                      <code className="font-mono text-[11.5px]">repo</code> and{" "}
                      <code className="font-mono text-[11.5px]">changed_files</code> explicitly
                      instead of scanning disk automatically.
                    </p>
                    {client === "codex" && (
                      <p className="text-[11.5px] text-[var(--ink-muted)]">
                        Applies to OpenAI Codex (CLI, IDE extension, and desktop app). Cloud
                        connectors on <code className="font-mono">chatgpt.com</code> require OAuth
                        2.1 discovery and do not accept static bearer tokens yet.
                      </p>
                    )}
                    <div className="flex flex-wrap items-center gap-2.5">
                      <input
                        type="text"
                        value={tokenLabel}
                        onChange={(e) => setTokenLabel(e.target.value)}
                        placeholder={`Label (e.g. ${activeClientMeta.label} laptop)`}
                        maxLength={128}
                        className={`min-w-[220px] flex-1 ${inputLgCls}`}
                      />
                      <button
                        type="button"
                        onClick={() => void handleGenerateToken()}
                        disabled={mintingToken}
                        className={buttonPrimaryLgCls}
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        {mintingToken ? "Creating…" : `Generate ${ttlDays}-day token`}
                      </button>
                    </div>
                    {mintedToken && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-[12px] text-emerald-900">
                        <span>
                          Created <strong>{mintedToken.label}</strong> (
                          <code className="font-mono">{mintedToken.token_prefix}…</code>) — injected
                          into the snippet below for this session only.
                        </span>
                        <div className="flex flex-wrap items-center gap-3">
                          <button
                            type="button"
                            onClick={async () => {
                              if (await copyText(mintedToken.token)) {
                                flashCopied("http-raw-token");
                                setFeedback({ kind: "success", text: "Raw bearer token copied" });
                              }
                            }}
                            className="inline-flex cursor-pointer items-center gap-1 font-medium text-emerald-900 underline"
                          >
                            {copiedKey === "http-raw-token" ? "Copied token" : "Copy token"}
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              const prompt = buildHttpSetupPrompt(
                                client,
                                serverUrl,
                                mintedToken.token
                              );
                              if (await copyText(prompt)) {
                                flashCopied("http-prompt");
                                setFeedback({
                                  kind: "success",
                                  text: "Copied remote setup prompt (includes bearer token)",
                                });
                              }
                            }}
                            className="inline-flex cursor-pointer items-center gap-1 font-medium text-emerald-900 underline"
                          >
                            {copiedKey === "http-prompt"
                              ? "Copied prompt"
                              : "Copy setup prompt (includes token)"}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11.5px] text-[var(--ink-muted)]">
                    <span>
                      Manual config for <strong>{activeClientMeta.configPath}</strong>
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyText(manualSnippet)) flashCopied("manual-snippet");
                      }}
                      className="inline-flex cursor-pointer items-center gap-1 font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]"
                    >
                      {copiedKey === "manual-snippet" ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-700" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> Copy snippet
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--ink-primary)]">
                    {manualSnippet}
                  </pre>
                </div>
              </SectionCard>

              {/* Card 3: 4-step local pre-review */}
              <SectionCard
                title="4-step local pre-review"
                description={
                  <>
                    Before pushing a branch, run a slash prompt in your IDE. Complete clean 5/5
                    receipts covering all changed non-test files step GitHub Bisect down one effort
                    tier (keeping a <code className="font-mono text-[11.5px]">medium</code> floor on
                    auth, billing, migrations, and queue paths).
                  </>
                }
              >
                <div className="flex flex-wrap items-center gap-2">
                  {SLASH_PROMPTS.map((item) => (
                    <button
                      key={item.key}
                      type="button"
                      onClick={async () => {
                        if (await copyText(item.command)) flashCopied(item.key);
                      }}
                      className={`${buttonSecondaryCls} font-mono text-[var(--ink-primary)]`}
                    >
                      {copiedKey === item.key ? (
                        <Check className="h-3.5 w-3.5 text-emerald-700" />
                      ) : (
                        <Copy className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                      )}
                      {item.command}
                    </button>
                  ))}
                </div>

                <details className="group border-t border-[var(--border-hairline)] pt-3">
                  <summary className="inline-flex cursor-pointer list-none items-center gap-1.5 text-[12.5px] font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]">
                    <ChevronDown className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
                    Available tools ({status.tools.length})
                  </summary>
                  <div className="mt-3 grid gap-2 sm:grid-cols-2">
                    {status.tools.map((t) => (
                      <div
                        key={t.name}
                        className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <code className="font-mono text-[12px] font-medium text-[var(--ink-primary)]">
                            {t.name}
                          </code>
                          {t.read_only && (
                            <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--ink-muted)]">
                              read-only
                            </span>
                          )}
                        </div>
                        <p className="mt-0.5 text-[11.5px] leading-snug text-[var(--ink-secondary)]">
                          {t.description}
                        </p>
                      </div>
                    ))}
                  </div>
                </details>
              </SectionCard>
            </PageContainer>
          )}

          {activeTab === "tokens" && (
            <div>
              <TableSectionHeader
                title="Personal MCP tokens"
                count={activeTokenCount}
                description="Active and historical personal tokens issued for your local stdio or remote HTTP MCP clients."
                actions={
                  <button
                    type="button"
                    onClick={openHttpTokenGenerator}
                    className={buttonPrimaryCls}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    Generate HTTP token
                  </button>
                }
              />

              {mintedToken && (
                <div
                  role="status"
                  className="flex flex-wrap items-center justify-between gap-3 border-b border-emerald-200 bg-emerald-50 px-6 py-2.5 text-[12.5px] text-emerald-900"
                >
                  <span>
                    New token <strong>{mintedToken.label}</strong> (
                    <code className="font-mono text-[11.5px]">{mintedToken.token_prefix}…</code>)
                    is ready for this session — copy it now; the raw value is not shown again.
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyText(mintedToken.token)) {
                          flashCopied("tokens-raw-token");
                          setFeedback({ kind: "success", text: "Raw bearer token copied" });
                        }
                      }}
                      className={buttonSecondaryCls}
                    >
                      {copiedKey === "tokens-raw-token" ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                          Copied token
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy token
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={openHttpTokenGenerator}
                      className={buttonSecondaryCls}
                    >
                      View config snippet
                    </button>
                    <button
                      type="button"
                      onClick={() => setMintedToken(null)}
                      aria-label="Dismiss new token banner"
                      className="cursor-pointer rounded p-1 text-emerald-800 transition-colors hover:bg-emerald-100"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}

              {status.tokens.length === 0 ? (
                <div className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
                  <EmptyState
                    icon={<KeyRound className="h-4 w-4" />}
                    title="No personal MCP tokens issued yet"
                    description="Run one-click setup for your IDE or generate a remote HTTP token to connect your first client."
                    action={
                      <button
                        type="button"
                        onClick={() => selectTab("setup")}
                        className={buttonPrimaryCls}
                      >
                        Open IDE setup
                      </button>
                    }
                  />
                </div>
              ) : (
                <div className="overflow-x-auto bg-[var(--bg-surface)]">
                  <table className="w-full border-collapse text-left text-[13px]">
                    <thead>
                      <tr className={tableHeaderRowCls}>
                        <th className="py-2.5 pl-6 pr-3">Label</th>
                        <th className="px-3 py-2.5">Prefix</th>
                        <th className="px-3 py-2.5">Status</th>
                        <th className="px-3 py-2.5">Last activity</th>
                        <th className="px-3 py-2.5">Expires</th>
                        <th className="py-2.5 pl-3 pr-6 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {status.tokens.map((tok) => (
                        <tr key={tok.id} className={tableRowHoverCls}>
                          <td className="py-3 pl-6 pr-3 font-medium text-[var(--ink-primary)]">
                            {tok.label}
                          </td>
                          <td className="px-3 py-3 font-mono text-[12px] text-[var(--ink-muted)]">
                            {tok.token_prefix}…
                          </td>
                          <td className="px-3 py-3">
                            {tok.active ? (
                              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700 ring-1 ring-emerald-200">
                                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                                Active
                              </span>
                            ) : tok.revoked_at ? (
                              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-muted)] ring-1 ring-[var(--border-hairline)]">
                                <span className="h-1.5 w-1.5 rounded-full bg-[var(--border-hover)]" />
                                Revoked
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--p1-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--p1)] ring-1 ring-[#fedf89]">
                                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                                Expired
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-3 text-[12.5px] text-[var(--ink-secondary)]">
                            {tok.last_seen_at ? (
                              <>
                                <span title={formatLocalDateTimeFull(tok.last_seen_at)}>
                                  {formatRelative(tok.last_seen_at)}
                                </span>
                                {tok.last_transport ? ` · ${tok.last_transport}` : ""}
                                {tok.last_tool ? (
                                  <span className="ml-1 font-mono text-[11.5px] text-[var(--ink-muted)]">
                                    ({tok.last_tool})
                                  </span>
                                ) : null}
                              </>
                            ) : (
                              <span className="text-[var(--ink-muted)]">Never used</span>
                            )}
                          </td>
                          <td className="tabular px-3 py-3 text-[12.5px] text-[var(--ink-muted)]">
                            <span title={formatLocalDateTimeFull(tok.expires_at)}>
                              {formatShortDate(tok.expires_at)}
                            </span>
                          </td>
                          <td className="py-3 pl-3 pr-6 text-right">
                            {tok.active ? (
                              <button
                                type="button"
                                onClick={() => void handleRevoke(tok.id)}
                                disabled={revokingId === tok.id}
                                className={buttonDangerSmCls}
                              >
                                <Trash2 className="h-3 w-3" />
                                {revokingId === tok.id ? "Revoking…" : "Revoke"}
                              </button>
                            ) : (
                              <span className="text-[12px] text-[var(--ink-muted)]">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {tokensTotal > 0 && (
                <Pagination
                  page={tokensPage}
                  pageSize={tokensPageSize}
                  total={tokensTotal}
                  pageSizeOptions={[10, 25, 50]}
                  disabled={refreshing}
                  onPageChange={setTokensPage}
                  onPageSizeChange={(nextSize) => {
                    setTokensPageSize(nextSize);
                    setTokensPage(1);
                  }}
                />
              )}
            </div>
          )}

          {activeTab === "prereviews" && (
            <div>
              <TableSectionHeader
                title="Recent local pre-reviews"
                count={status.prereview_count}
                description="4-step pre-review receipts submitted via submit_local_prereview. Clean 5/5 receipts covering all changed non-test files qualify for GitHub review step-down."
                actions={
                  <button
                    type="button"
                    onClick={() => selectTab("setup")}
                    className={buttonSecondaryCls}
                  >
                    View slash prompts
                  </button>
                }
              />

              {status.recent_prereviews.length === 0 ? (
                <div className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
                  <EmptyState
                    icon={<CheckCircle2 className="h-4 w-4" />}
                    title="No local pre-reviews submitted yet"
                    description={
                      <>
                        Receipts appear here after running{" "}
                        <code className="font-mono text-[11.5px]">submit_local_prereview</code>{" "}
                        from your coding agent.
                      </>
                    }
                    action={
                      <button
                        type="button"
                        onClick={() => selectTab("setup")}
                        className={buttonSecondaryCls}
                      >
                        Open IDE setup
                      </button>
                    }
                  />
                </div>
              ) : (
                <div className="overflow-x-auto bg-[var(--bg-surface)]">
                  <table className="w-full border-collapse text-left text-[13px]">
                    <thead>
                      <tr className={tableHeaderRowCls}>
                        <th className="py-2.5 pl-6 pr-3">Repo / PR</th>
                        <th className="px-3 py-2.5">Commit</th>
                        <th className="px-3 py-2.5">Score</th>
                        <th className="px-3 py-2.5">Lenses</th>
                        <th className="px-3 py-2.5">Step-down</th>
                        <th className="py-2.5 pl-3 pr-6 text-right">Submitted</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {status.recent_prereviews.map((rec) => (
                        <tr key={rec.id} className={tableRowHoverCls}>
                          <td className="py-3 pl-6 pr-3 font-medium text-[var(--ink-primary)]">
                            {rec.pr_number ? (
                              <a
                                href={githubPrUrl(rec.repository, rec.pr_number)}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 hover:text-[var(--accent-ink)] hover:underline"
                              >
                                <span className="font-mono text-[12.5px]">
                                  {shortRepo(rec.repository)}
                                </span>{" "}
                                #{rec.pr_number}
                                <ExternalLink className="h-3 w-3 text-[var(--ink-muted)]" />
                              </a>
                            ) : (
                              <span className="font-mono text-[12.5px]">
                                {shortRepo(rec.repository)}
                              </span>
                            )}
                            {rec.branch && (
                              <span className="ml-2 font-mono text-[11.5px] font-normal text-[var(--ink-muted)]">
                                {rec.branch}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-3 font-mono text-[12px] text-[var(--ink-muted)]">
                            <a
                              href={githubCommitUrl(rec.repository, rec.head_sha)}
                              target="_blank"
                              rel="noreferrer"
                              className="hover:text-[var(--accent-ink)] hover:underline"
                            >
                              {rec.head_sha.slice(0, 7)}
                            </a>
                          </td>
                          <td className="tabular px-3 py-3 font-medium text-[var(--ink-primary)]">
                            {rec.local_confidence_score}/5
                          </td>
                          <td className="px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                            {rec.lenses_completed.join("·") || "—"}
                          </td>
                          <td className="px-3 py-3">
                            {rec.qualifies_for_light_review ? (
                              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700 ring-1 ring-emerald-200">
                                <CheckCircle2 className="h-3 w-3" /> Eligible
                              </span>
                            ) : (
                              <span
                                title={rec.stepdown_blockers.join(", ")}
                                className="inline-flex items-center rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]"
                              >
                                No step-down
                              </span>
                            )}
                          </td>
                          <td className="tabular py-3 pl-3 pr-6 text-right text-[12.5px] text-[var(--ink-muted)]">
                            <span title={formatLocalDateTimeFull(rec.created_at)}>
                              {formatRelative(rec.created_at)}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {status.prereview_count > 0 && (
                <Pagination
                  page={prereviewsPage}
                  pageSize={prereviewsPageSize}
                  total={status.prereview_count}
                  pageSizeOptions={[10, 25, 50]}
                  disabled={refreshing}
                  onPageChange={setPrereviewsPage}
                  onPageSizeChange={(nextSize) => {
                    setPrereviewsPageSize(nextSize);
                    setPrereviewsPage(1);
                  }}
                />
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
