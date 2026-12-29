"use client";

import {
  ArrowUpRight,
  FileCode2,
  FolderGit2,
  Pencil,
  Plus,
  Scale,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton } from "@/components/loading";
import {
  buttonDangerSmCls,
  buttonIconCls,
  buttonIconSmCls,
  buttonPrimaryCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  Checkbox,
  EmptyState,
  ErrorBanner,
  inputLgCls,
  PageHeader,
  PageTabs,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  Select,
  StatusPill,
  Switch,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
  textareaCls,
  toolbarCls,
  type PageTabItem,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  apiFetchCached,
  formatPct,
  getCachedApiEntry,
  invalidateApiCache,
  shortRepo,
} from "@/lib/api";
import type {
  KbLearningDocItem,
  RepoClusterItem,
  RepoClusterSuggestion,
  RepoInstructionFileItem,
  RuleItem,
  RulesListResponse,
  RulesRepoOption,
} from "@/lib/types";

type RulesTab = "custom" | "repo_files" | "learnings" | "clusters";
const VALID_RULES_TABS: ReadonlySet<string> = new Set([
  "custom",
  "repo_files",
  "learnings",
  "clusters",
]);
type TeachPolicy = "admins" | "org_members";

function isSafeHttpsUrl(raw: string | null | undefined): raw is string {
  return typeof raw === "string" && raw.startsWith("https://");
}

function parseGlobsInput(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim().replace(/^\.\//, ""))
    .filter(Boolean);
}

function deriveTitleFromLearning(text: string): string {
  const cleaned = text
    .replace(/\*\*/g, "")
    .replace(/`[^`]+`/g, (m) => m.slice(1, -1))
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length <= 90 ? cleaned : `${cleaned.slice(0, 89).trimEnd()}…`;
}

export default function RulesPage() {
  const { auth, canEditSettings, refreshAuth } = useAuth();
  const [tab, setTab] = useState<RulesTab>("custom");
  const initialRulesCache = getCachedApiEntry<RulesListResponse>("/api/rules")?.data ?? null;
  const [rules, setRules] = useState<RuleItem[]>(() => initialRulesCache?.items || []);
  const [repoFiles, setRepoFiles] = useState<RepoInstructionFileItem[]>(
    () => initialRulesCache?.repo_instruction_files || []
  );
  const [learnings, setLearnings] = useState<KbLearningDocItem[]>(
    () => initialRulesCache?.learnings || []
  );
  const [teachPolicy, setTeachPolicy] = useState<TeachPolicy>(() =>
    initialRulesCache?.github_rule_creation_policy === "admins" ||
    initialRulesCache?.github_rule_creation_policy === "org_members"
      ? initialRulesCache.github_rule_creation_policy
      : "org_members"
  );
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [search, setSearch] = useState("");
  const [scopeFilter, setScopeFilter] = useState<string>("all");
  const [kindFilter, setKindFilter] = useState<string>("all");
  const [rulesPage, setRulesPage] = useState(1);
  const [repoFilesPage, setRepoFilesPage] = useState(1);
  const [learningsPage, setLearningsPage] = useState(1);
  const [clustersPage, setClustersPage] = useState(1);
  const RULES_PAGE_SIZE = 25;
  const CARDS_PAGE_SIZE = 15;

  const [repos, setRepos] = useState<RulesRepoOption[]>(
    () => initialRulesCache?.repositories || []
  );
  const [adding, setAdding] = useState(false);
  const [scope, setScope] = useState<"repository" | "organization">("repository");
  const [repoId, setRepoId] = useState<string>("");
  const [kind, setKind] = useState<"custom" | "promoted">("custom");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [globsText, setGlobsText] = useState("");
  const [saving, setSaving] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);

  const [editingId, setEditingId] = useState<number | null>(null);
  const [editScope, setEditScope] = useState<"repository" | "organization">("repository");
  const [editRepoId, setEditRepoId] = useState<string>("");
  const [editTitle, setEditTitle] = useState("");
  const [editBody, setEditBody] = useState("");
  const [editGlobsText, setEditGlobsText] = useState("");
  const [updatingId, setUpdatingId] = useState<number | null>(null);

  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [loadingRules, setLoadingRules] = useState(() => !initialRulesCache);
  const [rulesLoaded, setRulesLoaded] = useState(() => Boolean(initialRulesCache));
  const [rulesError, setRulesError] = useState<string | null>(null);

  // Cross-repo clusters state
  const initialClustersCache =
    getCachedApiEntry<{ items: RepoClusterItem[]; suggestions: RepoClusterSuggestion[] }>(
      "/api/clusters"
    )?.data ?? null;
  const [clusters, setClusters] = useState<RepoClusterItem[]>(
    () => initialClustersCache?.items || []
  );
  const [clusterSuggestions, setClusterSuggestions] = useState<RepoClusterSuggestion[]>(
    () => initialClustersCache?.suggestions || []
  );
  const [loadingClusters, setLoadingClusters] = useState(false);
  const [clustersLoaded, setClustersLoaded] = useState(() => Boolean(initialClustersCache));
  const clustersRevalidatedRef = useRef(false);
  const [clustersError, setClustersError] = useState<string | null>(null);
  const [clusterFormOpen, setClusterFormOpen] = useState(false);
  const [editingClusterId, setEditingClusterId] = useState<number | null>(null);
  const [clusterName, setClusterName] = useState("");
  const [clusterDesc, setClusterDesc] = useState("");
  const [clusterRepoIds, setClusterRepoIds] = useState<number[]>([]);
  const [clusterRepoSearch, setClusterRepoSearch] = useState("");
  const [savingCluster, setSavingCluster] = useState(false);
  const [confirmDeleteClusterId, setConfirmDeleteClusterId] = useState<number | null>(null);
  const [deletingClusterId, setDeletingClusterId] = useState<number | null>(null);
  const [creatingSuggestionKey, setCreatingSuggestionKey] = useState<string | null>(null);
  const [dismissingSuggestionKey, setDismissingSuggestionKey] = useState<string | null>(null);

  const reloadClusters = useCallback((opts?: { force?: boolean }) => {
    const cached = getCachedApiEntry<{
      items: RepoClusterItem[];
      suggestions: RepoClusterSuggestion[];
    }>("/api/clusters");
    if (opts?.force) {
      invalidateApiCache("/api/clusters");
    }
    if (opts?.force || !cached) {
      setLoadingClusters(true);
    }
    setClustersError(null);
    apiFetchCached<{ items: RepoClusterItem[]; suggestions: RepoClusterSuggestion[] }>(
      "/api/clusters",
      "/api/clusters",
      { freshMs: 30_000, force: opts?.force }
    )
      .then((res) => {
        setClusters(res.items || []);
        setClusterSuggestions(res.suggestions || []);
        setClustersLoaded(true);
        setClustersError(null);
      })
      .catch((err) => {
        setClustersError(
          err instanceof ApiError ? err.detail : "Could not load cross-repo clusters."
        );
      })
      .finally(() => {
        setLoadingClusters(false);
      });
  }, []);

  const reload = useCallback((opts?: { force?: boolean }) => {
    if (opts?.force || !getCachedApiEntry<RulesListResponse>("/api/rules")) {
      setLoadingRules(true);
    }
    setRulesError(null);
    apiFetchCached<RulesListResponse>("/api/rules", "/api/rules", {
      freshMs: 30_000,
      force: opts?.force,
    })
      .then((res) => {
        setRules(res.items || []);
        setRepoFiles(res.repo_instruction_files || []);
        setLearnings(res.learnings || []);
        if (Array.isArray(res.repositories)) {
          setRepos(res.repositories);
          if (res.repositories[0]) {
            setRepoId((prev) => prev || String(res.repositories![0].id));
          } else {
            setScope("organization");
          }
        }
        if (
          res.github_rule_creation_policy === "admins" ||
          res.github_rule_creation_policy === "org_members"
        ) {
          setTeachPolicy(res.github_rule_creation_policy);
        }
        setRulesLoaded(true);
        setRulesError(null);
      })
      .catch((err) => {
        setRulesError(err instanceof ApiError ? err.detail : "Could not load rules.");
      })
      .finally(() => {
        setLoadingRules(false);
      });
  }, []);

  const selectTab = (next: RulesTab) => {
    setTab(next);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (next === "custom") {
        url.searchParams.delete("tab");
      } else {
        url.searchParams.set("tab", next);
      }
      window.history.replaceState(null, "", url.toString());
    }
  };

  useEffect(() => {
    const param = new URLSearchParams(window.location.search).get("tab");
    if (param && VALID_RULES_TABS.has(param)) {
      setTab(param as RulesTab);
    }
    void refreshAuth();
    reload();
  }, [refreshAuth, reload]);

  useEffect(() => {
    if (tab === "clusters" && !clustersRevalidatedRef.current) {
      clustersRevalidatedRef.current = true;
      reloadClusters();
    }
  }, [tab, reloadClusters]);

  useEffect(() => {
    if (!canEditSettings) {
      setAdding(false);
      setEditingId(null);
      setConfirmDeleteId(null);
      setClusterFormOpen(false);
      setEditingClusterId(null);
      setConfirmDeleteClusterId(null);
    }
  }, [canEditSettings]);

  useEffect(() => {
    setRulesPage(1);
    setRepoFilesPage(1);
    setLearningsPage(1);
    setClustersPage(1);
  }, [search, scopeFilter, kindFilter]);

  const handleForbidden = (err: unknown) => {
    if (err instanceof ApiError && err.status === 403) {
      setAdding(false);
      setEditingId(null);
      setConfirmDeleteId(null);
      setClusterFormOpen(false);
      setEditingClusterId(null);
      setConfirmDeleteClusterId(null);
      void refreshAuth({ force: true });
    }
  };

  const handlePolicyChange = async (next: TeachPolicy) => {
    if (!canEditSettings || savingPolicy) return;
    setSavingPolicy(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ github_rule_creation_policy: TeachPolicy }>("/api/rules/settings", {
        method: "PUT",
        body: JSON.stringify({ github_rule_creation_policy: next }),
      });
      setTeachPolicy(res.github_rule_creation_policy);
      setNotice({
        kind: "success",
        text:
          next === "admins"
            ? "GitHub @bisect remember restricted to admins"
            : "Org members can save repo rules via @bisect remember",
      });
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not update policy.",
      });
    } finally {
      setSavingPolicy(false);
    }
  };

  const toggleRule = async (r: RuleItem) => {
    if (!canEditSettings) return;
    setTogglingId(r.id);
    setNotice(null);
    try {
      await apiFetch(`/api/rules/${r.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: !r.enabled }),
      });
      reload();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not update rule.",
      });
    } finally {
      setTogglingId(null);
    }
  };

  const startEdit = (r: RuleItem) => {
    setConfirmDeleteId(null);
    setEditingId(r.id);
    setEditScope(r.scope === "organization" ? "organization" : "repository");
    setEditRepoId(r.repo_id ? String(r.repo_id) : repos[0] ? String(repos[0].id) : "");
    setEditTitle(r.title);
    setEditBody(r.body);
    setEditGlobsText((r.file_globs || []).join(", "));
  };

  const promoteLearning = (doc: KbLearningDocItem, text: string, category: string) => {
    if (!canEditSettings) return;
    selectTab("custom");
    setAdding(true);
    setKind("promoted");
    setScope("repository");
    setRepoId(String(doc.repo_id));
    const prefix =
      category === "pushback"
        ? "Do not flag intentional pattern: "
        : "Enforce recurring defect check: ";
    setTitle(deriveTitleFromLearning(text));
    setBody(`${prefix}${text}`);
    setGlobsText("");
    setNotice(null);
  };

  const handleUpdate = async (e: FormEvent, ruleId: number) => {
    e.preventDefault();
    if (!canEditSettings || !editTitle.trim() || !editBody.trim()) return;
    setUpdatingId(ruleId);
    setNotice(null);
    try {
      await apiFetch(`/api/rules/${ruleId}`, {
        method: "PATCH",
        body: JSON.stringify({
          scope: editScope,
          repo_id: editScope === "repository" && editRepoId ? Number(editRepoId) : null,
          title: editTitle,
          body: editBody,
          file_globs: parseGlobsInput(editGlobsText),
        }),
      });
      setEditingId(null);
      setNotice({ kind: "success", text: "Rule updated" });
      reload();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not update rule.",
      });
    } finally {
      setUpdatingId(null);
    }
  };

  const handleDelete = async (ruleId: number) => {
    if (!canEditSettings) return;
    setDeletingId(ruleId);
    setNotice(null);
    try {
      await apiFetch(`/api/rules/${ruleId}`, { method: "DELETE" });
      setConfirmDeleteId(null);
      if (editingId === ruleId) setEditingId(null);
      setNotice({ kind: "success", text: "Rule deleted" });
      reload();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not delete rule.",
      });
    } finally {
      setDeletingId(null);
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!canEditSettings || !title.trim() || !body.trim()) return;
    setSaving(true);
    setNotice(null);
    try {
      await apiFetch("/api/rules", {
        method: "POST",
        body: JSON.stringify({
          scope,
          repo_id: scope === "repository" && repoId ? Number(repoId) : null,
          kind,
          title,
          body,
          file_globs: parseGlobsInput(globsText),
          enabled: true,
        }),
      });
      setTitle("");
      setBody("");
      setGlobsText("");
      setKind("custom");
      setAdding(false);
      setNotice({ kind: "success", text: "Rule saved" });
      reload();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save rule.",
      });
    } finally {
      setSaving(false);
    }
  };

  const openCreateClusterForm = () => {
    setEditingClusterId(null);
    setClusterName("");
    setClusterDesc("");
    setClusterRepoIds([]);
    setClusterRepoSearch("");
    setConfirmDeleteClusterId(null);
    setClusterFormOpen(true);
    setNotice(null);
  };

  const openEditClusterForm = (cluster: RepoClusterItem) => {
    setEditingClusterId(cluster.id);
    setClusterName(cluster.name);
    setClusterDesc(cluster.description || "");
    setClusterRepoIds(cluster.repo_ids || []);
    setClusterRepoSearch("");
    setConfirmDeleteClusterId(null);
    setClusterFormOpen(true);
    setNotice(null);
  };

  const toggleClusterRepo = (id: number, checked: boolean) => {
    setClusterRepoIds((prev) =>
      checked ? (prev.includes(id) ? prev : [...prev, id]) : prev.filter((item) => item !== id)
    );
  };

  const handleSaveCluster = async (e: FormEvent) => {
    e.preventDefault();
    if (!canEditSettings || !clusterName.trim() || clusterRepoIds.length < 2) return;
    setSavingCluster(true);
    setNotice(null);
    try {
      if (editingClusterId !== null) {
        await apiFetch(`/api/clusters/${editingClusterId}`, {
          method: "PATCH",
          body: JSON.stringify({
            name: clusterName.trim(),
            description: clusterDesc.trim(),
            repo_ids: clusterRepoIds,
          }),
        });
        setNotice({ kind: "success", text: "Cluster updated" });
      } else {
        await apiFetch("/api/clusters", {
          method: "POST",
          body: JSON.stringify({
            name: clusterName.trim(),
            description: clusterDesc.trim(),
            repo_ids: clusterRepoIds,
            auto_suggested: false,
          }),
        });
        setNotice({ kind: "success", text: "Cluster created" });
      }
      setClusterFormOpen(false);
      setEditingClusterId(null);
      setClusterName("");
      setClusterDesc("");
      setClusterRepoIds([]);
      reloadClusters();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save cluster.",
      });
    } finally {
      setSavingCluster(false);
    }
  };

  const handleDeleteCluster = async (clusterId: number) => {
    if (!canEditSettings) return;
    setDeletingClusterId(clusterId);
    setNotice(null);
    try {
      await apiFetch(`/api/clusters/${clusterId}`, { method: "DELETE" });
      setConfirmDeleteClusterId(null);
      if (editingClusterId === clusterId) {
        setClusterFormOpen(false);
        setEditingClusterId(null);
      }
      setNotice({ kind: "success", text: "Cluster deleted" });
      reloadClusters();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not delete cluster.",
      });
    } finally {
      setDeletingClusterId(null);
    }
  };

  const handleAcceptSuggestion = async (suggestion: RepoClusterSuggestion) => {
    if (!canEditSettings) return;
    setCreatingSuggestionKey(suggestion.key);
    setNotice(null);
    try {
      await apiFetch("/api/clusters", {
        method: "POST",
        body: JSON.stringify({
          name: suggestion.name,
          description: suggestion.description,
          repo_ids: suggestion.repo_ids,
          auto_suggested: true,
        }),
      });
      setNotice({ kind: "success", text: `Cluster "${suggestion.name}" created` });
      reloadClusters();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not create suggested cluster.",
      });
    } finally {
      setCreatingSuggestionKey(null);
    }
  };

  const handleDismissSuggestion = async (suggestion: RepoClusterSuggestion) => {
    if (!canEditSettings) return;
    setDismissingSuggestionKey(suggestion.key);
    setNotice(null);
    try {
      await apiFetch("/api/clusters/suggestions/dismiss", {
        method: "POST",
        body: JSON.stringify({ key: suggestion.key }),
      });
      reloadClusters();
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not dismiss suggestion.",
      });
    } finally {
      setDismissingSuggestionKey(null);
    }
  };

  const filteredClusters = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return clusters;
    return clusters.filter((c) => {
      const hay = [
        c.name,
        c.description || "",
        ...c.repos.map((r) => r.full_name),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [clusters, search]);

  const filteredClusterRepos = useMemo(() => {
    const q = clusterRepoSearch.trim().toLowerCase();
    const list = [...repos].sort((a, b) => a.full_name.localeCompare(b.full_name));
    if (!q) return list;
    return list.filter((r) => r.full_name.toLowerCase().includes(q));
  }, [repos, clusterRepoSearch]);

  const totalLearningEntries = useMemo(
    () => learnings.reduce((acc, doc) => acc + doc.entries.length, 0),
    [learnings]
  );

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (scopeFilter === "organization" && r.scope !== "organization") return false;
      if (scopeFilter === "repository" && r.scope !== "repository") return false;
      if (kindFilter !== "all" && r.kind !== kindFilter) return false;
      if (!q) return true;
      const hay = [
        r.title,
        r.body,
        r.repository,
        r.created_by || "",
        ...(r.file_globs || []),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [rules, search, scopeFilter, kindFilter]);

  const filteredRepoFiles = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return repoFiles;
    return repoFiles.filter(
      (f) =>
        f.repository.toLowerCase().includes(q) ||
        f.path.toLowerCase().includes(q) ||
        f.kind.toLowerCase().includes(q)
    );
  }, [repoFiles, search]);

  const filteredLearnings = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return learnings;
    return learnings
      .map((doc) => ({
        ...doc,
        entries: doc.entries.filter(
          (entry) =>
            entry.text.toLowerCase().includes(q) ||
            doc.repository.toLowerCase().includes(q)
        ),
      }))
      .filter((doc) => doc.entries.length > 0);
  }, [learnings, search]);

  const pagedRules = useMemo(() => {
    const safe = Math.min(rulesPage, Math.max(1, Math.ceil(filteredRules.length / RULES_PAGE_SIZE)));
    return filteredRules.slice((safe - 1) * RULES_PAGE_SIZE, safe * RULES_PAGE_SIZE);
  }, [filteredRules, rulesPage]);

  const pagedRepoFiles = useMemo(() => {
    const safe = Math.min(repoFilesPage, Math.max(1, Math.ceil(filteredRepoFiles.length / RULES_PAGE_SIZE)));
    return filteredRepoFiles.slice((safe - 1) * RULES_PAGE_SIZE, safe * RULES_PAGE_SIZE);
  }, [filteredRepoFiles, repoFilesPage]);

  const pagedLearnings = useMemo(() => {
    const safe = Math.min(learningsPage, Math.max(1, Math.ceil(filteredLearnings.length / CARDS_PAGE_SIZE)));
    return filteredLearnings.slice((safe - 1) * CARDS_PAGE_SIZE, safe * CARDS_PAGE_SIZE);
  }, [filteredLearnings, learningsPage]);

  const pagedClusters = useMemo(() => {
    const safe = Math.min(clustersPage, Math.max(1, Math.ceil(filteredClusters.length / CARDS_PAGE_SIZE)));
    return filteredClusters.slice((safe - 1) * CARDS_PAGE_SIZE, safe * CARDS_PAGE_SIZE);
  }, [filteredClusters, clustersPage]);

  const adminTeams = auth?.admin_teams || [];
  const readOnlyLabel =
    adminTeams.length > 0 ? "View only · Admins can edit" : "View only · Org admins can edit";

  const navTabs: Array<PageTabItem<RulesTab>> = [
    {
      value: "custom",
      label: "Custom & taught",
      icon: Scale,
      count: rulesLoaded ? rules.length : undefined,
    },
    {
      value: "repo_files",
      label: "Repo rule files",
      icon: FileCode2,
      count: rulesLoaded ? repoFiles.length : undefined,
    },
    {
      value: "learnings",
      label: "Learnings",
      icon: Sparkles,
      count: rulesLoaded ? totalLearningEntries : undefined,
    },
    {
      value: "clusters",
      label: "Clusters",
      icon: FolderGit2,
      count: clustersLoaded ? clusters.length : undefined,
    },
  ];

  const hasCustomFilters = Boolean(search.trim() || scopeFilter !== "all" || kindFilter !== "all");

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Rules"
        subtitle={
          <>
            Path-scoped rules, PR-taught conventions (
            <span className="font-mono">@bisect remember</span>), auto-discovered repo instructions,
            and weekly learnings
          </>
        }
        actions={
          <>
            {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
            {canEditSettings ? (
              tab === "clusters" ? (
                <button
                  type="button"
                  onClick={() => {
                    if (clusterFormOpen && editingClusterId === null) {
                      setClusterFormOpen(false);
                    } else {
                      openCreateClusterForm();
                    }
                  }}
                  className={buttonPrimaryCls}
                >
                  <Plus className="h-3.5 w-3.5" />
                  New cluster
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    if (tab !== "custom") {
                      selectTab("custom");
                      setKind("custom");
                      setAdding(true);
                    } else {
                      setKind("custom");
                      setAdding((v) => !v);
                    }
                  }}
                  className={buttonPrimaryCls}
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add rule
                </button>
              )
            ) : (
              <ReadOnlyPill label={readOnlyLabel} />
            )}
          </>
        }
        tabs={
          <PageTabs
            ariaLabel="Rule sections"
            value={tab}
            tabs={navTabs}
            onChange={selectTab}
          />
        }
      />

      {tab !== "clusters" && rulesError && (
        <ErrorBanner
          message={rulesError}
          onRetry={() => reload({ force: true })}
          onDismiss={() => setRulesError(null)}
        />
      )}

      {tab === "clusters" && clustersError && (
        <ErrorBanner
          message={clustersError}
          onRetry={() => reloadClusters()}
          onDismiss={() => setClustersError(null)}
        />
      )}

      {tab === "custom" && (
        <>
          <TableSectionHeader
            title="Custom & taught rules"
            count={
              rulesLoaded
                ? hasCustomFilters
                  ? `${filteredRules.length} of ${rules.length}`
                  : rules.length
                : undefined
            }
            description="Organization-wide and repository rules injected into matching PR reviews, plus rules taught via @bisect remember."
            actions={
              canEditSettings ? (
                <Select
                  aria-label="GitHub rule creation policy"
                  value={teachPolicy}
                  disabled={savingPolicy}
                  wrapperClassName="w-[215px]"
                  onChange={(e) => void handlePolicyChange(e.target.value as TeachPolicy)}
                >
                  <option value="org_members">PR teach: Org members</option>
                  <option value="admins">PR teach: Admins only</option>
                </Select>
              ) : undefined
            }
          />

          <div className={toolbarCls}>
            <div className="flex flex-wrap items-center gap-2">
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter rules, paths, or repos…"
                wrapperClassName="w-[240px]"
              />
              <Select
                aria-label="Filter by scope"
                value={scopeFilter}
                wrapperClassName="w-[140px]"
                onChange={(e) => setScopeFilter(e.target.value)}
              >
                <option value="all">All scopes</option>
                <option value="repository">Repository</option>
                <option value="organization">Org-wide</option>
              </Select>
              <Select
                aria-label="Filter by source"
                value={kindFilter}
                wrapperClassName="w-[140px]"
                onChange={(e) => setKindFilter(e.target.value)}
              >
                <option value="all">All sources</option>
                <option value="custom">Custom</option>
                <option value="taught">Taught in PR</option>
                <option value="promoted">Promoted</option>
              </Select>
              {hasCustomFilters && (
                <button
                  type="button"
                  onClick={() => {
                    setSearch("");
                    setScopeFilter("all");
                    setKindFilter("all");
                  }}
                  className="cursor-pointer px-1 text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
                >
                  Clear filters
                </button>
              )}
            </div>
          </div>

          {canEditSettings && adding && (
            <form
              onSubmit={handleCreate}
              className="space-y-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-5"
            >
              <div className="flex flex-wrap gap-3">
                <Select
                  aria-label="Rule scope"
                  value={scope}
                  wrapperClassName="w-[188px]"
                  onChange={(e) => setScope(e.target.value as "repository" | "organization")}
                >
                  <option value="repository" disabled={repos.length === 0}>
                    Repository rule
                  </option>
                  <option value="organization">Organization-wide rule</option>
                </Select>
                {scope === "repository" && (
                  <Select
                    aria-label="Target repository"
                    value={repoId}
                    wrapperClassName="w-[220px]"
                    onChange={(e) => setRepoId(e.target.value)}
                  >
                    {repos.map((r) => (
                      <option key={r.id} value={r.id}>
                        {shortRepo(r.full_name)}
                      </option>
                    ))}
                  </Select>
                )}
              </div>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Short rule title"
                className={`w-full max-w-xl ${inputLgCls}`}
              />
              <textarea
                required
                rows={3}
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="State exactly when bisect should flag a violation and when to leave existing code alone."
                className={`block w-full max-w-2xl ${textareaCls}`}
              />
              <div className="max-w-2xl space-y-1">
                <input
                  type="text"
                  value={globsText}
                  onChange={(e) => setGlobsText(e.target.value)}
                  placeholder="Optional file globs (comma-separated, e.g. api/alembic/**, **/*.sql)"
                  aria-label="File globs"
                  className={`w-full font-mono text-[12px] ${inputLgCls}`}
                />
                <p className="text-[11.5px] text-[var(--ink-muted)]">
                  Leave blank to apply to every changed file in scope. When set, Bisect only injects this rule on PRs touching matching paths.
                </p>
              </div>
              <div className="flex gap-2">
                <button type="submit" disabled={saving} className={buttonPrimaryCls}>
                  {saving ? "Saving…" : "Save rule"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAdding(false);
                    setKind("custom");
                  }}
                  className={buttonSecondaryCls}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {loadingRules && !rulesLoaded ? (
            <DashboardSkeleton variant="table" label="Loading custom rules" />
          ) : (
            <div className="overflow-x-auto bg-[var(--bg-surface)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Rule</th>
                    <th className="px-3 py-2.5">Scope &amp; paths</th>
                    <th className="px-3 py-2.5 text-right">Uses</th>
                    <th className="px-3 py-2.5 text-right">Addressed</th>
                    <th
                      className={`py-2.5 text-right ${
                        canEditSettings ? "px-3" : "pl-3 pr-6"
                      }`}
                    >
                      Active
                    </th>
                    {canEditSettings && (
                      <th className="py-2.5 pl-3 pr-6 text-right">Actions</th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {filteredRules.length === 0 && (
                    <tr>
                      <td colSpan={canEditSettings ? 6 : 5} className="p-0">
                        <EmptyState
                          title={
                            rules.length === 0
                              ? "No custom rules configured yet"
                              : "No rules match the current filter"
                          }
                          description={
                            rules.length === 0 ? (
                              <>
                                Add a rule above or comment{" "}
                                <code className="font-mono text-[12px] text-[var(--ink-secondary)]">
                                  @bisect remember &lt;rule&gt;
                                </code>{" "}
                                on any PR.
                              </>
                            ) : (
                              "Try adjusting your search or scope/source filters."
                            )
                          }
                          action={
                            rules.length === 0 && canEditSettings ? (
                              <button
                                type="button"
                                onClick={() => {
                                  setKind("custom");
                                  setAdding(true);
                                }}
                                className={buttonPrimaryCls}
                              >
                                <Plus className="h-3.5 w-3.5" />
                                Add rule
                              </button>
                            ) : hasCustomFilters ? (
                              <button
                                type="button"
                                onClick={() => {
                                  setSearch("");
                                  setScopeFilter("all");
                                  setKindFilter("all");
                                }}
                                className={buttonSecondaryCls}
                              >
                                Clear filters
                              </button>
                            ) : undefined
                          }
                        />
                      </td>
                    </tr>
                  )}
                  {pagedRules.map((r) => {
                    const noisy =
                      r.uses >= 5 && r.addressed_rate_pct !== null && r.addressed_rate_pct < 25;
                    const isEditing = canEditSettings && editingId === r.id;
                    const isConfirmingDelete = canEditSettings && confirmDeleteId === r.id;

                    if (isEditing) {
                      return (
                        <tr key={r.id} className="bg-[var(--bg-canvas)]">
                          <td colSpan={6} className="px-6 py-4">
                            <form onSubmit={(e) => void handleUpdate(e, r.id)} className="space-y-3">
                              <div className="flex flex-wrap gap-3">
                                <Select
                                  aria-label="Edit rule scope"
                                  value={editScope}
                                  wrapperClassName="w-[188px]"
                                  onChange={(e) =>
                                    setEditScope(e.target.value as "repository" | "organization")
                                  }
                                >
                                  <option value="repository" disabled={repos.length === 0}>
                                    Repository rule
                                  </option>
                                  <option value="organization">Organization-wide rule</option>
                                </Select>
                                {editScope === "repository" && (
                                  <Select
                                    aria-label="Edit target repository"
                                    value={editRepoId}
                                    wrapperClassName="w-[220px]"
                                    onChange={(e) => setEditRepoId(e.target.value)}
                                  >
                                    {repos.map((repo) => (
                                      <option key={repo.id} value={repo.id}>
                                        {shortRepo(repo.full_name)}
                                      </option>
                                    ))}
                                  </Select>
                                )}
                              </div>
                              <input
                                type="text"
                                required
                                aria-label="Edit rule title"
                                value={editTitle}
                                onChange={(e) => setEditTitle(e.target.value)}
                                className={`w-full max-w-xl ${inputLgCls}`}
                              />
                              <textarea
                                required
                                rows={3}
                                aria-label="Edit rule body"
                                value={editBody}
                                onChange={(e) => setEditBody(e.target.value)}
                                className={`block w-full max-w-2xl ${textareaCls}`}
                              />
                              <input
                                type="text"
                                aria-label="Edit file globs"
                                value={editGlobsText}
                                onChange={(e) => setEditGlobsText(e.target.value)}
                                placeholder="Optional file globs (comma-separated, e.g. api/alembic/**, **/*.sql)"
                                className={`w-full max-w-2xl font-mono text-[12px] ${inputLgCls}`}
                              />
                              <div className="flex items-center gap-2">
                                <button
                                  type="submit"
                                  disabled={updatingId === r.id}
                                  className={buttonPrimaryCls}
                                >
                                  {updatingId === r.id ? "Saving…" : "Save changes"}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setEditingId(null)}
                                  className={buttonSecondaryCls}
                                >
                                  Cancel
                                </button>
                              </div>
                            </form>
                          </td>
                        </tr>
                      );
                    }

                    return (
                      <tr key={r.id} className={`${tableRowHoverCls} ${r.enabled ? "" : "opacity-55"}`}>
                        <td className="max-w-2xl py-4 pl-6 pr-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[11px] text-[var(--ink-muted)]">#{r.id}</span>
                            <span className="font-medium text-[var(--ink-primary)]">{r.title}</span>
                            {r.kind === "taught" &&
                              (isSafeHttpsUrl(r.source_url) ? (
                                <a
                                  href={r.source_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-0.5 rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-ink)] hover:underline"
                                >
                                  Taught in PR
                                  <ArrowUpRight className="h-3 w-3" />
                                </a>
                              ) : (
                                <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-ink)]">
                                  Taught in PR
                                </span>
                              ))}
                            {r.kind === "promoted" && (
                              <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                                Promoted
                              </span>
                            )}
                            {noisy && (
                              <span className="rounded border border-[#fedf89] bg-[var(--p1-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--p1)]">
                                Low signal
                              </span>
                            )}
                          </div>
                          <p className="mt-1 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                            {r.body}
                          </p>
                          {r.created_by && (
                            <div className="mt-1 text-[11px] text-[var(--ink-muted)]">
                              Added by <span className="font-mono">@{r.created_by}</span>
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-4 align-top">
                          <div className="whitespace-nowrap font-mono text-[12px] text-[var(--ink-secondary)]">
                            {r.repository === "All repositories" ? "All repos" : shortRepo(r.repository)}
                          </div>
                          {r.file_globs && r.file_globs.length > 0 ? (
                            <div className="mt-1.5 flex max-w-[260px] flex-wrap gap-1">
                              {r.file_globs.map((glob) => (
                                <span
                                  key={glob}
                                  className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                                >
                                  {glob}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">All files</div>
                          )}
                        </td>
                        <td className="tabular px-3 py-4 text-right align-top">{r.uses}</td>
                        <td className="tabular px-3 py-4 text-right align-top">
                          {formatPct(r.addressed_rate_pct)}
                        </td>
                        <td
                          className={`py-4 text-right align-top ${
                            canEditSettings ? "px-3" : "pl-3 pr-6"
                          }`}
                        >
                          <Switch
                            ariaLabel={`Toggle ${r.title}`}
                            checked={r.enabled}
                            disabled={!canEditSettings || togglingId === r.id}
                            title={!canEditSettings ? "Only Bisect admins can edit rules" : undefined}
                            onChange={() => toggleRule(r)}
                          />
                        </td>
                        {canEditSettings && (
                          <td className="whitespace-nowrap py-4 pl-3 pr-6 text-right align-top">
                            {isConfirmingDelete ? (
                              <div className="inline-flex items-center gap-1.5">
                                <button
                                  type="button"
                                  disabled={deletingId === r.id}
                                  onClick={() => void handleDelete(r.id)}
                                  className={buttonDangerSmCls}
                                >
                                  {deletingId === r.id ? "Deleting…" : "Confirm"}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className={buttonSecondarySmCls}
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <div className="inline-flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => startEdit(r)}
                                  aria-label={`Edit rule ${r.title}`}
                                  title="Edit rule"
                                  className={buttonSecondaryCls}
                                >
                                  <Pencil className="h-3.5 w-3.5" />
                                  Edit
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(r.id)}
                                  aria-label={`Delete rule ${r.title}`}
                                  title="Delete rule"
                                  className={`${buttonIconCls} hover:border-[#fecdca] hover:bg-[var(--p0-soft)] hover:text-[var(--p0)]`}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </div>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {filteredRules.length > RULES_PAGE_SIZE && (
                <Pagination
                  page={rulesPage}
                  pageSize={RULES_PAGE_SIZE}
                  total={filteredRules.length}
                  itemLabel="rules"
                  onPageChange={setRulesPage}
                />
              )}
            </div>
          )}
        </>
      )}

      {tab === "repo_files" && (
        <>
          <TableSectionHeader
            title="Repository rule files"
            count={
              rulesLoaded
                ? search.trim()
                  ? `${filteredRepoFiles.length} of ${repoFiles.length}`
                  : repoFiles.length
                : undefined
            }
            description="Auto-discovered AGENTS.md, CLAUDE.md, and .cursor/rules files synced from your repositories."
            actions={
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter repo or file path…"
                wrapperClassName="w-[240px]"
              />
            }
          />
          {loadingRules && !rulesLoaded ? (
            <DashboardSkeleton variant="table" label="Loading repository rule files" />
          ) : (
            <div className="overflow-x-auto bg-[var(--bg-surface)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Repository</th>
                    <th className="px-3 py-2.5">Instruction file</th>
                    <th className="px-3 py-2.5">Type</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {filteredRepoFiles.length === 0 && (
                    <tr>
                      <td colSpan={4} className="p-0">
                        <EmptyState
                          title={
                            repoFiles.length === 0
                              ? "No repository rule files discovered yet"
                              : "No rule files match your search"
                          }
                          description={
                            repoFiles.length === 0
                              ? "AGENTS.md, CLAUDE.md, and .cursor/rules files populate automatically as repositories are mirrored or reviewed."
                              : "Try clearing or shortening your search query."
                          }
                          action={
                            search.trim() ? (
                              <button
                                type="button"
                                onClick={() => setSearch("")}
                                className={buttonSecondaryCls}
                              >
                                Clear search
                              </button>
                            ) : undefined
                          }
                        />
                      </td>
                    </tr>
                  )}
                  {pagedRepoFiles.map((item) => (
                    <tr key={`${item.repository}:${item.path}`} className={tableRowHoverCls}>
                      <td className="whitespace-nowrap py-3 pl-6 pr-3 font-mono text-[12.5px] text-[var(--ink-primary)]">
                        {shortRepo(item.repository)}
                      </td>
                      <td className="px-3 py-3 font-mono text-[12.5px] text-[var(--ink-secondary)]">
                        <span className="inline-flex items-center gap-1.5">
                          <FileCode2 className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                          {item.path}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <span className="rounded bg-[var(--bg-subtle)] px-2 py-0.5 text-[11.5px] font-medium text-[var(--ink-secondary)]">
                          {item.kind}
                        </span>
                      </td>
                      <td className="whitespace-nowrap py-3 pl-3 pr-6 text-right">
                        {isSafeHttpsUrl(item.github_url) ? (
                          <a
                            href={item.github_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
                          >
                            View on GitHub
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </a>
                        ) : (
                          <span className="text-[12px] text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filteredRepoFiles.length > RULES_PAGE_SIZE && (
                <Pagination
                  page={repoFilesPage}
                  pageSize={RULES_PAGE_SIZE}
                  total={filteredRepoFiles.length}
                  itemLabel="files"
                  onPageChange={setRepoFilesPage}
                />
              )}
            </div>
          )}
        </>
      )}

      {tab === "learnings" && (
        <>
          <TableSectionHeader
            title="Weekly learnings"
            count={rulesLoaded ? totalLearningEntries : undefined}
            description="Human pushback and confirmed findings synthesized automatically into learnings/conventions.md — promote durable patterns into permanent rules."
            actions={
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter learnings…"
                wrapperClassName="w-[240px]"
              />
            }
          />
          {loadingRules && !rulesLoaded ? (
            <DashboardSkeleton variant="table" label="Loading weekly learnings" />
          ) : (
            <div className="divide-y divide-[var(--border-hairline)] bg-[var(--bg-surface)]">
              {filteredLearnings.length === 0 && (
                <EmptyState
                  title={
                    learnings.length === 0
                      ? "No weekly learnings compiled yet"
                      : "No learnings match your search"
                  }
                  description={
                    learnings.length === 0 ? (
                      <>
                        Human pushback and confirmed finding replies are synthesized automatically into{" "}
                        <span className="font-mono">learnings/conventions.md</span>.
                      </>
                    ) : (
                      "Try adjusting your search query."
                    )
                  }
                  action={
                    search.trim() ? (
                      <button
                        type="button"
                        onClick={() => setSearch("")}
                        className={buttonSecondaryCls}
                      >
                        Clear search
                      </button>
                    ) : undefined
                  }
                />
              )}
              {pagedLearnings.map((doc) => (
                <section key={`${doc.repository}:${doc.path}`} className="px-6 py-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Sparkles className="h-4 w-4 text-[var(--accent)]" />
                      <h3 className="font-mono text-[13px] font-semibold text-[var(--ink-primary)]">
                        {shortRepo(doc.repository)}
                      </h3>
                      <span className="font-mono text-[12px] text-[var(--ink-muted)]">{doc.path}</span>
                    </div>
                    <span className="tabular text-[12px] text-[var(--ink-muted)]">
                      {doc.entries.length} {doc.entries.length === 1 ? "entry" : "entries"}
                    </span>
                  </div>
                  <ul className="mt-3 divide-y divide-[var(--border-hairline)] rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
                    {doc.entries.map((entry, idx) => (
                      <li
                        key={`${doc.repository}:${idx}`}
                        className="flex flex-wrap items-start justify-between gap-3 px-4 py-3 text-[12.5px]"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <span
                            className={`inline-block rounded px-1.5 py-0.5 text-[10.5px] font-medium ${
                              entry.category === "confirmed"
                                ? "bg-[var(--p1-soft)] text-[var(--p1)]"
                                : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                            }`}
                          >
                            {entry.category === "confirmed" ? "Confirmed defect" : "Pushback / intentional"}
                          </span>
                          <p className="leading-relaxed text-[var(--ink-primary)]">{entry.text}</p>
                        </div>
                        {canEditSettings && (
                          <button
                            type="button"
                            onClick={() => promoteLearning(doc, entry.text, entry.category)}
                            className={buttonSecondarySmCls}
                          >
                            Promote to rule
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                </section>
              ))}
              {filteredLearnings.length > CARDS_PAGE_SIZE && (
                <Pagination
                  page={learningsPage}
                  pageSize={CARDS_PAGE_SIZE}
                  total={filteredLearnings.length}
                  itemLabel="learning docs"
                  onPageChange={setLearningsPage}
                />
              )}
            </div>
          )}
        </>
      )}

      {tab === "clusters" && (
        <>
          <TableSectionHeader
            title="Cross-repo clusters"
            count={
              clustersLoaded
                ? search.trim()
                  ? `${filteredClusters.length} of ${clusters.length}`
                  : clusters.length
                : undefined
            }
            description="Repositories in the same cluster automatically share summarized KB architecture context during PR reviews and local MCP pre-reviews."
            actions={
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter clusters or repos…"
                wrapperClassName="w-[240px]"
              />
            }
          />
          <div className="divide-y divide-[var(--border-hairline)] bg-[var(--bg-surface)]">
            {canEditSettings && clusterFormOpen && (
              <form
                onSubmit={(e) => void handleSaveCluster(e)}
                className="space-y-3 bg-[var(--bg-canvas)] px-6 py-5"
              >
                <div className="flex items-center justify-between">
                  <h3 className="text-[13.5px] font-semibold text-[var(--ink-primary)]">
                    {editingClusterId !== null ? "Edit cross-repo cluster" : "New cross-repo cluster"}
                  </h3>
                  <button
                    type="button"
                    onClick={() => {
                      setClusterFormOpen(false);
                      setEditingClusterId(null);
                    }}
                    aria-label="Close cluster form"
                    className={buttonIconSmCls}
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
                <p className="text-[12px] text-[var(--ink-muted)]">
                  Repositories in the same cluster automatically share summarized KB architecture context during PR reviews and local MCP pre-reviews.
                </p>
                <div className="grid max-w-2xl gap-3 sm:grid-cols-2">
                  <input
                    type="text"
                    required
                    value={clusterName}
                    onChange={(e) => setClusterName(e.target.value)}
                    placeholder="Cluster name (e.g. Core API + Web)"
                    aria-label="Cluster name"
                    className={inputLgCls}
                  />
                  <input
                    type="text"
                    value={clusterDesc}
                    onChange={(e) => setClusterDesc(e.target.value)}
                    placeholder="Optional description of shared APIs or contracts"
                    aria-label="Cluster description"
                    className={inputLgCls}
                  />
                </div>
                <div className="max-w-2xl space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[12px] font-medium text-[var(--ink-secondary)]">
                      Select repositories ({clusterRepoIds.length} selected · minimum 2)
                    </span>
                    <SearchInput
                      size="sm"
                      value={clusterRepoSearch}
                      onChange={(e) => setClusterRepoSearch(e.target.value)}
                      placeholder="Filter repositories…"
                      wrapperClassName="w-[210px]"
                    />
                  </div>
                  <div className="max-h-52 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
                    {filteredClusterRepos.length === 0 ? (
                      <div className="px-3 py-4 text-center text-[12px] text-[var(--ink-muted)]">
                        No matching repositories found.
                      </div>
                    ) : (
                      filteredClusterRepos.map((repo) => {
                        const checked = clusterRepoIds.includes(repo.id);
                        return (
                          <div
                            key={repo.id}
                            className="flex items-center justify-between gap-3 px-3 py-2 text-[12.5px] hover:bg-[var(--bg-canvas)]"
                          >
                            <div className="flex items-center gap-2.5">
                              <Checkbox
                                checked={checked}
                                ariaLabel={`Include ${repo.full_name} in cluster`}
                                onChange={(next) => toggleClusterRepo(repo.id, next)}
                              />
                              <span className="font-mono text-[var(--ink-primary)]">
                                {shortRepo(repo.full_name)}
                              </span>
                            </div>
                            {repo.kb_indexed ? (
                              <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10.5px] font-medium text-emerald-700">
                                KB indexed
                              </span>
                            ) : (
                              <span className="text-[11px] text-[var(--ink-muted)]">No KB yet</span>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="submit"
                    disabled={savingCluster || !clusterName.trim() || clusterRepoIds.length < 2}
                    className={buttonPrimaryCls}
                  >
                    {savingCluster
                      ? "Saving…"
                      : editingClusterId !== null
                        ? "Save cluster"
                        : "Create cluster"}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setClusterFormOpen(false);
                      setEditingClusterId(null);
                    }}
                    className={buttonSecondaryCls}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {clusterSuggestions.length > 0 && (
              <section className="bg-[var(--bg-canvas)]/55 px-6 py-4">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-[var(--accent)]" />
                  <h3 className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
                    Suggested clusters
                  </h3>
                  <span className="text-[12px] text-[var(--ink-muted)]">
                    Grouped automatically by shared repository prefix
                  </span>
                </div>
                <div className="mt-3 grid gap-3 md:grid-cols-2">
                  {clusterSuggestions.map((s) => (
                    <div
                      key={s.key}
                      className="flex flex-col justify-between gap-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <FolderGit2 className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                          <span className="text-[13px] font-medium text-[var(--ink-primary)]">
                            {s.name}
                          </span>
                        </div>
                        {s.description && (
                          <p className="mt-1 text-[12px] text-[var(--ink-muted)]">{s.description}</p>
                        )}
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {s.repos.map((r) => (
                            <span
                              key={r.id}
                              className="inline-flex items-center gap-1 rounded bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                            >
                              {shortRepo(r.full_name)}
                            </span>
                          ))}
                        </div>
                      </div>
                      {canEditSettings && (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={creatingSuggestionKey === s.key}
                            onClick={() => void handleAcceptSuggestion(s)}
                            className={buttonPrimaryCls}
                          >
                            {creatingSuggestionKey === s.key ? "Creating…" : "Create cluster"}
                          </button>
                          <button
                            type="button"
                            disabled={dismissingSuggestionKey === s.key}
                            onClick={() => void handleDismissSuggestion(s)}
                            className={buttonSecondaryCls}
                          >
                            {dismissingSuggestionKey === s.key ? "Dismissing…" : "Dismiss"}
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>
            )}

            {loadingClusters && !clustersLoaded ? (
              <DashboardSkeleton variant="table" label="Loading cross-repo clusters" />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Cluster</th>
                      <th className="px-3 py-2.5">Repositories</th>
                      <th
                        className={`py-2.5 ${canEditSettings ? "px-3" : "pl-3 pr-6"}`}
                      >
                        Created by
                      </th>
                      {canEditSettings && (
                        <th className="py-2.5 pl-3 pr-6 text-right">Actions</th>
                      )}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {filteredClusters.length === 0 && (
                      <tr>
                        <td colSpan={canEditSettings ? 4 : 3} className="p-0">
                          <EmptyState
                            title={
                              clusters.length === 0
                                ? "No cross-repo clusters configured yet"
                                : "No clusters match the current filter"
                            }
                            description={
                              clusters.length === 0
                                ? "Group tightly coupled repositories (e.g. backend API + web frontend + SDK) so reviews automatically see sibling KB architecture docs."
                                : "Try clearing or adjusting your search query."
                            }
                            action={
                              clusters.length === 0 && canEditSettings ? (
                                <button
                                  type="button"
                                  onClick={openCreateClusterForm}
                                  className={buttonPrimaryCls}
                                >
                                  <Plus className="h-3.5 w-3.5" />
                                  New cluster
                                </button>
                              ) : search.trim() ? (
                                <button
                                  type="button"
                                  onClick={() => setSearch("")}
                                  className={buttonSecondaryCls}
                                >
                                  Clear search
                                </button>
                              ) : undefined
                            }
                          />
                        </td>
                      </tr>
                    )}
                    {pagedClusters.map((c) => {
                      const confirming = canEditSettings && confirmDeleteClusterId === c.id;
                      return (
                        <tr key={c.id} className={tableRowHoverCls}>
                          <td className="max-w-md py-4 pl-6 pr-3 align-top">
                            <div className="flex flex-wrap items-center gap-2">
                              <FolderGit2 className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                              <span className="font-medium text-[var(--ink-primary)]">{c.name}</span>
                              {c.auto_suggested && (
                                <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-ink)]">
                                  Suggested
                                </span>
                              )}
                            </div>
                            {c.description && (
                              <p className="mt-1 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                                {c.description}
                              </p>
                            )}
                          </td>
                          <td className="px-3 py-4 align-top">
                            <div className="flex flex-wrap gap-1.5">
                              {c.repos.map((repo) => (
                                <span
                                  key={repo.id}
                                  className="inline-flex items-center gap-1 rounded bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11.5px] text-[var(--ink-secondary)]"
                                >
                                  {shortRepo(repo.full_name)}
                                  {repo.kb_enabled && (
                                    <span
                                      title="KB enabled"
                                      className="h-1.5 w-1.5 rounded-full bg-emerald-500"
                                    />
                                  )}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td
                            className={`whitespace-nowrap py-4 align-top font-mono text-[12px] text-[var(--ink-muted)] ${
                              canEditSettings ? "px-3" : "pl-3 pr-6"
                            }`}
                          >
                            {c.created_by ? `@${c.created_by}` : "—"}
                          </td>
                          {canEditSettings && (
                            <td className="whitespace-nowrap py-4 pl-3 pr-6 text-right align-top">
                              {confirming ? (
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    disabled={deletingClusterId === c.id}
                                    onClick={() => void handleDeleteCluster(c.id)}
                                    className={buttonDangerSmCls}
                                  >
                                    {deletingClusterId === c.id ? "Deleting…" : "Confirm"}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteClusterId(null)}
                                    className={buttonSecondarySmCls}
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => openEditClusterForm(c)}
                                    className={buttonSecondaryCls}
                                  >
                                    <Pencil className="h-3.5 w-3.5" />
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteClusterId(c.id)}
                                    aria-label={`Delete cluster ${c.name}`}
                                    title="Delete cluster"
                                    className={`${buttonIconCls} hover:border-[#fecdca] hover:bg-[var(--p0-soft)] hover:text-[var(--p0)]`}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                </div>
                              )}
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {filteredClusters.length > CARDS_PAGE_SIZE && (
                  <Pagination
                    page={clustersPage}
                    pageSize={CARDS_PAGE_SIZE}
                    total={filteredClusters.length}
                    itemLabel="clusters"
                    onPageChange={setClustersPage}
                  />
                )}
              </div>
            )}
          </div>
        </>
      )}

      <footer className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3.5 text-[12px] text-[var(--ink-muted)]">
        <strong className="font-medium text-[var(--ink-secondary)]">GitHub PR commands:</strong>{" "}
        Comment <span className="font-mono text-[var(--ink-primary)]">@bisect remember [--glob path/**] [--org] &lt;rule&gt;</span> to teach a permanent rule,{" "}
        <span className="font-mono text-[var(--ink-primary)]">@bisect high</span> (or <span className="font-mono text-[var(--ink-primary)]">low</span>/<span className="font-mono text-[var(--ink-primary)]">xhigh</span>) to override effort, or reply <span className="font-mono text-[var(--ink-primary)]">@bisect &lt;question&gt;</span> inside any finding thread for a fast inline answer.
      </footer>
    </div>
  );
}
