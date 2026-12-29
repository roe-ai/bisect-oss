"use client";

import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  Folder,
  FolderOpen,
  Link2,
  ListTree,
  Pencil,
  Save,
  X,
} from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { createContext, type ReactNode, Suspense, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { useAuth } from "@/components/auth-context";
import { RoePageLoader } from "@/components/loading";
import { MermaidBlock } from "@/components/mermaid-block";
import {
  buttonPrimaryCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  EmptyState,
  ErrorBanner,
  PageContainer,
  PageHeader,
  SearchInput,
  SectionCard,
  SegmentedControl,
  Select,
  StatusPill,
  textareaCls,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  apiFetchCached,
  getCachedApiEntry,
  invalidateApiCache,
  isAbortError,
} from "@/lib/api";
import { formatLocalDateTime } from "@/lib/time";
import {
  extractMarkdownHeadings,
  formatReadEstimate,
  isSafeExternalHref,
  resolveRelativeKbHref,
  slugifyHeading,
} from "@/lib/kb-utils";
import type {
  KbCategoryItem,
  KbDocPayload,
  KbRepoItem,
  KbSearchHit,
  KbTreeItem,
  KbTreeResponse,
} from "@/lib/types";

type KbView =
  | { kind: "doc"; path: string }
  | { kind: "category"; slug: string };

const EXTRA_SECTIONS: Array<{ key: "reverts" | "learnings"; label: string }> = [
  { key: "reverts", label: "Reverts and incidents" },
  { key: "learnings", label: "Learnings" },
];

const VISIBLE_GLOB_LIMIT = 5;

function readUrlState(): { repo: string; view: KbView | null; hash: string | null } {
  if (typeof window === "undefined") {
    return { repo: "", view: null, hash: null };
  }
  const params = new URLSearchParams(window.location.search);
  const repo = (params.get("repo") || "").trim();
  const category = (params.get("category") || "").trim();
  const path = (params.get("path") || "").trim();
  const rawHash = window.location.hash.replace(/^#/, "");
  let hash: string | null = null;
  if (rawHash) {
    try {
      hash = decodeURIComponent(rawHash);
    } catch {
      hash = rawHash;
    }
  }
  if (category) {
    return { repo, view: { kind: "category", slug: category }, hash: null };
  }
  if (path) {
    return { repo, view: { kind: "doc", path }, hash };
  }
  return { repo, view: null, hash };
}

function writeUrlState(
  repo: string,
  view: KbView | null,
  hash: string | null,
  mode: "push" | "replace"
): void {
  if (typeof window === "undefined" || !repo) return;
  const params = new URLSearchParams();
  params.set("repo", repo);
  if (view?.kind === "category") {
    params.set("category", view.slug);
  } else if (view?.kind === "doc" && view.path && view.path !== "index.md") {
    params.set("path", view.path);
  }
  const query = params.toString();
  const hashSuffix = view?.kind === "doc" && hash ? `#${encodeURIComponent(hash)}` : "";
  const nextUrl = `${window.location.pathname}?${query}${hashSuffix}`;
  const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  if (nextUrl === currentUrl) return;
  if (mode === "push") {
    window.history.pushState(null, "", nextUrl);
  } else {
    window.history.replaceState(null, "", nextUrl);
  }
}

function flattenText(children: ReactNode): string {
  if (typeof children === "string" || typeof children === "number") return String(children);
  if (Array.isArray(children)) return children.map(flattenText).join("");
  if (children && typeof children === "object" && "props" in children) {
    const props = (children as { props?: { children?: ReactNode } }).props;
    return flattenText(props?.children);
  }
  return "";
}

function sectionDisplayLabel(section: string): string {
  if (section === "docs") return "Docs";
  if (section === "reverts") return "Reverts and incidents";
  if (section === "learnings") return "Learnings";
  return "Overview";
}

function formatUpdatedDate(iso: string | null): string | null {
  if (!iso) return null;
  const formatted = formatLocalDateTime(iso, { includeTz: true, fallback: "" });
  return formatted || null;
}

const InMarkdownLinkContext = createContext(false);

const REPO_NAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const INLINE_CODE_LOC_RE =
  /^([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9_]+)(?::(\d+)(?:-(\d+))?|#L(\d+)(?:-L(\d+))?)$/;

function parseRepoCodeRef(
  raw: string
): { filePath: string; startLine: number; endLine?: number } | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("://") || trimmed.includes("..")) return null;
  const match = INLINE_CODE_LOC_RE.exec(trimmed);
  if (!match) return null;
  const filePath = match[1];
  const startRaw = match[2] || match[4];
  const endRaw = match[3] || match[5];
  const startLine = Number(startRaw);
  const endLine = endRaw ? Number(endRaw) : undefined;
  if (!Number.isInteger(startLine) || startLine <= 0) return null;
  if (endLine !== undefined && (!Number.isInteger(endLine) || endLine < startLine)) return null;
  return { filePath, startLine, endLine };
}

function LinkedInlineCode({
  repository,
  commitSha,
  className,
  children,
  ...rest
}: {
  repository: string;
  commitSha: string | null;
  className?: string;
  children?: ReactNode;
}) {
  const inLink = useContext(InMarkdownLinkContext);
  if (!inLink && !className && typeof children === "string" && !children.includes("\n")) {
    const ref = parseRepoCodeRef(children);
    if (ref && REPO_NAME_RE.test(repository)) {
      const sha = commitSha && /^[A-Za-z0-9._-]+$/.test(commitSha) ? commitSha : "HEAD";
      const encodedPath = ref.filePath.split("/").map(encodeURIComponent).join("/");
      const anchor = ref.endLine ? `#L${ref.startLine}-L${ref.endLine}` : `#L${ref.startLine}`;
      const href = `https://github.com/${repository}/blob/${encodeURIComponent(sha)}/${encodedPath}${anchor}`;
      return (
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          title={`Open ${ref.filePath} line ${ref.startLine} on GitHub`}
          className="underline decoration-dotted underline-offset-2 hover:text-[var(--accent-ink)]"
        >
          <code className={className} {...rest}>
            {children}
          </code>
        </a>
      );
    }
  }
  return (
    <code className={className} {...rest}>
      {children}
    </code>
  );
}

function KnowledgeBaseContent() {
  const { canEditSettings, refreshAuth } = useAuth();
  const searchParams = useSearchParams();
  const searchKey = searchParams.toString();
  const prevSearchKeyRef = useRef(searchKey);
  const [repos, setRepos] = useState<KbRepoItem[]>([]);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [categories, setCategories] = useState<KbCategoryItem[]>([]);
  const [tree, setTree] = useState<KbTreeItem[]>([]);
  const [treeLoading, setTreeLoading] = useState(false);
  const [meta, setMeta] = useState<{
    repository: string;
    commit_sha: string | null;
    updated_at: string | null;
  }>({
    repository: "",
    commit_sha: null,
    updated_at: null,
  });
  const [view, setView] = useState<KbView | null>(null);
  const [doc, setDoc] = useState<KbDocPayload | null>(null);
  const [docLoading, setDocLoading] = useState(false);
  const [docError, setDocError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [hits, setHits] = useState<KbSearchHit[]>([]);
  const [openCategories, setOpenCategories] = useState<Record<string, boolean>>({});
  const [openSections, setOpenSections] = useState<Record<string, boolean>>({
    reverts: true,
    learnings: true,
  });
  const [showAllGlobs, setShowAllGlobs] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [activeHeadingId, setActiveHeadingId] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [reposError, setReposError] = useState<string | null>(null);
  const [treeError, setTreeError] = useState<string | null>(null);
  const [treeReloadNonce, setTreeReloadNonce] = useState(0);
  const [mobileTreeOpen, setMobileTreeOpen] = useState(false);
  const [editingDoc, setEditingDoc] = useState(false);
  const [draftContent, setDraftContent] = useState("");
  const [previewDraft, setPreviewDraft] = useState(false);
  const [savingDoc, setSavingDoc] = useState(false);
  const [editNotice, setEditNotice] = useState<{ kind: "success" | "error"; text: string } | null>(
    null
  );

  const pendingViewRef = useRef<KbView | null>(null);
  const pendingHashRef = useRef<string | null>(null);
  const historyModeRef = useRef<"push" | "replace">("replace");
  const forceTreeRef = useRef(false);
  const treeReqRef = useRef(0);
  const docReqRef = useRef(0);
  const searchReqRef = useRef(0);
  const loadedDocKeyRef = useRef("");
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const loadRepos = useCallback((opts?: { force?: boolean }) => {
    const initial = readUrlState();
    pendingViewRef.current = initial.view;
    pendingHashRef.current = initial.hash;
    historyModeRef.current = "replace";
    setLoading(true);
    setReposError(null);

    // When deep-linked to ?repo=<slug>, warm tree + initial doc in parallel with /api/kb/repos
    // so the browser does not pay a serial repos -> tree -> doc waterfall.
    if (initial.repo && !initial.repo.includes("/")) {
      const warmTreeUrl = `/api/kb/${encodeURIComponent(initial.repo)}/tree`;
      void apiFetchCached<KbTreeResponse>(warmTreeUrl, warmTreeUrl, {
        freshMs: 60_000,
        force: opts?.force,
      }).catch(() => {});
      if (initial.view?.kind !== "category") {
        const warmPath = initial.view?.kind === "doc" && initial.view.path ? initial.view.path : "index.md";
        const warmDocUrl = `/api/kb/${encodeURIComponent(initial.repo)}/doc?path=${encodeURIComponent(warmPath)}`;
        void apiFetchCached<KbDocPayload>(warmDocUrl, warmDocUrl, {
          freshMs: 60_000,
          force: opts?.force,
        }).catch(() => {});
      }
    }

    apiFetchCached<{ items: KbRepoItem[] }>("/api/kb/repos", "/api/kb/repos", {
      freshMs: 60_000,
      force: opts?.force,
    })
      .then((res) => {
        setRepos(res.items);
        setReposError(null);
        if (res.items.length > 0) {
          const matched = res.items.find(
            (r) => r.slug === initial.repo || r.full_name === initial.repo
          );
          if (matched) {
            setSelectedRepo(matched.slug);
          } else {
            pendingViewRef.current = null;
            pendingHashRef.current = null;
            setSelectedRepo(res.items[0].slug);
          }
        }
        setLoading(false);
      })
      .catch((err) => {
        setReposError(
          err instanceof ApiError ? err.detail : "Could not load knowledge base repositories."
        );
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    loadRepos();
  }, [loadRepos]);

  useEffect(() => {
    const onPopState = () => {
      const state = readUrlState();
      if (!state.repo) return;
      const matched = repos.find((r) => r.slug === state.repo || r.full_name === state.repo);
      if (!matched) return;
      const targetView: KbView = state.view ?? { kind: "doc", path: "index.md" };
      pendingHashRef.current = state.hash;
      historyModeRef.current = "replace";
      if (matched.slug !== selectedRepo) {
        pendingViewRef.current = targetView;
        setView(null);
        setSelectedRepo(matched.slug);
      } else {
        setView(targetView);
        setShowAllGlobs(false);
      }
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [repos, selectedRepo]);

  useEffect(() => {
    if (prevSearchKeyRef.current === searchKey) return;
    if (repos.length === 0) return;
    prevSearchKeyRef.current = searchKey;
    const urlRepo = (searchParams.get("repo") || "").trim();
    if (!urlRepo) return;
    const matched = repos.find((r) => r.slug === urlRepo || r.full_name === urlRepo);
    if (!matched) return;
    const urlCategory = (searchParams.get("category") || "").trim();
    const urlPath = (searchParams.get("path") || "").trim();
    const targetView: KbView = urlCategory
      ? { kind: "category", slug: urlCategory }
      : { kind: "doc", path: urlPath || "index.md" };
    if (matched.slug !== selectedRepo) {
      pendingViewRef.current = targetView;
      pendingHashRef.current = null;
      historyModeRef.current = "replace";
      setSearch("");
      setHits([]);
      loadedDocKeyRef.current = "";
      setView(null);
      setDoc(null);
      setDocError(null);
      setShowAllGlobs(false);
      setSelectedRepo(matched.slug);
    } else if (
      !view ||
      view.kind !== targetView.kind ||
      (targetView.kind === "category"
        ? view.kind === "category" && view.slug !== targetView.slug
        : view.kind === "doc" && view.path !== targetView.path)
    ) {
      setView(targetView);
      setShowAllGlobs(false);
    }
  }, [searchKey, searchParams, repos, selectedRepo, view]);

  useEffect(() => {
    if (!selectedRepo) return;
    const reqId = ++treeReqRef.current;
    loadedDocKeyRef.current = "";
    docReqRef.current += 1;
    const treeUrl = `/api/kb/${encodeURIComponent(selectedRepo)}/tree`;
    const cachedTree = getCachedApiEntry<KbTreeResponse>(treeUrl);
    const forceTree = forceTreeRef.current;
    forceTreeRef.current = false;
    if (!cachedTree || forceTree) {
      setTreeLoading(true);
    }
    setTreeError(null);
    setDocError(null);
    // Collapse the 3-step KB waterfall: when no non-index doc is requested, warm `index.md`
    // in parallel with the tree request so both finish in the same network round-trip.
    const pendingTarget = pendingViewRef.current;
    const warmDocPath =
      pendingTarget?.kind === "doc" && pendingTarget.path
        ? pendingTarget.path
        : !pendingTarget
          ? "index.md"
          : null;
    if (warmDocPath) {
      const warmDocUrl = `/api/kb/${encodeURIComponent(selectedRepo)}/doc?path=${encodeURIComponent(warmDocPath)}`;
      void apiFetchCached<KbDocPayload>(warmDocUrl, warmDocUrl, { freshMs: 60_000 }).catch(
        () => {}
      );
    }
    apiFetchCached<KbTreeResponse>(treeUrl, treeUrl, {
      freshMs: 60_000,
      force: forceTree,
    })
      .then((res) => {
        if (reqId !== treeReqRef.current) return;
        setTreeError(null);
        const nextItems = res.items || [];
        const derivedCategories: KbCategoryItem[] =
          res.categories && res.categories.length > 0
            ? res.categories
            : (() => {
                const map = new Map<string, KbCategoryItem>();
                for (const item of nextItems) {
                  if (item.section !== "docs") continue;
                  const slug = item.category || "general";
                  const existing = map.get(slug);
                  if (existing) {
                    existing.doc_count += 1;
                    existing.file_count = (existing.file_count || 0) + (item.file_count || 0);
                  } else {
                    map.set(slug, {
                      slug,
                      title: item.category_title || "General",
                      summary: "",
                      order: map.size,
                      doc_count: 1,
                      file_count: item.file_count || 0,
                    });
                  }
                }
                return Array.from(map.values());
              })();

        setTree(nextItems);
        setCategories(derivedCategories);
        setMeta({
          repository: res.repository || selectedRepo,
          commit_sha: res.commit_sha,
          updated_at: res.updated_at,
        });
        setOpenCategories((prev) => {
          const next: Record<string, boolean> = {};
          for (const cat of derivedCategories) {
            next[cat.slug] = prev[cat.slug] ?? true;
          }
          return next;
        });

        const defaultPath =
          nextItems.find((i) => i.path === "index.md")?.path || nextItems[0]?.path || "";
        const pending = pendingViewRef.current;
        pendingViewRef.current = null;
        let nextView: KbView | null = null;
        if (
          pending?.kind === "category" &&
          derivedCategories.some((c) => c.slug === pending.slug)
        ) {
          nextView = pending;
        } else if (pending?.kind === "doc" && pending.path) {
          nextView = pending;
        } else if (defaultPath) {
          nextView = { kind: "doc", path: defaultPath };
        }
        setView(nextView);
        setShowAllGlobs(false);
        writeUrlState(selectedRepo, nextView, pendingHashRef.current, historyModeRef.current);
        historyModeRef.current = "push";
        setTreeLoading(false);
      })
      .catch((err) => {
        if (reqId !== treeReqRef.current) return;
        setTree([]);
        setCategories([]);
        setView(null);
        setDoc(null);
        setTreeError(
          err instanceof ApiError
            ? err.detail
            : `Could not load the knowledge base tree for "${selectedRepo}".`
        );
        setTreeLoading(false);
      });
  }, [selectedRepo, treeReloadNonce]);

  const activeDocPath = view?.kind === "doc" ? view.path : "";

  useEffect(() => {
    setEditingDoc(false);
    setPreviewDraft(false);
    setEditNotice(null);
  }, [selectedRepo, activeDocPath]);

  useEffect(() => {
    const reqId = ++docReqRef.current;
    if (!selectedRepo || !activeDocPath) {
      setDocLoading(false);
      return;
    }
    const docKey = `${selectedRepo}:${activeDocPath}`;
    if (loadedDocKeyRef.current === docKey) {
      setDocLoading(false);
      setDocError(null);
      return;
    }
    const docUrl = `/api/kb/${encodeURIComponent(selectedRepo)}/doc?path=${encodeURIComponent(activeDocPath)}`;
    const cachedDoc = getCachedApiEntry<KbDocPayload>(docUrl);
    if (!cachedDoc) {
      setDocLoading(true);
    }
    setDocError(null);
    apiFetchCached<KbDocPayload>(docUrl, docUrl, { freshMs: 60_000 })
      .then((payload) => {
        if (reqId !== docReqRef.current) return;
        const canonicalPath = payload.path || activeDocPath;
        loadedDocKeyRef.current = `${selectedRepo}:${canonicalPath}`;
        setDoc(payload);
        setDocLoading(false);
        if (payload.category) {
          setOpenCategories((prev) =>
            prev[payload.category as string] ? prev : { ...prev, [payload.category as string]: true }
          );
        }
        if (canonicalPath !== activeDocPath) {
          const canonicalView: KbView = { kind: "doc", path: canonicalPath };
          setView(canonicalView);
          writeUrlState(selectedRepo, canonicalView, pendingHashRef.current, "replace");
        }
      })
      .catch(() => {
        if (reqId !== docReqRef.current) return;
        loadedDocKeyRef.current = "";
        setDoc(null);
        setDocLoading(false);
        setDocError(`Could not find "${activeDocPath}" in this knowledge base.`);
      });
  }, [selectedRepo, activeDocPath]);

  useEffect(() => {
    const q = search.trim();
    if (!selectedRepo || q.length < 2) {
      setHits([]);
      return;
    }
    const reqId = ++searchReqRef.current;
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => {
      apiFetch<{ results: KbSearchHit[] }>(
        `/api/kb/${encodeURIComponent(selectedRepo)}/search?q=${encodeURIComponent(q)}`,
        { signal: ctrl.signal }
      )
        .then((res) => {
          if (ctrl.signal.aborted || reqId !== searchReqRef.current) return;
          setHits(res.results || []);
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted || reqId !== searchReqRef.current) return;
          setHits([]);
        });
    }, 200);
    return () => {
      window.clearTimeout(timer);
      ctrl.abort();
    };
  }, [selectedRepo, search]);

  const overviewItem = useMemo(
    () => tree.find((item) => item.section === "overview" || item.path === "index.md") || null,
    [tree]
  );

  const docsByCategory = useMemo(() => {
    const map: Record<string, KbTreeItem[]> = {};
    for (const item of tree) {
      if (item.section !== "docs") continue;
      const key = item.category || "general";
      if (!map[key]) map[key] = [];
      map[key].push(item);
    }
    return map;
  }, [tree]);

  const extraGrouped = useMemo(() => {
    const map: Record<string, KbTreeItem[]> = { reverts: [], learnings: [] };
    for (const item of tree) {
      if (item.section === "reverts" || item.section === "learnings") {
        map[item.section].push(item);
      }
    }
    return map;
  }, [tree]);

  const treeByPath = useMemo(() => {
    const map = new Map<string, KbTreeItem>();
    for (const item of tree) {
      map.set(item.path, item);
    }
    return map;
  }, [tree]);

  const orderedDocs = useMemo(() => {
    const list: KbTreeItem[] = [];
    if (overviewItem) list.push(overviewItem);
    const seen = new Set(list.map((i) => i.path));
    for (const cat of categories) {
      for (const item of docsByCategory[cat.slug] || []) {
        if (!seen.has(item.path)) {
          list.push(item);
          seen.add(item.path);
        }
      }
    }
    for (const item of tree) {
      if (item.section === "docs" && !seen.has(item.path)) {
        list.push(item);
        seen.add(item.path);
      }
    }
    for (const { key } of EXTRA_SECTIONS) {
      for (const item of extraGrouped[key] || []) {
        if (!seen.has(item.path)) {
          list.push(item);
          seen.add(item.path);
        }
      }
    }
    return list;
  }, [overviewItem, categories, docsByCategory, tree, extraGrouped]);

  const totalDocsCount = useMemo(
    () => tree.reduce((sum, item) => sum + (item.section === "docs" ? 1 : 0), 0),
    [tree]
  );

  const allCategoriesExpanded = useMemo(
    () => categories.length > 0 && categories.every((cat) => openCategories[cat.slug]),
    [categories, openCategories]
  );

  const activeCategory: KbCategoryItem | null = useMemo(() => {
    if (view?.kind !== "category") return null;
    return categories.find((c) => c.slug === view.slug) || null;
  }, [view, categories]);

  const adjacentDocs = useMemo(() => {
    if (view?.kind !== "doc" || !doc) return { prev: null, next: null };
    const idx = orderedDocs.findIndex((i) => i.path === doc.path);
    if (idx < 0) return { prev: null, next: null };
    return {
      prev: idx > 0 ? orderedDocs[idx - 1] : null,
      next: idx < orderedDocs.length - 1 ? orderedDocs[idx + 1] : null,
    };
  }, [view, doc, orderedDocs]);

  const headings = useMemo(
    () => (view?.kind === "doc" && doc?.content ? extractMarkdownHeadings(doc.content) : { items: [], idByLine: new Map<number, string>() }),
    [view, doc]
  );

  useEffect(() => {
    if (view?.kind !== "doc" || !doc || docLoading) return;
    const hash = pendingHashRef.current;
    pendingHashRef.current = null;
    if (hash) {
      const target = document.getElementById(hash) || document.getElementById(slugifyHeading(hash));
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        setActiveHeadingId(target.id);
        return;
      }
    }
    window.scrollTo({ top: 0 });
  }, [view, doc, docLoading]);

  useEffect(() => {
    if (view?.kind !== "doc" || headings.items.length < 2) {
      setActiveHeadingId("");
      return;
    }
    setActiveHeadingId(headings.items[0].id);
    const elements = headings.items
      .map((h) => document.getElementById(h.id))
      .filter((el): el is HTMLElement => el !== null);
    if (elements.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          setActiveHeadingId(visible[0].target.id);
        }
      },
      { rootMargin: "-64px 0px -70% 0px", threshold: [0, 1] }
    );
    for (const el of elements) observer.observe(el);
    return () => observer.disconnect();
  }, [view, headings]);

  const openDoc = useCallback(
    (path: string, hash: string | null = null) => {
      const nextView: KbView = { kind: "doc", path };
      const treeEntry = treeByPath.get(path);
      if (treeEntry?.category) {
        setOpenCategories((prev) =>
          prev[treeEntry.category as string]
            ? prev
            : { ...prev, [treeEntry.category as string]: true }
        );
      }
      setShowAllGlobs(false);
      setCopiedLink(false);
      setMobileTreeOpen(false);
      if (view?.kind === "doc" && (view.path === path || doc?.path === path)) {
        writeUrlState(selectedRepo, { kind: "doc", path: doc?.path || path }, hash, "push");
        if (hash) {
          const target =
            document.getElementById(hash) || document.getElementById(slugifyHeading(hash));
          if (target) {
            target.scrollIntoView({ behavior: "smooth", block: "start" });
            setActiveHeadingId(target.id);
          }
        } else {
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
        return;
      }
      pendingHashRef.current = hash;
      setView(nextView);
      writeUrlState(selectedRepo, nextView, hash, "push");
    },
    [selectedRepo, treeByPath, view, doc]
  );

  const openCategoryView = useCallback(
    (slug: string) => {
      const nextView: KbView = { kind: "category", slug };
      pendingHashRef.current = null;
      setOpenCategories((prev) => (prev[slug] ? prev : { ...prev, [slug]: true }));
      setView(nextView);
      setCopiedLink(false);
      setMobileTreeOpen(false);
      writeUrlState(selectedRepo, nextView, null, "push");
      window.scrollTo({ top: 0 });
    },
    [selectedRepo]
  );

  const handleRepoChange = (nextSlug: string) => {
    if (nextSlug === selectedRepo) return;
    pendingViewRef.current = null;
    pendingHashRef.current = null;
    historyModeRef.current = "push";
    setSearch("");
    setHits([]);
    loadedDocKeyRef.current = "";
    setView(null);
    setDoc(null);
    setDocError(null);
    setShowAllGlobs(false);
    setSelectedRepo(nextSlug);
  };

  const toggleAllCategories = () => {
    const nextOpen = !allCategoriesExpanded;
    const next: Record<string, boolean> = {};
    for (const cat of categories) {
      next[cat.slug] = nextOpen;
    }
    setOpenCategories(next);
  };

  const handleCopyLink = () => {
    if (typeof window === "undefined" || !navigator.clipboard) return;
    navigator.clipboard
      .writeText(window.location.href)
      .then(() => {
        setCopiedLink(true);
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => setCopiedLink(false), 1800);
      })
      .catch(() => {});
  };

  const handleStartEdit = () => {
    if (!doc || !canEditSettings) return;
    setDraftContent(doc.content);
    setPreviewDraft(false);
    setEditNotice(null);
    setEditingDoc(true);
  };

  const handleSaveDoc = async () => {
    if (!doc || !selectedRepo || !canEditSettings || savingDoc) return;
    setSavingDoc(true);
    setEditNotice(null);
    try {
      const updated = await apiFetch<{
        path: string;
        title: string;
        content: string;
        character_count: number;
      }>(`/api/kb/${encodeURIComponent(selectedRepo)}/doc`, {
        method: "PUT",
        body: JSON.stringify({ path: doc.path, content: draftContent }),
      });
      setDoc((prev) =>
        prev
          ? {
              ...prev,
              title: updated.title,
              content: updated.content,
              character_count: updated.character_count,
            }
          : prev
      );
      setTree((prev) =>
        prev.map((item) =>
          item.path === updated.path
            ? { ...item, title: updated.title, character_count: updated.character_count }
            : item
        )
      );
      invalidateApiCache("/api/kb/");
      setEditingDoc(false);
      setPreviewDraft(false);
      setEditNotice({ kind: "success", text: "Saved changes to Knowledge Base." });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setEditingDoc(false);
        setPreviewDraft(false);
        void refreshAuth({ force: true });
      }
      setEditNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Failed to save document.",
      });
    } finally {
      setSavingDoc(false);
    }
  };

  const currentDocCategorySlug =
    doc?.category ?? (doc ? treeByPath.get(doc.path)?.category ?? null : null);
  const currentDocCategoryTitle =
    doc?.category_title ??
    (currentDocCategorySlug
      ? categories.find((c) => c.slug === currentDocCategorySlug)?.title ?? null
      : null);
  const currentDocGlobs = doc?.globs || [];
  const visibleGlobs = showAllGlobs ? currentDocGlobs : currentDocGlobs.slice(0, VISIBLE_GLOB_LIMIT);
  const hiddenGlobCount = Math.max(0, currentDocGlobs.length - visibleGlobs.length);
  const formattedUpdated = formatUpdatedDate(meta.updated_at);
  const showToc =
    view?.kind === "doc" && !docLoading && !editingDoc && doc !== null && headings.items.length >= 2;
  const isOverviewDoc = doc !== null && (doc.section === "overview" || doc.path === "index.md");

  if (loading && repos.length === 0) {
    return (
      <div className="min-h-full bg-[var(--bg-canvas)]">
        <PageHeader
          title="Knowledge base"
          subtitle="Synthesized architecture docs, revert dossiers, and repository learnings"
        />
        <RoePageLoader label="Loading knowledge base" />
      </div>
    );
  }

  if (reposError && repos.length === 0) {
    return (
      <div className="min-h-full bg-[var(--bg-canvas)]">
        <PageHeader
          title="Knowledge base"
          subtitle="Synthesized architecture docs, revert dossiers, and repository learnings"
        />
        <PageContainer size="md">
          <ErrorBanner
            variant="card"
            title="Could not load knowledge base"
            message={reposError}
            onRetry={() => loadRepos({ force: true })}
          />
        </PageContainer>
      </div>
    );
  }

  if (!loading && repos.length === 0) {
    return (
      <div className="min-h-full bg-[var(--bg-canvas)]">
        <PageHeader
          title="Knowledge base"
          subtitle="Synthesized architecture docs, revert dossiers, and repository learnings"
          actions={
            <Link href="/settings" className={buttonPrimaryCls}>
              Configure repositories
            </Link>
          }
        />
        <PageContainer size="md">
          <SectionCard bodyClassName="p-0">
            <EmptyState
              icon={<BookOpen className="h-4 w-4" />}
              title="No repositories indexed yet"
              description={
                <>
                  Enable knowledge base indexing in{" "}
                  <Link
                    href="/settings"
                    className="font-medium text-[var(--accent-ink)] hover:underline"
                  >
                    Settings → Repositories
                  </Link>{" "}
                  or bootstrap a repository via the CLI to browse architecture docs and revert
                  dossiers here and serve them to coding agents over MCP.
                </>
              }
              action={
                <Link href="/settings" className={buttonPrimaryCls}>
                  Configure repositories in Settings
                </Link>
              }
            />
            <div className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-5 py-4">
              <div className="mb-2 text-[11.5px] font-medium text-[var(--ink-secondary)]">
                Or bootstrap a repository via CLI
              </div>
              <pre className="overflow-x-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5 font-mono text-[12px] text-[var(--ink-primary)]">
{`bisect kb-bootstrap <owner/repo>
bisect kb-reverts <owner/repo> --days 90`}
              </pre>
            </div>
          </SectionCard>
        </PageContainer>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <aside
        aria-label="Knowledge base navigation"
        className="w-full shrink-0 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/60 lg:sticky lg:top-0 lg:h-screen lg:w-[276px] lg:border-b-0 lg:border-r"
      >
        <div className="flex flex-col lg:h-full lg:max-h-screen">
          <div className="space-y-2 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5">
            <div className="flex items-center gap-2">
              <Select
                aria-label="Knowledge base repository"
                value={selectedRepo}
                wrapperClassName="min-w-0 flex-1"
                onChange={(e) => handleRepoChange(e.target.value)}
              >
                {repos.map((r) => (
                  <option key={r.slug} value={r.slug}>
                    {r.full_name}
                  </option>
                ))}
              </Select>
              <button
                type="button"
                aria-expanded={mobileTreeOpen}
                aria-controls="kb-tree-nav"
                onClick={() => setMobileTreeOpen((v) => !v)}
                className={`${buttonSecondaryCls} shrink-0 lg:hidden`}
              >
                <ListTree className="h-3.5 w-3.5" />
                <span>{mobileTreeOpen ? "Hide tree" : "Docs"}</span>
                <ChevronDown
                  className={`h-3.5 w-3.5 transition-transform ${
                    mobileTreeOpen ? "rotate-180" : ""
                  }`}
                />
              </button>
            </div>
            <div className={mobileTreeOpen ? "block" : "hidden lg:block"}>
              <SearchInput
                size="sm"
                aria-label="Search knowledge base"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search docs, reverts, learnings"
                wrapperClassName="w-full"
              />
            </div>
          </div>

          <nav
            id="kb-tree-nav"
            className={`${
              mobileTreeOpen ? "block max-h-[55vh]" : "hidden"
            } flex-1 overflow-y-auto px-2.5 py-3 text-[12.5px] lg:block lg:max-h-none`}
          >
            {search.trim().length >= 2 ? (
              <div className="space-y-1.5">
                <div className="px-2 pb-1 text-[11px] font-medium text-[var(--ink-muted)] tabular">
                  {hits.length} {hits.length === 1 ? "result" : "results"}
                </div>
                {hits.length === 0 ? (
                  <p className="px-2 py-3 text-[var(--ink-muted)]">No matching passages.</p>
                ) : (
                  hits.map((h) => {
                    const displayTitle = h.title || treeByPath.get(h.path)?.title || h.path;
                    return (
                      <button
                        key={h.path}
                        type="button"
                        onClick={() => {
                          openDoc(h.path);
                          setSearch("");
                        }}
                        className="block w-full rounded-md p-2 text-left transition-colors hover:bg-[var(--bg-hover)]"
                      >
                        <div className="truncate font-medium text-[var(--ink-primary)]">
                          {displayTitle}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--ink-muted)]">
                          {h.category_title && (
                            <span className="shrink-0 font-medium text-[var(--accent-ink)]">
                              {h.category_title}
                            </span>
                          )}
                          {h.category_title && <span aria-hidden="true">·</span>}
                          <span className="truncate font-mono">{h.path}</span>
                        </div>
                        {h.matches[0] && (
                          <div className="mt-1 line-clamp-2 text-[11.5px] text-[var(--ink-secondary)]">
                            {h.matches[0].snippet}
                          </div>
                        )}
                      </button>
                    );
                  })
                )}
              </div>
            ) : treeLoading ? (
              <div className="space-y-2.5 px-2 py-2" role="status" aria-label="Loading document tree">
                <div className="roe-skeleton h-6 w-2/3 rounded" />
                <div className="roe-skeleton h-5 w-4/5 rounded" />
                <div className="roe-skeleton h-5 w-3/4 rounded" />
                <div className="roe-skeleton h-5 w-5/6 rounded" />
                <div className="roe-skeleton h-5 w-2/3 rounded" />
              </div>
            ) : (
              <div className="space-y-4">
                {overviewItem && (
                  <div>
                    <button
                      type="button"
                      onClick={() => openDoc(overviewItem.path)}
                      className={`flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition-colors ${
                        view?.kind === "doc" && view.path === overviewItem.path
                          ? "bg-[var(--accent-soft)] font-medium text-[var(--accent-ink)]"
                          : "font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                      }`}
                    >
                      <BookOpen className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">Overview</span>
                    </button>
                  </div>
                )}

                {categories.length > 0 && (
                  <div>
                    <div className="mb-1.5 flex items-center justify-between px-2">
                      <span className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)]">
                        Docs <span className="tabular font-medium">({totalDocsCount})</span>
                      </span>
                      {categories.length > 1 && (
                        <button
                          type="button"
                          onClick={toggleAllCategories}
                          className="text-[11px] font-medium text-[var(--ink-muted)] transition-colors hover:text-[var(--ink-primary)]"
                        >
                          {allCategoriesExpanded ? "Collapse" : "Expand"}
                        </button>
                      )}
                    </div>
                    <div className="space-y-1">
                      {categories.map((cat) => {
                        const items = docsByCategory[cat.slug] || [];
                        if (items.length === 0) return null;
                        const isOpen = Boolean(openCategories[cat.slug]);
                        const isCatSelected = view?.kind === "category" && view.slug === cat.slug;
                        const containsActiveDoc =
                          view?.kind === "doc" &&
                          items.some((item) => item.path === view.path);
                        return (
                          <div key={cat.slug}>
                            <div
                              className={`flex items-center rounded-md transition-colors ${
                                isCatSelected
                                  ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                                  : "hover:bg-[var(--bg-hover)]"
                              }`}
                            >
                              <button
                                type="button"
                                aria-expanded={isOpen}
                                aria-label={`${isOpen ? "Collapse" : "Expand"} ${cat.title}`}
                                onClick={() =>
                                  setOpenCategories((prev) => ({ ...prev, [cat.slug]: !isOpen }))
                                }
                                className="flex h-7 w-6 shrink-0 items-center justify-center rounded-l-md text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                              >
                                {isOpen ? (
                                  <ChevronDown className="h-3.5 w-3.5" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => openCategoryView(cat.slug)}
                                title={cat.summary || cat.title}
                                className={`flex min-w-0 flex-1 items-center justify-between gap-1.5 py-1 pr-2 text-left text-[12px] ${
                                  isCatSelected
                                    ? "font-semibold text-[var(--accent-ink)]"
                                    : containsActiveDoc
                                      ? "font-semibold text-[var(--ink-primary)]"
                                      : "font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]"
                                }`}
                              >
                                <span className="flex min-w-0 items-center gap-1.5">
                                  {isOpen ? (
                                    <FolderOpen className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                                  ) : (
                                    <Folder className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                                  )}
                                  <span className="truncate">{cat.title}</span>
                                </span>
                                <span className="tabular shrink-0 text-[11px] font-normal text-[var(--ink-muted)]">
                                  {items.length}
                                </span>
                              </button>
                            </div>
                            {isOpen && (
                              <ul className="ml-3 mt-0.5 space-y-0.5 border-l border-[var(--border-hairline)] pl-2.5">
                                {items.map((item) => {
                                  const active = view?.kind === "doc" && view.path === item.path;
                                  return (
                                    <li key={item.path}>
                                      <button
                                        type="button"
                                        onClick={() => openDoc(item.path)}
                                        className={`block w-full truncate rounded-md px-2 py-1 text-left text-[12px] transition-colors ${
                                          active
                                            ? "bg-[var(--accent-soft)] font-medium text-[var(--accent-ink)]"
                                            : "text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                                        }`}
                                        title={item.summary ? `${item.title} — ${item.summary}` : item.title}
                                      >
                                        {item.title}
                                      </button>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {EXTRA_SECTIONS.map(({ key, label }) => {
                  const items = extraGrouped[key] || [];
                  if (items.length === 0) return null;
                  const open = Boolean(openSections[key]);
                  return (
                    <div key={key}>
                      <button
                        type="button"
                        aria-expanded={open}
                        onClick={() => setOpenSections((prev) => ({ ...prev, [key]: !open }))}
                        className="flex w-full items-center justify-between rounded-md px-2 py-1 text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-secondary)]"
                      >
                        <span className="flex items-center gap-1">
                          {open ? (
                            <ChevronDown className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" />
                          )}
                          {label}
                        </span>
                        <span className="tabular font-medium">{items.length}</span>
                      </button>
                      {open && (
                        <ul className="ml-3 mt-0.5 space-y-0.5 border-l border-[var(--border-hairline)] pl-2.5">
                          {items.map((item) => {
                            const active = view?.kind === "doc" && view.path === item.path;
                            return (
                              <li key={item.path}>
                                <button
                                  type="button"
                                  onClick={() => openDoc(item.path)}
                                  className={`block w-full truncate rounded-md px-2 py-1 text-left text-[12px] transition-colors ${
                                    active
                                      ? "bg-[var(--accent-soft)] font-medium text-[var(--accent-ink)]"
                                      : "text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                                  }`}
                                  title={item.title}
                                >
                                  {item.title}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </nav>
        </div>
      </aside>

      <div className="min-w-0 flex-1 bg-[var(--bg-surface)] px-6 py-6 sm:px-10 sm:py-8">
        {treeError ? (
          <div className="max-w-lg py-4">
            <ErrorBanner
              variant="card"
              title="Could not load repository documentation"
              message={treeError}
              onRetry={() => {
                forceTreeRef.current = true;
                setTreeReloadNonce((n) => n + 1);
              }}
            />
          </div>
        ) : view?.kind === "category" && activeCategory ? (
          <div className="max-w-[78ch]">
            <div className="mb-6 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3 text-[12px] text-[var(--ink-muted)]">
              <nav aria-label="Breadcrumb" className="flex min-w-0 flex-wrap items-center gap-1">
                <button
                  type="button"
                  onClick={() => openDoc(overviewItem?.path || "index.md")}
                  className="font-mono hover:text-[var(--ink-primary)]"
                >
                  {meta.repository || selectedRepo}
                </button>
                <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                <span>Docs</span>
                <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                <span className="font-medium text-[var(--ink-primary)]">{activeCategory.title}</span>
              </nav>
              <div className="flex items-center gap-3">
                {meta.commit_sha && <span className="font-mono">{meta.commit_sha.slice(0, 8)}</span>}
                {formattedUpdated && <span>Updated {formattedUpdated}</span>}
                <button
                  type="button"
                  onClick={handleCopyLink}
                  aria-label="Copy link to category"
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11.5px] text-[var(--ink-muted)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                >
                  {copiedLink ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[var(--positive)]" />
                      <span className="text-[var(--positive)]">Copied</span>
                    </>
                  ) : (
                    <Link2 className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            <header className="mb-6">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h1 className="text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                  {activeCategory.title}
                </h1>
                <span className="tabular text-[12px] text-[var(--ink-muted)]">
                  {activeCategory.doc_count}{" "}
                  {activeCategory.doc_count === 1 ? "doc" : "docs"}
                  {activeCategory.file_count ? ` · ${activeCategory.file_count} files` : ""}
                </span>
              </div>
              {activeCategory.summary && (
                <p className="mt-1.5 text-[14px] leading-relaxed text-[var(--ink-secondary)]">
                  {activeCategory.summary}
                </p>
              )}
              <div className="mt-2 font-mono text-[11.5px] text-[var(--ink-muted)]">
                docs/{activeCategory.slug}/
              </div>
            </header>

            <div className="grid gap-3 sm:grid-cols-2">
              {(docsByCategory[activeCategory.slug] || []).map((item) => {
                const previewGlobs = item.globs.slice(0, 3);
                const extraGlobs = Math.max(0, item.globs.length - previewGlobs.length);
                return (
                  <button
                    key={item.path}
                    type="button"
                    onClick={() => openDoc(item.path)}
                    className="group flex flex-col justify-between rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4 text-left transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-canvas)]/50"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <h2 className="text-[13.5px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                          {item.title}
                        </h2>
                        <ArrowRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)] transition-transform group-hover:translate-x-0.5 group-hover:text-[var(--accent-ink)]" />
                      </div>
                      {item.summary && (
                        <p className="mt-1.5 line-clamp-2 text-[12.5px] leading-snug text-[var(--ink-secondary)]">
                          {item.summary}
                        </p>
                      )}
                    </div>
                    <div className="mt-3 space-y-2">
                      {previewGlobs.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {previewGlobs.map((glob) => (
                            <span
                              key={glob}
                              className="max-w-full truncate rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]"
                            >
                              {glob}
                            </span>
                          ))}
                          {extraGlobs > 0 && (
                            <span className="tabular rounded px-1 py-0.5 text-[10.5px] text-[var(--ink-muted)]">
                              +{extraGlobs}
                            </span>
                          )}
                        </div>
                      )}
                      <div className="flex items-center gap-2 text-[11px] text-[var(--ink-muted)] tabular">
                        {item.file_count != null && <span>{item.file_count} files</span>}
                        {item.file_count != null && <span aria-hidden="true">·</span>}
                        <span>{formatReadEstimate(item.character_count)}</span>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ) : docError ? (
          <div className="max-w-lg space-y-4 py-4">
            <ErrorBanner variant="card" title="Document not found" message={docError} />
            {overviewItem && (
              <button
                type="button"
                onClick={() => openDoc(overviewItem.path)}
                className={buttonSecondaryCls}
              >
                Back to overview
              </button>
            )}
          </div>
        ) : docLoading && !doc ? (
          <div
            className="max-w-[74ch] space-y-4 py-4"
            role="status"
            aria-label="Loading document"
          >
            <div className="roe-skeleton h-3.5 w-1/3 rounded" />
            <div className="roe-skeleton h-8 w-2/3 rounded" />
            <div className="space-y-2.5 pt-2">
              <div className="roe-skeleton h-4 w-full rounded" />
              <div className="roe-skeleton h-4 w-11/12 rounded" />
              <div className="roe-skeleton h-4 w-5/6 rounded" />
            </div>
            <div className="space-y-2.5 pt-3">
              <div className="roe-skeleton h-5 w-1/2 rounded" />
              <div className="roe-skeleton h-4 w-full rounded" />
              <div className="roe-skeleton h-4 w-4/5 rounded" />
            </div>
          </div>
        ) : doc ? (
          <article className="max-w-[74ch]">
            <header className="mb-6 border-b border-[var(--border-hairline)] pb-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[var(--ink-muted)]">
                <nav aria-label="Breadcrumb" className="flex min-w-0 flex-wrap items-center gap-1">
                  <button
                    type="button"
                    onClick={() => openDoc(overviewItem?.path || "index.md")}
                    className="font-mono hover:text-[var(--ink-primary)]"
                  >
                    {doc.repository}
                  </button>
                  <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                  {isOverviewDoc ? (
                    <span className="font-medium text-[var(--ink-primary)]">Overview</span>
                  ) : (
                    <>
                      <span>{sectionDisplayLabel(doc.section)}</span>
                      {currentDocCategorySlug && currentDocCategoryTitle && (
                        <>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                          <button
                            type="button"
                            onClick={() => openCategoryView(currentDocCategorySlug)}
                            className="hover:text-[var(--ink-primary)]"
                          >
                            {currentDocCategoryTitle}
                          </button>
                        </>
                      )}
                      <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate font-medium text-[var(--ink-primary)]">
                        {doc.title}
                      </span>
                    </>
                  )}
                </nav>
                <div className="flex items-center gap-3">
                  {(doc.commit_sha || meta.commit_sha) && (
                    <span className="font-mono">{(doc.commit_sha || meta.commit_sha)!.slice(0, 8)}</span>
                  )}
                  {formattedUpdated && <span>Updated {formattedUpdated}</span>}
                  <button
                    type="button"
                    onClick={handleCopyLink}
                    aria-label="Copy link to document"
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11.5px] text-[var(--ink-muted)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                  >
                    {copiedLink ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-[var(--positive)]" />
                        <span className="text-[var(--positive)]">Copied</span>
                      </>
                    ) : (
                      <Link2 className="h-3.5 w-3.5" />
                    )}
                  </button>
                  {canEditSettings && !editingDoc && (
                    <button
                      type="button"
                      onClick={handleStartEdit}
                      className={buttonSecondarySmCls}
                    >
                      <Pencil className="h-3 w-3" />
                      Edit
                    </button>
                  )}
                </div>
              </div>

              {doc.section === "docs" && (
                <div className="mt-3 space-y-2">
                  {doc.summary && (
                    <p className="text-[13px] leading-snug text-[var(--ink-secondary)]">
                      {doc.summary}
                    </p>
                  )}
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
                    <span className="font-mono">{doc.path}</span>
                    {doc.file_count != null && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="tabular">{doc.file_count} files</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="tabular">{formatReadEstimate(doc.character_count)}</span>
                  </div>
                  {currentDocGlobs.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      {visibleGlobs.map((glob) => (
                        <span
                          key={glob}
                          className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                        >
                          {glob}
                        </span>
                      ))}
                      {hiddenGlobCount > 0 && (
                        <button
                          type="button"
                          onClick={() => setShowAllGlobs(true)}
                          className="tabular rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-ink)] hover:bg-[var(--accent-soft)]"
                        >
                          +{hiddenGlobCount} more
                        </button>
                      )}
                      {showAllGlobs && currentDocGlobs.length > VISIBLE_GLOB_LIMIT && (
                        <button
                          type="button"
                          onClick={() => setShowAllGlobs(false)}
                          className="rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                        >
                          Show fewer
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}

              {isOverviewDoc && categories.length > 0 && (
                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] font-medium uppercase tracking-[0.03em] text-[var(--ink-muted)]">
                    Areas
                  </span>
                  {categories.map((cat) => (
                    <button
                      key={cat.slug}
                      type="button"
                      onClick={() => openCategoryView(cat.slug)}
                      title={cat.summary || cat.title}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[11.5px] font-medium text-[var(--ink-secondary)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-surface)] hover:text-[var(--ink-primary)]"
                    >
                      <span>{cat.title}</span>
                      <span className="tabular text-[10.5px] text-[var(--ink-muted)]">
                        {cat.doc_count}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </header>

            {editNotice && (
              <div className="mb-4">
                <StatusPill kind={editNotice.kind}>{editNotice.text}</StatusPill>
              </div>
            )}

            {editingDoc ? (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2">
                  <SegmentedControl<"edit" | "preview">
                    ariaLabel="Markdown editor mode"
                    value={previewDraft ? "preview" : "edit"}
                    onChange={(next) => setPreviewDraft(next === "preview")}
                    options={[
                      { value: "edit", label: "Edit Markdown" },
                      { value: "preview", label: "Preview" },
                    ]}
                  />
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={savingDoc}
                      onClick={() => {
                        setEditingDoc(false);
                        setPreviewDraft(false);
                        setEditNotice(null);
                      }}
                      className={buttonSecondaryCls}
                    >
                      <X className="h-3.5 w-3.5" />
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={savingDoc}
                      onClick={() => void handleSaveDoc()}
                      className={buttonPrimaryCls}
                    >
                      <Save className="h-3.5 w-3.5" />
                      {savingDoc ? "Saving…" : "Save changes"}
                    </button>
                  </div>
                </div>
                {previewDraft ? (
                  <div className="kb-prose rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5">
                    <ReactMarkdown
                      remarkPlugins={[remarkGfm]}
                      components={{
                        a({ href, children, ...rest }) {
                          const rawHref = typeof href === "string" ? href.trim() : "";
                          if (isSafeExternalHref(rawHref)) {
                            return (
                              <a href={rawHref} target="_blank" rel="noopener noreferrer" {...rest}>
                                {children}
                              </a>
                            );
                          }
                          return <span>{children}</span>;
                        },
                      }}
                    >
                      {draftContent}
                    </ReactMarkdown>
                  </div>
                ) : (
                  <textarea
                    value={draftContent}
                    onChange={(e) => setDraftContent(e.target.value)}
                    rows={24}
                    spellCheck={false}
                    aria-label={`Edit ${doc.path}`}
                    className={`w-full font-mono text-[12.5px] leading-relaxed ${textareaCls}`}
                  />
                )}
              </div>
            ) : doc.content.trim() ? (
            <div className="kb-prose">
              <ReactMarkdown
                remarkPlugins={[remarkGfm]}
                components={{
                  h2({ node, children, ...rest }) {
                    const line = node?.position?.start?.line;
                    const id =
                      (line !== undefined ? headings.idByLine.get(line) : undefined) ||
                      slugifyHeading(flattenText(children));
                    return (
                      <h2 id={id} {...rest}>
                        {children}
                      </h2>
                    );
                  },
                  h3({ node, children, ...rest }) {
                    const line = node?.position?.start?.line;
                    const id =
                      (line !== undefined ? headings.idByLine.get(line) : undefined) ||
                      slugifyHeading(flattenText(children));
                    return (
                      <h3 id={id} {...rest}>
                        {children}
                      </h3>
                    );
                  },
                  table({ children, ...rest }) {
                    return (
                      <div className="my-4 overflow-x-auto">
                        <table {...rest}>{children}</table>
                      </div>
                    );
                  },
                  a({ href, children, ...rest }) {
                    const rawHref = typeof href === "string" ? href.trim() : "";
                    if (rawHref.startsWith("#")) {
                      const rawTarget = rawHref.slice(1);
                      return (
                        <InMarkdownLinkContext.Provider value={true}>
                          <a
                            href={rawHref}
                            onClick={(e) => {
                              e.preventDefault();
                              let decoded = rawTarget;
                              try {
                                decoded = decodeURIComponent(rawTarget);
                              } catch {
                                decoded = rawTarget;
                              }
                              const el =
                                document.getElementById(decoded) ||
                                document.getElementById(slugifyHeading(decoded));
                              if (el) {
                                el.scrollIntoView({ behavior: "smooth", block: "start" });
                                setActiveHeadingId(el.id);
                                writeUrlState(selectedRepo, { kind: "doc", path: doc.path }, el.id, "push");
                              }
                            }}
                            {...rest}
                          >
                            {children}
                          </a>
                        </InMarkdownLinkContext.Provider>
                      );
                    }
                    const relTarget = resolveRelativeKbHref(doc.path, rawHref);
                    if (relTarget) {
                      const params = new URLSearchParams({
                        repo: selectedRepo,
                        path: relTarget.path,
                      });
                      const displayHref = `?${params.toString()}${
                        relTarget.hash ? `#${encodeURIComponent(relTarget.hash)}` : ""
                      }`;
                      return (
                        <InMarkdownLinkContext.Provider value={true}>
                          <a
                            href={displayHref}
                            onClick={(e) => {
                              if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
                                return;
                              }
                              e.preventDefault();
                              openDoc(relTarget.path, relTarget.hash);
                            }}
                            {...rest}
                          >
                            {children}
                          </a>
                        </InMarkdownLinkContext.Provider>
                      );
                    }
                    if (isSafeExternalHref(rawHref)) {
                      return (
                        <InMarkdownLinkContext.Provider value={true}>
                          <a href={rawHref} target="_blank" rel="noopener noreferrer" {...rest}>
                            {children}
                          </a>
                        </InMarkdownLinkContext.Provider>
                      );
                    }
                    return <span>{children}</span>;
                  },
                  pre({ node, children, ...rest }) {
                    const first = node?.children?.[0];
                    if (first && first.type === "element" && first.tagName === "code") {
                      const rawCls = first.properties?.className;
                      const classes: string[] = Array.isArray(rawCls)
                        ? rawCls.map(String)
                        : rawCls
                          ? String(rawCls).split(/\s+/)
                          : [];
                      if (classes.some((c) => /^language-mermaid$/i.test(c))) {
                        const hastText = (first.children || [])
                          .map((c) => (c.type === "text" ? c.value : ""))
                          .join("");
                        const raw = (hastText || flattenText(children)).replace(/\n$/, "");
                        return <MermaidBlock code={raw} />;
                      }
                    }
                    return <pre {...rest}>{children}</pre>;
                  },
                  code({ className, children, ...rest }) {
                    return (
                      <LinkedInlineCode
                        repository={doc.repository}
                        commitSha={doc.commit_sha || meta.commit_sha}
                        className={className}
                        {...rest}
                      >
                        {children}
                      </LinkedInlineCode>
                    );
                  },
                }}
              >
                {doc.content}
              </ReactMarkdown>
            </div>
            ) : (
              <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-5 py-6">
                <h2 className="text-[14px] font-semibold text-[var(--ink-primary)]">
                  Document content unavailable
                </h2>
                <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
                  This page has no generated Markdown in the current snapshot. Trigger a knowledge
                  base refresh from Settings to regenerate it.
                </p>
              </div>
            )}

            {(adjacentDocs.prev || adjacentDocs.next) && (
              <nav
                aria-label="Adjacent documents"
                className="mt-10 grid gap-3 border-t border-[var(--border-hairline)] pt-5 sm:grid-cols-2"
              >
                {adjacentDocs.prev ? (
                  <button
                    type="button"
                    onClick={() => openDoc(adjacentDocs.prev!.path)}
                    className="group flex flex-col items-start rounded-md border border-[var(--border-hairline)] p-3.5 text-left transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-canvas)]/50"
                  >
                    <span className="flex items-center gap-1 text-[11px] font-medium text-[var(--ink-muted)]">
                      <ArrowLeft className="h-3 w-3" />
                      Previous
                      {adjacentDocs.prev.category_title && ` · ${adjacentDocs.prev.category_title}`}
                    </span>
                    <span className="mt-1 line-clamp-1 text-[13px] font-medium text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                      {adjacentDocs.prev.section === "overview" ? "Overview" : adjacentDocs.prev.title}
                    </span>
                  </button>
                ) : (
                  <div />
                )}
                {adjacentDocs.next ? (
                  <button
                    type="button"
                    onClick={() => openDoc(adjacentDocs.next!.path)}
                    className="group flex flex-col items-end rounded-md border border-[var(--border-hairline)] p-3.5 text-right transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-canvas)]/50"
                  >
                    <span className="flex items-center gap-1 text-[11px] font-medium text-[var(--ink-muted)]">
                      {adjacentDocs.next.category_title && `${adjacentDocs.next.category_title} · `}
                      Next
                      <ArrowRight className="h-3 w-3" />
                    </span>
                    <span className="mt-1 line-clamp-1 text-[13px] font-medium text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                      {adjacentDocs.next.section === "overview" ? "Overview" : adjacentDocs.next.title}
                    </span>
                  </button>
                ) : (
                  <div />
                )}
              </nav>
            )}
          </article>
        ) : null}
      </div>

      {showToc && (
        <aside
          aria-label="On this page"
          className="hidden w-[224px] shrink-0 border-l border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:block"
        >
          <div className="sticky top-0 max-h-screen overflow-y-auto px-4 py-7">
            <div className="mb-2.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)]">
              On this page
            </div>
            <ul className="space-y-1 border-l border-[var(--border-hairline)] text-[12px]">
              {headings.items.map((h) => {
                const isActive = activeHeadingId === h.id;
                return (
                  <li key={h.id}>
                    <a
                      href={`#${encodeURIComponent(h.id)}`}
                      onClick={(e) => {
                        e.preventDefault();
                        const el = document.getElementById(h.id);
                        if (el) {
                          el.scrollIntoView({ behavior: "smooth", block: "start" });
                          setActiveHeadingId(h.id);
                          if (doc) {
                            writeUrlState(selectedRepo, { kind: "doc", path: doc.path }, h.id, "push");
                          }
                        }
                      }}
                      className={`-ml-px block border-l py-0.5 leading-snug transition-colors ${
                        h.level === 3 ? "pl-5 text-[11.5px]" : "pl-3"
                      } ${
                        isActive
                          ? "border-[var(--accent)] font-medium text-[var(--accent-ink)]"
                          : "border-transparent text-[var(--ink-muted)] hover:border-[var(--border-strong)] hover:text-[var(--ink-primary)]"
                      }`}
                    >
                      {h.text}
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>
        </aside>
      )}
    </div>
  );
}

export default function KnowledgeBasePage() {
  return (
    <Suspense fallback={<RoePageLoader label="Loading knowledge base" />}>
      <KnowledgeBaseContent />
    </Suspense>
  );
}
