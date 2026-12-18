"use client";

import {
  Activity,
  BarChart3,
  BookOpen,
  Bug,
  Coins,
  FlaskConical,
  Gauge,
  GitPullRequest,
  LogOut,
  Menu,
  Plug,
  Scale,
  Search,
  Settings,
  ShieldAlert,
  Sparkles,
  Users,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { AuthContext, deriveAuthPermissions } from "@/components/auth-context";
import { CommandPalette } from "@/components/command-palette";
import { RoePageLoader } from "@/components/loading";
import { OrgSwitcher } from "@/components/org-switcher";
import { RoeLogo } from "@/components/roe-logo";
import {
  apiFetch,
  getActiveOrgHeader,
  invalidateApiCache,
  prefetchRouteData,
  setActiveOrgHeader,
} from "@/lib/api";
import type { AuthState, HealthInfo, OrgSummary } from "@/lib/types";

type NavItem = {
  href: string;
  label: string;
  icon: typeof BarChart3;
  exact: boolean;
  agyOnly?: boolean;
};

const NAV_GROUPS: Array<{ items: NavItem[] }> = [
  {
    items: [
      { href: "/analytics", label: "Overview", icon: BarChart3, exact: true },
      { href: "/analytics/bugs", label: "Bugs caught", icon: Bug, exact: false },
      { href: "/analytics/users", label: "GitHub users", icon: Users, exact: false },
      { href: "/analytics/usage", label: "Usage and spend", icon: Coins, exact: false },
    ],
  },
  {
    items: [
      { href: "/pulls", label: "Code reviews", icon: GitPullRequest, exact: false },
      { href: "/security", label: "Security", icon: ShieldAlert, exact: false },
      { href: "/ci-tests", label: "CI/CD & Tests", icon: Gauge, exact: false },
      { href: "/kb", label: "Knowledge base", icon: BookOpen, exact: false },
      { href: "/rules", label: "Rules", icon: Scale, exact: false },
      { href: "/evals", label: "Backtests", icon: FlaskConical, exact: false, agyOnly: true },
    ],
  },
  {
    items: [
      { href: "/mcp", label: "Connect MCP", icon: Plug, exact: false },
      { href: "/changelog", label: "Changelog", icon: Sparkles, exact: false, agyOnly: true },
      { href: "/settings", label: "Settings", icon: Settings, exact: false },
    ],
  },
];

function reconcileActiveOrgState(
  state: AuthState | null,
  requestedOrgId: number | null
): AuthState | null {
  if (!state) return null;
  // When auth is disabled, /api/auth/me has no session cookie to remember the
  // active org and falls back to orgs[0] unless X-Bisect-Org is honored server-side.
  // Preserve the client-selected org as long as it still exists in state.orgs.
  if (!state.auth_required && requestedOrgId !== null && Array.isArray(state.orgs)) {
    const matched = state.orgs.find((org) => org.id === requestedOrgId);
    if (matched && state.active_org?.id !== matched.id) {
      return {
        ...state,
        org: matched.github_login,
        active_org: matched,
      };
    }
  }
  return state;
}

function isFullAuthState(
  res: Partial<AuthState> | null | undefined
): res is AuthState {
  return (
    Boolean(res) &&
    typeof res?.auth_required === "boolean" &&
    typeof res?.authenticated === "boolean" &&
    typeof res?.org === "string" &&
    res?.active_org !== undefined
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const isLoginOrSetupRoute =
    pathname === "/login" ||
    pathname === "/signup" ||
    pathname === "/setup" ||
    pathname.startsWith("/setup/");
  const isOnboardingRoute =
    pathname === "/onboarding" || pathname.startsWith("/onboarding/");
  const isBypassChromeRoute = isLoginOrSetupRoute || isOnboardingRoute;
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [authChecked, setAuthChecked] = useState(isLoginOrSetupRoute);
  const [switchingOrg, setSwitchingOrg] = useState(false);
  const [orgEpoch, setOrgEpoch] = useState(0);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const mountedRef = useRef(true);
  const pathnameRef = useRef(pathname);
  pathnameRef.current = pathname;
  const authCtrlRef = useRef<AbortController | null>(null);
  const authInFlightRef = useRef<Promise<void> | null>(null);
  const lastAuthFetchedAtRef = useRef<number>(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      authCtrlRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (isBypassChromeRoute) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isBypassChromeRoute]);

  const refreshAuth = useCallback(async (opts?: { force?: boolean }) => {
    const force = Boolean(opts?.force);
    const AUTH_FRESH_MS = 60_000;
    if (!force) {
      if (authInFlightRef.current) {
        return authInFlightRef.current;
      }
      if (lastAuthFetchedAtRef.current > 0 && Date.now() - lastAuthFetchedAtRef.current < AUTH_FRESH_MS) {
        return;
      }
    }
    authCtrlRef.current?.abort();
    const ctrl = new AbortController();
    authCtrlRef.current = ctrl;
    const timer = window.setTimeout(() => ctrl.abort(), 10_000);
    let run: Promise<void> | null = null;
    run = (async () => {
      try {
        const requestedOrgId = getActiveOrgHeader();
        const headers =
          requestedOrgId !== null ? { "X-Bisect-Org": String(requestedOrgId) } : undefined;
        const r = await fetch("/api/auth/me", {
          credentials: "same-origin",
          cache: "no-store",
          headers,
          signal: ctrl.signal,
        });
        const rawState = r.ok ? ((await r.json()) as AuthState) : null;
        if (!mountedRef.current || ctrl.signal.aborted) return;
        const state = reconcileActiveOrgState(rawState, getActiveOrgHeader() ?? requestedOrgId);
        setActiveOrgHeader(state?.active_org?.id ?? null);
        setAuth(state);
        if (state) {
          lastAuthFetchedAtRef.current = Date.now();
        }

        if (state) {
          const currentPath = pathnameRef.current;
          const onExemptPath =
            currentPath === "/login" ||
            currentPath === "/signup" ||
            currentPath === "/setup" ||
            currentPath.startsWith("/setup/") ||
            currentPath === "/onboarding" ||
            currentPath.startsWith("/onboarding/");
          const derived = deriveAuthPermissions(state);
          const shouldRedirectToSetup =
            !onExemptPath &&
            !derived.agyEnabled &&
            derived.deploymentMode === "self_hosted" &&
            derived.setupComplete === false &&
            (derived.isAdmin || !state.auth_required || Boolean(state.misconfigured));

          if (shouldRedirectToSetup) {
            window.location.replace("/setup");
            return;
          }
          if (state.auth_required && !state.authenticated) {
            const next = encodeURIComponent(window.location.pathname + window.location.search);
            window.location.replace(`/login?next=${next}`);
            return;
          }
          const shouldRedirectToOnboarding =
            !onExemptPath &&
            derived.deploymentMode === "saas" &&
            state.authenticated &&
            derived.orgs.length === 0;

          if (shouldRedirectToOnboarding) {
            window.location.replace("/onboarding");
            return;
          }
        }
        setAuthChecked(true);
      } catch {
        if (mountedRef.current && authCtrlRef.current === ctrl) {
          setAuthChecked(true);
        }
      } finally {
        window.clearTimeout(timer);
        if (authCtrlRef.current === ctrl) {
          authCtrlRef.current = null;
        }
        if (authInFlightRef.current === run) {
          authInFlightRef.current = null;
        }
      }
    })();
    authInFlightRef.current = run;
    return run;
  }, []);

  const switchOrg = useCallback(
    async (orgId: number) => {
      setSwitchingOrg(true);
      try {
        const res = await apiFetch<Partial<AuthState> & { active_org?: OrgSummary | null }>(
          "/api/auth/active-org",
          {
            method: "POST",
            body: JSON.stringify({ org_id: orgId }),
          }
        );
        const nextOrgId = res?.active_org?.id ?? orgId;
        setActiveOrgHeader(nextOrgId);
        invalidateApiCache();
        if (isFullAuthState(res)) {
          authCtrlRef.current?.abort();
          if (mountedRef.current) {
            setAuth(res);
            lastAuthFetchedAtRef.current = Date.now();
            setAuthChecked(true);
          }
        } else {
          await refreshAuth({ force: true });
        }
        if (mountedRef.current) {
          setOrgEpoch((prev) => prev + 1);
        }
      } finally {
        if (mountedRef.current) {
          setSwitchingOrg(false);
        }
      }
    },
    [refreshAuth]
  );

  useEffect(() => {
    if (isLoginOrSetupRoute) {
      setAuthChecked(true);
      return;
    }
    if (
      !auth ||
      (!isOnboardingRoute &&
        auth.deployment_mode === "saas" &&
        auth.authenticated &&
        (!Array.isArray(auth.orgs) || auth.orgs.length === 0))
    ) {
      setAuthChecked(false);
    }
    void refreshAuth({ force: true });
    // Re-check auth when entering or leaving a chrome-bypass route (/login, /setup, /onboarding).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isLoginOrSetupRoute, isOnboardingRoute, refreshAuth]);

  useEffect(() => {
    if (isBypassChromeRoute) return;
    let active = true;
    apiFetch<HealthInfo>("/healthz")
      .then((h) => {
        if (active) setHealth(h);
      })
      .catch(() => {
        if (active) setHealth(null);
      });
    return () => {
      active = false;
    };
  }, [isBypassChromeRoute, orgEpoch]);

  const {
    isAdmin,
    canEditSettings,
    agyEnabled,
    billingEnabled,
    deploymentMode,
    orgs,
    activeOrg,
    activeCapabilities,
    setupComplete,
    githubAppInstallUrl,
  } = useMemo(() => deriveAuthPermissions(auth), [auth]);

  const authContextValue = useMemo(
    () => ({
      auth,
      isAdmin,
      canEditSettings,
      agyEnabled,
      billingEnabled,
      deploymentMode,
      orgs,
      activeOrg,
      activeCapabilities,
      setupComplete,
      githubAppInstallUrl,
      switchingOrg,
      refreshAuth,
      switchOrg,
    }),
    [
      auth,
      isAdmin,
      canEditSettings,
      agyEnabled,
      billingEnabled,
      deploymentMode,
      orgs,
      activeOrg,
      activeCapabilities,
      setupComplete,
      githubAppInstallUrl,
      switchingOrg,
      refreshAuth,
      switchOrg,
    ]
  );
  const visibleNavGroups = useMemo(
    () =>
      NAV_GROUPS.map((group) => ({
        items: group.items.filter((item) => agyEnabled || !item.agyOnly),
      })).filter((group) => group.items.length > 0),
    [agyEnabled]
  );

  async function handleSignOut() {
    lastAuthFetchedAtRef.current = 0;
    authInFlightRef.current = null;
    setActiveOrgHeader(null);
    invalidateApiCache();
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
    window.location.replace("/login");
  }

  if (isLoginOrSetupRoute) {
    return <>{children}</>;
  }

  if (!authChecked) {
    return <RoePageLoader label="Checking session" fullScreen />;
  }

  if (isOnboardingRoute) {
    return (
      <AuthContext.Provider value={authContextValue}>
        {children}
      </AuthContext.Provider>
    );
  }

  const navContent = (
    <div className="flex h-full flex-col justify-between">
      <div>
        <div className="flex h-14 items-center justify-between border-b border-[var(--border-hairline)] px-4">
          <Link href="/analytics" className="flex items-center gap-2 text-[15px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
            <RoeLogo className="h-[18px] w-auto shrink-0" />
            <span>bisect</span>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded p-1 text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <OrgSwitcher onSwitched={() => setMobileOpen(false)} />

        <div className="px-2.5 pt-3">
          <button
            type="button"
            onClick={() => {
              setMobileOpen(false);
              setPaletteOpen(true);
            }}
            className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--ink-muted)] transition-colors hover:border-[var(--border-hover)] hover:text-[var(--ink-primary)]"
          >
            <span className="inline-flex items-center gap-2">
              <Search className="h-3.5 w-3.5" />
              <span>Jump to…</span>
            </span>
            <kbd className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1 py-0.2 font-mono text-[10px]">
              ⌘K
            </kbd>
          </button>
        </div>

        <nav className="space-y-5 px-2.5 py-4" aria-label="Primary">
          {visibleNavGroups.map((group, gi) => (
            <ul key={gi} className={gi > 0 ? "space-y-0.5 border-t border-[var(--border-hairline)] pt-4" : "space-y-0.5"}>
              {group.items.map((item) => {
                const active = item.exact ? pathname === item.href : pathname.startsWith(item.href);
                const Icon = item.icon;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={() => setMobileOpen(false)}
                      onMouseEnter={() => prefetchRouteData(item.href)}
                      onFocus={() => prefetchRouteData(item.href)}
                      className={`flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13.5px] transition-colors ${
                        active
                          ? "bg-[var(--bg-surface)] font-medium text-[var(--ink-primary)] ring-1 ring-[var(--border-hairline)]"
                          : "text-[var(--ink-secondary)] hover:bg-[#e8ecf1] hover:text-[var(--ink-primary)]"
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active ? "text-[var(--accent)]" : "text-[var(--ink-muted)]"
                        }`}
                        strokeWidth={1.75}
                      />
                      {item.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          ))}
        </nav>
      </div>

      <div className="border-t border-[var(--border-hairline)] px-4 py-3 text-[12px] text-[var(--ink-secondary)]">
        {auth?.authenticated && auth.user && (
          <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-2.5">
            <div className="flex min-w-0 items-center gap-2">
              {auth.user.avatar_url ? (
                // eslint-disable-next-line @next/next/no-img-element
                <img
                  src={auth.user.avatar_url}
                  alt={auth.user.login}
                  className="h-5 w-5 shrink-0 rounded-full border border-[var(--border-hairline)]"
                />
              ) : null}
              <div className="min-w-0">
                <div className="truncate font-mono text-[11.5px] font-medium leading-tight text-[var(--ink-primary)]">
                  @{auth.user.login}
                </div>
                <div className="mt-0.5 text-[10.5px] leading-tight text-[var(--ink-muted)]">
                  {activeOrg?.account_type === "User"
                    ? "Personal owner"
                    : auth.user.admin_reason === "admin_team"
                      ? "Team admin"
                      : isAdmin
                        ? "Org admin"
                        : "Org member"}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="rounded p-1 text-[var(--ink-muted)] transition-colors hover:bg-[#e8ecf1] hover:text-[var(--ink-primary)]"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" strokeWidth={1.75} />
            </button>
          </div>
        )}
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <Activity
              className={`h-3.5 w-3.5 shrink-0 ${health ? "text-[var(--accent)]" : "text-[var(--p0)]"}`}
              strokeWidth={2}
            />
            <span className="truncate font-medium text-[var(--ink-primary)]">
              {health
                ? agyEnabled && health.backend
                  ? `API online (${health.backend})`
                  : "API online"
                : "API unreachable"}
            </span>
          </div>
          {health?.version &&
            (agyEnabled ? (
              <Link
                href="/changelog"
                onClick={() => setMobileOpen(false)}
                title="View release changelog"
                className="shrink-0 rounded-full bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--accent-ink)] hover:underline"
              >
                v{health.version}
              </Link>
            ) : (
              <span className="shrink-0 rounded-full bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--accent-ink)]">
                v{health.version}
              </span>
            ))}
        </div>
        {health && (
          <div className="mt-1 flex items-center justify-between gap-2 text-[11.5px] text-[var(--ink-muted)]">
            <span className="truncate font-mono">{health.review_model}</span>
            {agyEnabled && (
              <span className="shrink-0">
                {health.auth_scope === "personal" ? "Single-user" : "Org scope"}
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );

  return (
    <AuthContext.Provider value={authContextValue}>
      <div className="flex min-h-screen bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
      <aside className="hidden w-[224px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-sidebar)] lg:block">
        <div className="sticky top-0 h-screen">{navContent}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="w-[240px] border-r border-[var(--border-hairline)] bg-[var(--bg-sidebar)]">
            {navContent}
          </div>
          <button
            type="button"
            className="flex-1 bg-black/25"
            aria-label="Dismiss navigation overlay"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex h-12 items-center gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-4 lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="rounded p-1.5 text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)]"
            aria-label="Open navigation"
          >
            <Menu className="h-4 w-4" />
          </button>
          <Link href="/analytics" className="flex items-center gap-2 text-sm font-semibold tracking-[-0.02em]">
            <RoeLogo className="h-[16px] w-auto shrink-0" />
            <span>bisect</span>
          </Link>
        </div>
        <main key={orgEpoch} className="min-w-0 flex-1">{children}</main>
      </div>
    </div>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </AuthContext.Provider>
  );
}
