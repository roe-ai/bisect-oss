"use client";

import { Building2, KeyRound, ShieldCheck, Sparkles, User } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

import { RoePageLoader } from "@/components/loading";
import { RoeLogo } from "@/components/roe-logo";
import type { AuthState } from "@/lib/types";

const ERROR_COPY: Record<string, string> = {
  not_org_member: "Your GitHub account is not an active member of this organization.",
  oauth_denied: "GitHub sign-in was canceled before completion.",
  invalid_state: "Your sign-in session expired. Please try again.",
  oauth_failed: "GitHub authentication failed. Check server OAuth configuration and retry.",
};

function safeNext(raw: string | null, fallback = "/analytics"): string {
  if (!raw || !raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
    return fallback;
  }
  return raw;
}

export function AuthEntryCard({ mode = "login" }: { mode?: "login" | "signup" }) {
  const params = useSearchParams();
  const defaultNext = mode === "signup" ? "/onboarding" : "/analytics";
  const nextPath = safeNext(params.get("next"), defaultNext);
  const errorKey = params.get("error");
  const [auth, setAuth] = useState<AuthState | null>(null);

  useEffect(() => {
    fetch("/api/auth/me", { credentials: "same-origin", cache: "no-store" })
      .then((r) => (r.ok ? (r.json() as Promise<AuthState>) : null))
      .then((state) => {
        if (!state) return;
        setAuth(state);
        if (!state.auth_required || state.authenticated) {
          if (
            state.deployment_mode === "saas" &&
            state.authenticated &&
            (!Array.isArray(state.orgs) || state.orgs.length === 0)
          ) {
            window.location.replace("/onboarding");
            return;
          }
          window.location.replace(nextPath);
        }
      })
      .catch(() => setAuth(null));
  }, [nextPath]);

  const errorMessage = errorKey ? ERROR_COPY[errorKey] || "Unable to complete sign-in." : null;
  const orgLabel = auth?.org?.trim() || null;
  const agyEnabled = Boolean(auth?.agy_enabled);
  const isSaas = auth?.deployment_mode === "saas";
  const isFreeCloud = isSaas && !auth?.billing_enabled;
  const showSetupLink =
    !agyEnabled &&
    !isSaas &&
    auth?.setup_complete === false &&
    (!auth.auth_required || Boolean(auth.misconfigured));
  const loginHref = `/api/auth/login?next=${encodeURIComponent(nextPath)}`;

  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] px-4 py-10">
      <div className="w-full max-w-[440px] rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-7 shadow-xs">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 text-[17px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
            <RoeLogo className="h-[22px] w-auto shrink-0" />
            <span>bisect</span>
          </div>
          {isFreeCloud && (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 ring-1 ring-emerald-200/80">
              <Sparkles className="h-3 w-3" />
              100% Free · BYOK
            </span>
          )}
        </div>

        <h1 className="mt-5 text-[19px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
          {isSaas
            ? mode === "signup"
              ? "Create your free Bisect account"
              : "Sign in or get started free"
            : "Sign in to continue"}
        </h1>
        <p className="mt-1.5 text-[13.5px] leading-relaxed text-[var(--ink-secondary)]">
          {isSaas ? (
            "Connect your personal GitHub account or any GitHub organization, bring your own Gemini, Claude, or OpenAI API key, and get automated PR reviews in 2 minutes."
          ) : orgLabel ? (
            <>
              Access is restricted to active members of the{" "}
              <span className="font-mono text-[12.5px] text-[var(--ink-primary)]">{orgLabel}</span>{" "}
              GitHub organization.
            </>
          ) : (
            "Access is restricted to active members of your GitHub organization."
          )}
        </p>

        {isSaas && (
          <ol className="mt-5 space-y-2.5 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 text-[12.5px] text-[var(--ink-secondary)]">
            <li className="flex items-start gap-2.5">
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[11px] font-semibold text-[var(--accent-ink)]">
                1
              </span>
              <span>
                <strong className="font-semibold text-[var(--ink-primary)]">
                  Continue with GitHub
                </strong>{" "}
                — no password or credit card required.
              </span>
            </li>
            <li className="flex items-start gap-2.5">
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[11px] font-semibold text-[var(--accent-ink)]">
                2
              </span>
              <span>
                <strong className="font-semibold text-[var(--ink-primary)]">
                  Install the GitHub App
                </strong>{" "}
                — works for solo personal accounts &amp; team organizations; pick exactly which repos to connect.
              </span>
            </li>
            <li className="flex items-start gap-2.5">
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[11px] font-semibold text-[var(--accent-ink)]">
                3
              </span>
              <span>
                <strong className="font-semibold text-[var(--ink-primary)]">
                  Add your API key
                </strong>{" "}
                — Google Gemini, Anthropic Claude, or OpenAI with 0% token markup.
              </span>
            </li>
          </ol>
        )}

        {auth?.misconfigured && (
          <div
            role="alert"
            className="mt-4 rounded-md border border-[#fedf89] bg-[var(--p1-soft)] px-3 py-2 text-[12.5px] text-[var(--p1)]"
          >
            Server OAuth credentials or session secret are not configured yet.
            {showSetupLink && (
              <>
                {" "}
                <Link href="/setup" className="font-medium underline">
                  Open the setup wizard
                </Link>
              </>
            )}
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="mt-4 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3 py-2 text-[12.5px] text-[var(--p0)]"
          >
            {errorMessage}
          </div>
        )}

        <a
          href={loginHref}
          className="mt-5 flex w-full items-center justify-center gap-2 rounded-md bg-[var(--ink-primary)] px-4 py-2.5 text-[13.5px] font-medium text-white transition-opacity hover:opacity-90"
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            fill="currentColor"
            className="h-4 w-4 shrink-0"
          >
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
          </svg>
          {isSaas && mode === "signup" ? "Sign up with GitHub" : "Continue with GitHub"}
        </a>

        {isSaas && (
          <div className="mt-4 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
            <span className="inline-flex items-center gap-1">
              <User className="h-3 w-3" /> Personal repos
            </span>
            <span className="inline-flex items-center gap-1">
              <Building2 className="h-3 w-3" /> Organizations
            </span>
            <span className="inline-flex items-center gap-1">
              <KeyRound className="h-3 w-3" /> Encrypted BYOK
            </span>
          </div>
        )}

        <div className="mt-5 flex items-center gap-2 border-t border-[var(--border-hairline)] pt-4 text-[11.5px] text-[var(--ink-muted)]">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
          <span>
            {isSaas
              ? "Personal & org GitHub sign-in · Encrypted BYOK · HttpOnly signed session"
              : "Verified via GitHub org membership · HttpOnly signed session"}
          </span>
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<RoePageLoader fullScreen label="Loading sign-in" />}>
      <AuthEntryCard mode="login" />
    </Suspense>
  );
}
