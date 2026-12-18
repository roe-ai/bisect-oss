"use client";

import { createContext, useContext } from "react";

import type {
  AuthState,
  DeploymentMode,
  InstallationCapabilities,
  OrgSummary,
} from "@/lib/types";

export interface AuthContextValue {
  auth: AuthState | null;
  isAdmin: boolean;
  canEditSettings: boolean;
  agyEnabled: boolean;
  billingEnabled: boolean;
  deploymentMode: DeploymentMode;
  orgs: OrgSummary[];
  activeOrg: OrgSummary | null;
  activeCapabilities: InstallationCapabilities | null;
  setupComplete: boolean;
  githubAppInstallUrl: string | null;
  switchingOrg: boolean;
  refreshAuth: (opts?: { force?: boolean }) => Promise<void>;
  switchOrg: (orgId: number) => Promise<void>;
}

const noop = async (_opts?: { force?: boolean }) => {};
const noopSwitchOrg = async (_orgId: number) => {};

export const AuthContext = createContext<AuthContextValue>({
  auth: null,
  isAdmin: false,
  canEditSettings: false,
  agyEnabled: false,
  billingEnabled: false,
  deploymentMode: "self_hosted",
  orgs: [],
  activeOrg: null,
  activeCapabilities: null,
  setupComplete: true,
  githubAppInstallUrl: null,
  switchingOrg: false,
  refreshAuth: noop,
  switchOrg: noopSwitchOrg,
});

export function deriveAuthPermissions(auth: AuthState | null): {
  isAdmin: boolean;
  canEditSettings: boolean;
  agyEnabled: boolean;
  billingEnabled: boolean;
  deploymentMode: DeploymentMode;
  orgs: OrgSummary[];
  activeOrg: OrgSummary | null;
  activeCapabilities: InstallationCapabilities | null;
  setupComplete: boolean;
  githubAppInstallUrl: string | null;
} {
  if (!auth) {
    return {
      isAdmin: false,
      canEditSettings: false,
      agyEnabled: false,
      billingEnabled: false,
      deploymentMode: "self_hosted",
      orgs: [],
      activeOrg: null,
      activeCapabilities: null,
      setupComplete: true,
      githubAppInstallUrl: null,
    };
  }
  const orgs = Array.isArray(auth.orgs) ? auth.orgs : [];
  const activeOrg = auth.active_org ?? null;
  const activeCapabilities = activeOrg?.capabilities ?? null;
  const isAdmin =
    typeof auth.is_admin === "boolean"
      ? auth.is_admin
      : Boolean(
          auth.authenticated &&
            (activeOrg?.role?.toLowerCase() === "admin" ||
              auth.user?.role?.toLowerCase() === "admin")
        );
  const canEditSettings =
    typeof auth.can_edit_settings === "boolean"
      ? auth.can_edit_settings
      : !auth.auth_required || isAdmin;
  const agyEnabled = Boolean(auth.agy_enabled);
  const billingEnabled = Boolean(auth.billing_enabled);
  const deploymentMode: DeploymentMode =
    auth.deployment_mode === "saas" ? "saas" : "self_hosted";
  // Default to true when absent so existing backends & Roe AI never redirect to /setup.
  const setupComplete =
    typeof auth.setup_complete === "boolean" ? auth.setup_complete : true;
  const githubAppInstallUrl =
    typeof auth.github_app_install_url === "string" &&
    auth.github_app_install_url.trim().length > 0
      ? auth.github_app_install_url.trim()
      : null;
  return {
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
  };
}

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}
