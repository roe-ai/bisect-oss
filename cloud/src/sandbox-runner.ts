import { Files } from "@cloudflare/sandbox";
import { DurableObject } from "cloudflare:workers";
import type { BisectCloudEnv, SandboxVerifyRequest, SandboxVerifyResult } from "./types";

const SANDBOX_INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000;

export const ALLOWED_SANDBOX_BINS = new Set<string>([
  "pytest",
  "ruff",
  "mypy",
  "uv",
  "python",
  "python3",
  "npm",
  "npx",
  "pnpm",
  "yarn",
  "node",
  "vitest",
  "jest",
  "tsc",
  "eslint",
  "cargo",
  "go",
  "golangci-lint",
  "bundle",
  "rspec",
  "dotnet",
  "mvn",
  "gradle",
  "make",
]);

const SHELL_META_RE = /[;&|`$><\n\r\0]/;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/-]{1,128}$/;
const COMMIT_SHA_RE = /^[0-9a-f]{7,40}$/i;
const SAFE_MIRROR_KEY_RE = /^mirrors\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.bundle(?:\.gz)?$/;
const SAFE_WORKDIR_RE = /^[A-Za-z0-9._/-]{1,128}$/;
const URL_CREDS_RE = /(https?:\/\/)[^/\s@]+@/gi;
const UNSAFE_NODE_LOADER_RE = /^(?:data|javascript|https?|file):|^\/(?:dev|proc)\//i;
const GIT_SAFE_CONFIG_FLAGS =
  "-c core.hooksPath=/dev/null -c core.symlinks=false -c submodule.recurse=false";

const MAX_COMMANDS = 10;
const MAX_COMMAND_LENGTH = 512;
const MAX_PATCH_BYTES = 2 * 1024 * 1024;
const MAX_OUTPUT_CHARS = 65_536;
const MIN_TIMEOUT_SECONDS = 5;
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_TIMEOUT_SECONDS = 120;
const WORKSPACE_REPO_DIR = "/workspace/repo";

/**
 * Minimal, secret-free environment passed into every sandbox command.
 * Platform secrets (DATABASE_URL, GitHub App PEM, Stripe keys, BISECT_ENCRYPTION_KEYS,
 * R2 API keys, BISECT_INTERNAL_DISPATCH_SECRET) are NEVER passed to the sandbox.
 */
export function buildSandboxExecEnv(): Record<string, string> {
  return {
    CI: "true",
    TERM: "dumb",
    HOME: "/tmp",
    GIT_TERMINAL_PROMPT: "0",
    PYTHONDONTWRITEBYTECODE: "1",
  };
}

export function redactCredentials(text: string, extraSecrets: readonly string[] = []): string {
  let out = text.replace(URL_CREDS_RE, "$1***@");
  for (const secret of extraSecrets) {
    if (secret) {
      out = out.split(secret).join("***");
    }
  }
  return out;
}

function truncateOutput(
  text: string,
  limit: number = MAX_OUTPUT_CHARS,
  extraSecrets: readonly string[] = [],
): string {
  const redacted = redactCredentials(text, extraSecrets);
  if (redacted.length <= limit) {
    return redacted;
  }
  return `${redacted.slice(0, limit)}\n... [truncated ${redacted.length - limit} chars]`;
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * Shell-style tokenizer that splits arguments on whitespace while respecting single/double quotes
 * and backslash escapes so attached or quote-split flags (e.g. `-uc'...'`, `-'c'`, `--eval=...`)
 * cannot bypass flag validation.
 */
function tokenizeShellCommand(cmd: string): string[] | null {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasToken = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "\\") {
        escaped = true;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }

  if (inSingle || inDouble || escaped) {
    return null;
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

function isUnsafeNodeLoaderTarget(target: string | undefined): boolean {
  const trimmed = (target ?? "").trim();
  if (!trimmed) return true;
  if (UNSAFE_NODE_LOADER_RE.test(trimmed)) return true;
  if (trimmed.includes("..")) return true;
  return false;
}

function hasForbiddenPythonInlineFlag(tokens: string[]): boolean {
  for (let i = 1; i < tokens.length; i++) {
    const arg = tokens[i]!;
    if (arg === "--") break;
    if (arg === "--command" || arg.startsWith("--command=")) {
      return true;
    }
    if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 1) {
      const flags = arg.slice(1);
      if (flags.includes("c")) {
        return true;
      }
      // `-m` (optionally preceded by boolean Python flags) terminates Python option parsing.
      if (/^[bBdEhIiOqsSuvV]*m$/.test(flags)) {
        break;
      }
    }
  }
  return false;
}

function hasForbiddenNodeInlineFlag(tokens: string[]): string | null {
  for (let i = 1; i < tokens.length; i++) {
    const arg = tokens[i]!;
    if (arg === "--") break;
    if (
      arg === "--eval" ||
      arg.startsWith("--eval=") ||
      arg === "--print" ||
      arg.startsWith("--print=")
    ) {
      return "Inline node eval flags (-e/--eval/-p/--print) are forbidden in sandbox commands.";
    }
    if (arg === "--require" || arg === "--import" || arg === "--loader") {
      if (isUnsafeNodeLoaderTarget(tokens[i + 1])) {
        return `Unsafe node ${arg} target is forbidden in sandbox commands.`;
      }
      i += 1;
      continue;
    }
    if (
      arg.startsWith("--require=") ||
      arg.startsWith("--import=") ||
      arg.startsWith("--loader=")
    ) {
      const val = arg.slice(arg.indexOf("=") + 1);
      if (isUnsafeNodeLoaderTarget(val)) {
        return "Unsafe node --require/--import target is forbidden in sandbox commands.";
      }
      continue;
    }
    if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 1) {
      const flags = arg.slice(1);
      if (flags.includes("e") || flags.includes("p")) {
        return "Inline node eval flags (-e/--eval/-p/--print) are forbidden in sandbox commands.";
      }
      const rIdx = flags.indexOf("r");
      if (rIdx !== -1) {
        if (rIdx === flags.length - 1) {
          if (isUnsafeNodeLoaderTarget(tokens[i + 1])) {
            return "Unsafe node -r target is forbidden in sandbox commands.";
          }
          i += 1;
        } else {
          const attached = flags.slice(rIdx + 1).replace(/^=/, "");
          if (isUnsafeNodeLoaderTarget(attached)) {
            return "Unsafe node -r target is forbidden in sandbox commands.";
          }
        }
      }
    }
  }
  return null;
}

export interface ValidatedSandboxRequest {
  jobId: string;
  cloneUrl?: string;
  cloneToken?: string;
  r2MirrorKey?: string;
  baseRef?: string;
  patchDiff?: string;
  commands: string[];
  timeoutSeconds: number;
  workDir: string;
}

export interface SandboxValidationResult {
  ok: true;
  value: ValidatedSandboxRequest;
}

export interface SandboxValidationError {
  ok: false;
  error: string;
}

/**
 * Validates and sanitizes an incoming autofix verification request before
 * touching any Cloudflare Sandbox container.
 */
export function validateSandboxRequest(
  raw: SandboxVerifyRequest,
): SandboxValidationResult | SandboxValidationError {
  const jobId = String(raw.jobId ?? "").trim();
  if (!jobId || !/^[A-Za-z0-9._-]{1,64}$/.test(jobId)) {
    return { ok: false, error: "Invalid jobId (must match ^[A-Za-z0-9._-]{1,64}$)." };
  }

  if (!Array.isArray(raw.commands) || raw.commands.length === 0) {
    return { ok: false, error: "At least one verification command is required." };
  }
  if (raw.commands.length > MAX_COMMANDS) {
    return { ok: false, error: `Too many commands (max ${MAX_COMMANDS}).` };
  }

  const sanitizedCommands: string[] = [];
  for (const item of raw.commands) {
    if (typeof item !== "string") {
      return { ok: false, error: "Every command must be a string." };
    }
    const cmd = item.trim();
    if (!cmd) {
      return { ok: false, error: "Empty command is not allowed." };
    }
    if (cmd.length > MAX_COMMAND_LENGTH) {
      return { ok: false, error: `Command exceeds ${MAX_COMMAND_LENGTH} characters.` };
    }
    if (SHELL_META_RE.test(cmd)) {
      return { ok: false, error: `Shell metacharacters are forbidden in command: ${cmd}` };
    }
    const tokens = tokenizeShellCommand(cmd);
    if (!tokens || tokens.length === 0) {
      return { ok: false, error: `Invalid command quoting: ${cmd}` };
    }
    const firstToken = tokens[0] ?? "";
    const rawFirstToken = cmd.split(/\s+/)[0] ?? "";
    if (!ALLOWED_SANDBOX_BINS.has(rawFirstToken) || !ALLOWED_SANDBOX_BINS.has(firstToken)) {
      return {
        ok: false,
        error: `Command binary '${firstToken}' is not in the sandbox allowlist.`,
      };
    }
    if (
      (firstToken === "python" || firstToken === "python3") &&
      hasForbiddenPythonInlineFlag(tokens)
    ) {
      return {
        ok: false,
        error: "Inline python -c execution is forbidden in sandbox verification commands.",
      };
    }
    if (
      firstToken === "uv" &&
      tokens[1] === "run" &&
      (tokens[2] === "python" || tokens[2] === "python3") &&
      hasForbiddenPythonInlineFlag(tokens.slice(2))
    ) {
      return {
        ok: false,
        error: "Inline python -c execution is forbidden in sandbox verification commands.",
      };
    }
    if (firstToken === "node") {
      const nodeFlagErr = hasForbiddenNodeInlineFlag(tokens);
      if (nodeFlagErr) {
        return {
          ok: false,
          error: nodeFlagErr,
        };
      }
    }
    sanitizedCommands.push(cmd);
  }

  let cloneUrl: string | undefined;
  let parsedCloneUrl: URL | undefined;
  if (raw.cloneUrl !== undefined && raw.cloneUrl !== "") {
    if (typeof raw.cloneUrl !== "string" || SHELL_META_RE.test(raw.cloneUrl)) {
      return { ok: false, error: "Invalid cloneUrl." };
    }
    try {
      parsedCloneUrl = new URL(raw.cloneUrl);
    } catch {
      return { ok: false, error: "cloneUrl must be a valid HTTPS URL." };
    }
    if (parsedCloneUrl.protocol !== "https:" || !parsedCloneUrl.hostname) {
      return { ok: false, error: "cloneUrl must use https:// protocol." };
    }
    if (parsedCloneUrl.username || parsedCloneUrl.password) {
      return {
        ok: false,
        error: "cloneUrl must not embed credentials; pass cloneToken separately.",
      };
    }
    cloneUrl = raw.cloneUrl;
  }

  let cloneToken: string | undefined;
  if (raw.cloneToken !== undefined && raw.cloneToken !== "") {
    if (typeof raw.cloneToken !== "string") {
      return { ok: false, error: "Invalid cloneToken." };
    }
    const trimmedTok = raw.cloneToken.trim();
    if (!/^[\x21-\x7e]{1,512}$/.test(trimmedTok)) {
      return { ok: false, error: "Invalid cloneToken." };
    }
    if (
      !parsedCloneUrl ||
      parsedCloneUrl.protocol !== "https:" ||
      parsedCloneUrl.hostname.toLowerCase() !== "github.com" ||
      parsedCloneUrl.port !== ""
    ) {
      return {
        ok: false,
        error: "cloneToken may only be used with https://github.com/ cloneUrl targets.",
      };
    }
    cloneToken = trimmedTok;
  }

  let r2MirrorKey: string | undefined;
  if (raw.r2MirrorKey !== undefined && raw.r2MirrorKey !== "") {
    if (
      typeof raw.r2MirrorKey !== "string" ||
      !SAFE_MIRROR_KEY_RE.test(raw.r2MirrorKey) ||
      raw.r2MirrorKey.includes("..")
    ) {
      return { ok: false, error: "Invalid r2MirrorKey." };
    }
    r2MirrorKey = raw.r2MirrorKey;
  }

  if (!cloneUrl && !r2MirrorKey) {
    return {
      ok: false,
      error: "Either cloneUrl or r2MirrorKey must be provided.",
    };
  }

  let baseRef: string | undefined;
  if (raw.baseRef !== undefined && raw.baseRef !== "") {
    const trimmedRef = String(raw.baseRef).trim();
    if (
      !SAFE_GIT_REF_RE.test(trimmedRef) ||
      trimmedRef.startsWith("-") ||
      trimmedRef.includes("..")
    ) {
      return { ok: false, error: "Invalid baseRef." };
    }
    baseRef = trimmedRef;
  }

  let patchDiff: string | undefined;
  if (raw.patchDiff !== undefined && raw.patchDiff !== "") {
    if (typeof raw.patchDiff !== "string") {
      return { ok: false, error: "patchDiff must be a string." };
    }
    if (new TextEncoder().encode(raw.patchDiff).byteLength > MAX_PATCH_BYTES) {
      return { ok: false, error: `patchDiff exceeds ${MAX_PATCH_BYTES} bytes.` };
    }
    patchDiff = raw.patchDiff;
  }

  let workDir = WORKSPACE_REPO_DIR;
  const requestedWorkDir = raw.workDir ?? raw.subdir;
  if (requestedWorkDir !== undefined && requestedWorkDir !== "") {
    const rel = String(requestedWorkDir).trim().replace(/^\/+/, "");
    if (!SAFE_WORKDIR_RE.test(rel) || rel.includes("..")) {
      return { ok: false, error: "Invalid workDir." };
    }
    workDir = `${WORKSPACE_REPO_DIR}/${rel}`;
  }

  const requestedTimeout =
    raw.timeoutSeconds === undefined ? DEFAULT_TIMEOUT_SECONDS : Number(raw.timeoutSeconds);
  const timeoutSeconds = Number.isFinite(requestedTimeout)
    ? Math.max(MIN_TIMEOUT_SECONDS, Math.min(MAX_TIMEOUT_SECONDS, Math.trunc(requestedTimeout)))
    : DEFAULT_TIMEOUT_SECONDS;

  return {
    ok: true,
    value: {
      jobId,
      cloneUrl,
      cloneToken,
      r2MirrorKey,
      baseRef,
      patchDiff,
      commands: sanitizedCommands,
      timeoutSeconds,
      workDir,
    },
  };
}

export interface SandboxExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeout?: number;
}

export interface SandboxExecResult {
  success: boolean;
  exitCode: number;
  stdout: string;
  stderr: string;
  command: string;
  duration: number;
  timestamp: string;
}

export interface SandboxHandle {
  exec(command: string, options?: SandboxExecOptions): Promise<SandboxExecResult>;
  writeFile(
    path: string,
    content: string | ReadableStream<Uint8Array>,
  ): Promise<unknown>;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<unknown>;
  destroy(): Promise<void>;
}

/**
 * Sandbox Durable Object built on the Cloudflare Containers native API (`this.ctx.container`)
 * and `@cloudflare/sandbox` 1.0 `Files` helper. Preserves the `Sandbox` DO class name so
 * existing Wrangler migrations stay unchanged while isolating untrusted autofix verification.
 */
export class Sandbox extends DurableObject<BisectCloudEnv> implements SandboxHandle {
  private async ensureContainer(): Promise<Container> {
    const container = this.ctx.container;
    if (!container) {
      throw new Error("The container binding is not configured");
    }
    if (!container.running) {
      const configuredImages = container.images ?? {};
      const image = configuredImages.sandbox ?? Object.values(configuredImages)[0];
      if (image) {
        container.start({ image, enableInternet: true });
      } else {
        container.start({ enableInternet: true });
      }
      if (typeof container.setInactivityTimeout === "function") {
        await container.setInactivityTimeout(SANDBOX_INACTIVITY_TIMEOUT_MS);
      }
    }
    return container;
  }

  async mkdir(path: string, options?: { recursive?: boolean }): Promise<void> {
    const container = await this.ensureContainer();
    const files = new Files(container);
    await files.mkdir(path, options);
  }

  async writeFile(
    path: string,
    content: string | ReadableStream<Uint8Array>,
  ): Promise<void> {
    const container = await this.ensureContainer();
    const files = new Files(container);
    await files.writeFile(path, content);
  }

  async exec(command: string, options?: SandboxExecOptions): Promise<SandboxExecResult> {
    const container = await this.ensureContainer();
    const startedAt = Date.now();
    const controller = new AbortController();
    const timeoutMs =
      typeof options?.timeout === "number" &&
      Number.isFinite(options.timeout) &&
      options.timeout > 0
        ? Math.trunc(options.timeout)
        : undefined;
    let timedOut = false;
    let proc: ExecProcess | undefined;
    const timer =
      timeoutMs !== undefined
        ? setTimeout(() => {
            timedOut = true;
            controller.abort(new Error(`Sandbox command timed out after ${timeoutMs}ms`));
            try {
              proc?.kill(9);
            } catch {
              // Ignore if process has already exited.
            }
          }, timeoutMs)
        : undefined;

    try {
      proc = await container.exec(["/bin/sh", "-c", command], {
        cwd: options?.cwd,
        env: options?.env,
        signal: controller.signal,
      });
      if (timedOut) {
        try {
          proc.kill(9);
        } catch {
          // Ignore if process has already exited.
        }
        return {
          success: false,
          exitCode: 124,
          stdout: "",
          stderr: `Command timed out after ${timeoutMs}ms`,
          command,
          duration: Date.now() - startedAt,
          timestamp: new Date().toISOString(),
        };
      }
      const output = await proc.output();
      const decoder = new TextDecoder();
      const stdout = decoder.decode(output.stdout);
      const stderr = decoder.decode(output.stderr);
      if (timedOut) {
        return {
          success: false,
          exitCode: 124,
          stdout,
          stderr: stderr || `Command timed out after ${timeoutMs}ms`,
          command,
          duration: Date.now() - startedAt,
          timestamp: new Date().toISOString(),
        };
      }
      return {
        success: output.exitCode === 0,
        exitCode: output.exitCode,
        stdout,
        stderr,
        command,
        duration: Date.now() - startedAt,
        timestamp: new Date().toISOString(),
      };
    } catch (error) {
      if (timedOut) {
        return {
          success: false,
          exitCode: 124,
          stdout: "",
          stderr: `Command timed out after ${timeoutMs}ms`,
          command,
          duration: Date.now() - startedAt,
          timestamp: new Date().toISOString(),
        };
      }
      throw error;
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  async destroy(): Promise<void> {
    const container = this.ctx.container;
    if (!container) {
      return;
    }
    await container.destroy();
  }
}

export type SandboxFactory = (env: BisectCloudEnv, sandboxId: string) => SandboxHandle;

const defaultSandboxFactory: SandboxFactory = (env, sandboxId) =>
  env.SANDBOX.getByName(sandboxId);

/**
 * Executes untrusted autofix verification commands inside an ephemeral Cloudflare Sandbox
 * container and tears it down unconditionally in `finally`.
 */
export async function runSandboxVerification(
  rawRequest: SandboxVerifyRequest,
  env: BisectCloudEnv,
  sandboxFactory: SandboxFactory = defaultSandboxFactory,
): Promise<SandboxVerifyResult> {
  const startedAt = Date.now();
  const validated = validateSandboxRequest(rawRequest);
  if (!validated.ok) {
    return {
      ok: false,
      exitCode: 2,
      stdout: "",
      stderr: validated.error,
      durationMs: Date.now() - startedAt,
      commandsRun: 0,
      error: validated.error,
    };
  }

  const req = validated.value;
  const nonce = crypto.randomUUID().slice(0, 8);
  const sandboxId = `autofix-${req.jobId.toLowerCase()}-${nonce}`;
  const sandbox = sandboxFactory(env, sandboxId);
  const safeEnv = buildSandboxExecEnv();
  const deadlineMs = startedAt + req.timeoutSeconds * 1000;

  const stdoutParts: string[] = [];
  const stderrParts: string[] = [];
  let commandsRun = 0;

  const extraSecrets: string[] = [];
  const cloneBasicAuth = req.cloneToken ? btoa(`x-access-token:${req.cloneToken}`) : "";
  if (req.cloneToken) {
    extraSecrets.push(req.cloneToken);
  }
  if (cloneBasicAuth) {
    extraSecrets.push(cloneBasicAuth);
  }

  const remainingTimeoutMs = (): number => Math.max(1_000, deadlineMs - Date.now());

  try {
    await sandbox.mkdir("/workspace", { recursive: true });

    // 1. Hydrate repo from R2 mirror bundle (via Worker binding, never giving R2 creds to sandbox)
    //    or via shallow HTTPS clone with git hooks, symlinks, submodules & unsafe protocols disabled.
    const explicitBaseRef = req.baseRef && req.baseRef !== "HEAD" ? req.baseRef : undefined;

    const hasR2Binding = Boolean(env.MIRROR_R2 && typeof env.MIRROR_R2.get === "function");

    if (req.r2MirrorKey && hasR2Binding) {
      const obj = await env.MIRROR_R2!.get(req.r2MirrorKey);
      if (!obj || !obj.body) {
        return {
          ok: false,
          exitCode: 1,
          stdout: "",
          stderr: `Mirror bundle not found in R2: ${req.r2MirrorKey}`,
          durationMs: Date.now() - startedAt,
          commandsRun: 0,
          error: "mirror_not_found",
        };
      }
      const isGzipped = req.r2MirrorKey.endsWith(".gz");
      const bundlePath = isGzipped ? "/tmp/repo.bundle.gz" : "/tmp/repo.bundle";
      await sandbox.writeFile(bundlePath, obj.body);
      const cloneFromBundleCmd = isGzipped
        ? `gzip -dc /tmp/repo.bundle.gz > /tmp/repo.bundle && git ${GIT_SAFE_CONFIG_FLAGS} -c protocol.file.allow=user -c protocol.ext.allow=never clone /tmp/repo.bundle ${WORKSPACE_REPO_DIR}`
        : `git ${GIT_SAFE_CONFIG_FLAGS} -c protocol.file.allow=user -c protocol.ext.allow=never clone /tmp/repo.bundle ${WORKSPACE_REPO_DIR}`;
      const cloneRes = await sandbox.exec(cloneFromBundleCmd, {
        cwd: "/workspace",
        env: safeEnv,
        timeout: remainingTimeoutMs(),
      });
      if (cloneRes.exitCode !== 0) {
        return {
          ok: false,
          exitCode: cloneRes.exitCode,
          stdout: truncateOutput(cloneRes.stdout, MAX_OUTPUT_CHARS, extraSecrets),
          stderr: truncateOutput(
            cloneRes.stderr || "Failed to clone R2 bundle",
            MAX_OUTPUT_CHARS,
            extraSecrets,
          ),
          durationMs: Date.now() - startedAt,
          commandsRun: 0,
          error: "clone_failed",
        };
      }
      if (explicitBaseRef) {
        const checkoutRes = await sandbox.exec(
          `git ${GIT_SAFE_CONFIG_FLAGS} checkout ${shellSingleQuote(explicitBaseRef)}`,
          {
            cwd: WORKSPACE_REPO_DIR,
            env: safeEnv,
            timeout: remainingTimeoutMs(),
          },
        );
        if (checkoutRes.exitCode !== 0) {
          return {
            ok: false,
            exitCode: checkoutRes.exitCode,
            stdout: truncateOutput(checkoutRes.stdout, MAX_OUTPUT_CHARS, extraSecrets),
            stderr: truncateOutput(
              checkoutRes.stderr || "Failed to checkout baseRef",
              MAX_OUTPUT_CHARS,
              extraSecrets,
            ),
            durationMs: Date.now() - startedAt,
            commandsRun: 0,
            error: "checkout_failed",
          };
        }
      }
    } else if (req.cloneUrl) {
      const quotedUrl = shellSingleQuote(req.cloneUrl);
      const isCommitSha = explicitBaseRef !== undefined && COMMIT_SHA_RE.test(explicitBaseRef);
      const cloneCmd = isCommitSha
        ? `git ${GIT_SAFE_CONFIG_FLAGS} init ${WORKSPACE_REPO_DIR} && ` +
          `git -C ${WORKSPACE_REPO_DIR} remote add origin ${quotedUrl} && ` +
          `git -C ${WORKSPACE_REPO_DIR} ${GIT_SAFE_CONFIG_FLAGS} -c protocol.file.allow=never -c protocol.ext.allow=never fetch --depth=1 origin ${shellSingleQuote(explicitBaseRef!)} && ` +
          `git -C ${WORKSPACE_REPO_DIR} ${GIT_SAFE_CONFIG_FLAGS} checkout FETCH_HEAD`
        : `git ${GIT_SAFE_CONFIG_FLAGS} -c protocol.file.allow=never -c protocol.ext.allow=never ` +
          `clone --depth=1 ${explicitBaseRef ? `--branch ${shellSingleQuote(explicitBaseRef)} --single-branch ` : ""}${quotedUrl} ${WORKSPACE_REPO_DIR}`;
      // Pass ephemeral GitHub authentication ONLY via process-scoped GIT_CONFIG_* env vars
      // during clone/fetch so the token never appears in argv, remote.origin.url, or .git/config.
      const cloneEnv: Record<string, string> = { ...safeEnv };
      if (cloneBasicAuth) {
        cloneEnv.GIT_CONFIG_COUNT = "1";
        cloneEnv.GIT_CONFIG_KEY_0 = "http.https://github.com/.extraheader";
        cloneEnv.GIT_CONFIG_VALUE_0 = `AUTHORIZATION: basic ${cloneBasicAuth}`;
      }
      const cloneRes = await sandbox.exec(cloneCmd, {
        cwd: "/workspace",
        env: cloneEnv,
        timeout: remainingTimeoutMs(),
      });
      if (cloneRes.exitCode !== 0) {
        return {
          ok: false,
          exitCode: cloneRes.exitCode,
          stdout: truncateOutput(cloneRes.stdout, MAX_OUTPUT_CHARS, extraSecrets),
          stderr: truncateOutput(
            cloneRes.stderr || "Failed to clone repository",
            MAX_OUTPUT_CHARS,
            extraSecrets,
          ),
          durationMs: Date.now() - startedAt,
          commandsRun: 0,
          error: "clone_failed",
        };
      }
    } else if (req.r2MirrorKey) {
      return {
        ok: false,
        exitCode: 1,
        stdout: "",
        stderr: "R2 mirror binding (MIRROR_R2) is not configured and no cloneUrl fallback was provided.",
        durationMs: Date.now() - startedAt,
        commandsRun: 0,
        error: "r2_not_configured",
      };
    }

    // 2. Apply candidate autofix diff if supplied.
    if (req.patchDiff) {
      await sandbox.writeFile("/tmp/bisect-autofix.patch", req.patchDiff);
      const applyRes = await sandbox.exec(
        `git ${GIT_SAFE_CONFIG_FLAGS} apply --whitespace=nowarn /tmp/bisect-autofix.patch`,
        {
          cwd: WORKSPACE_REPO_DIR,
          env: safeEnv,
          timeout: remainingTimeoutMs(),
        },
      );
      if (applyRes.exitCode !== 0) {
        return {
          ok: false,
          exitCode: applyRes.exitCode,
          stdout: truncateOutput(applyRes.stdout, MAX_OUTPUT_CHARS, extraSecrets),
          stderr: truncateOutput(
            applyRes.stderr || "Failed to apply autofix patch",
            MAX_OUTPUT_CHARS,
            extraSecrets,
          ),
          durationMs: Date.now() - startedAt,
          commandsRun: 0,
          error: "patch_apply_failed",
        };
      }
    }

    // 2b. CRITICAL SECURITY: Unconditionally scrub credentials from `.git/config`, reflogs,
    //     `FETCH_HEAD`, and remove any temporary repo bundles/patches BEFORE step 3 executes
    //     any untrusted repository verification commands.
    const scrubCmd =
      `(git -C ${WORKSPACE_REPO_DIR} remote remove origin 2>/dev/null || ` +
      `git -C ${WORKSPACE_REPO_DIR} remote set-url origin https://github.com/redacted/repo.git) && ` +
      `rm -rf ${WORKSPACE_REPO_DIR}/.git/FETCH_HEAD ${WORKSPACE_REPO_DIR}/.git/logs /tmp/repo.bundle /tmp/repo.bundle.gz /tmp/bisect-autofix.patch`;
    const scrubRes = await sandbox.exec(scrubCmd, {
      cwd: "/workspace",
      env: safeEnv,
      timeout: remainingTimeoutMs(),
    });
    if (scrubRes.exitCode !== 0) {
      return {
        ok: false,
        exitCode: scrubRes.exitCode,
        stdout: truncateOutput(scrubRes.stdout, MAX_OUTPUT_CHARS, extraSecrets),
        stderr: truncateOutput(
          scrubRes.stderr || "Failed to scrub sandbox git credentials",
          MAX_OUTPUT_CHARS,
          extraSecrets,
        ),
        durationMs: Date.now() - startedAt,
        commandsRun: 0,
        error: "credential_scrub_failed",
      };
    }

    // 3. Run each allowlisted verification command sequentially.
    for (const cmd of req.commands) {
      if (Date.now() >= deadlineMs) {
        return {
          ok: false,
          exitCode: 124,
          stdout: truncateOutput(stdoutParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
          stderr: truncateOutput(
            [...stderrParts, `Sandbox timeout (${req.timeoutSeconds}s) exceeded.`].join("\n"),
            MAX_OUTPUT_CHARS,
            extraSecrets,
          ),
          durationMs: Date.now() - startedAt,
          commandsRun,
          error: "timeout",
        };
      }

      const res = await sandbox.exec(cmd, {
        cwd: req.workDir,
        env: safeEnv,
        timeout: remainingTimeoutMs(),
      });
      commandsRun += 1;
      if (res.stdout) stdoutParts.push(`$ ${cmd}\n${res.stdout}`);
      if (res.stderr) stderrParts.push(`$ ${cmd}\n${res.stderr}`);

      if (res.exitCode !== 0) {
        return {
          ok: false,
          exitCode: res.exitCode,
          stdout: truncateOutput(stdoutParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
          stderr: truncateOutput(stderrParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
          durationMs: Date.now() - startedAt,
          commandsRun,
        };
      }
    }

    return {
      ok: true,
      exitCode: 0,
      stdout: truncateOutput(stdoutParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
      stderr: truncateOutput(stderrParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
      durationMs: Date.now() - startedAt,
      commandsRun,
    };
  } catch (error) {
    const errMessage = redactCredentials(
      error instanceof Error ? error.message : String(error),
      extraSecrets,
    );
    return {
      ok: false,
      exitCode: 1,
      stdout: truncateOutput(stdoutParts.join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
      stderr: truncateOutput([...stderrParts, errMessage].join("\n"), MAX_OUTPUT_CHARS, extraSecrets),
      durationMs: Date.now() - startedAt,
      commandsRun,
      error: errMessage,
    };
  } finally {
    try {
      await sandbox.destroy();
    } catch (destroyErr) {
      console.error(
        JSON.stringify({
          message: "sandbox_destroy_failed",
          sandboxId,
          error: destroyErr instanceof Error ? destroyErr.message : String(destroyErr),
        }),
      );
    }
  }
}
