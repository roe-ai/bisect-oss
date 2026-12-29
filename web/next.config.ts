import fs from "node:fs";
import path from "node:path";

import type { NextConfig } from "next";

const apiTarget = process.env.BISECT_API_INTERNAL_URL || "http://127.0.0.1:8000";

function resolvePackageDir(
  fromDir: string,
  rootNodeModules: string,
  pkgName: string
): string | null {
  let cur = fromDir;
  const stopDir = path.dirname(rootNodeModules);
  while (true) {
    const candidate = path.join(cur, "node_modules", pkgName);
    if (fs.existsSync(path.join(candidate, "package.json"))) {
      return candidate;
    }
    if (cur === stopDir || cur === path.dirname(cur)) {
      break;
    }
    cur = path.dirname(cur);
  }
  const topCandidate = path.join(rootNodeModules, pkgName);
  return fs.existsSync(path.join(topCandidate, "package.json")) ? topCandidate : null;
}

/**
 * `/internal/validate-mermaid` loads `mermaid/dist/mermaid.core.mjs` dynamically inside
 * an `eval: true` worker_threads Worker, so Next.js's static file tracer skips it. Walk
 * Mermaid's runtime dependency graph and include its headless ESM core modules +
 * transitive deps in standalone output (excluding massive browser UMD/IIFE bundles).
 */
function resolveMermaidTracingIncludes(): string[] {
  const candidateRoots = Array.from(
    new Set([
      typeof __dirname === "string" ? __dirname : process.cwd(),
      process.cwd(),
      path.join(process.cwd(), "web"),
    ])
  );
  const webRoot = candidateRoots.find((dir) =>
    fs.existsSync(path.join(dir, "node_modules", "mermaid", "package.json"))
  );

  const baseIncludes = [
    "./node_modules/mermaid/package.json",
    "./node_modules/mermaid/dist/mermaid.core.mjs",
    "./node_modules/mermaid/dist/index.js",
    "./node_modules/mermaid/dist/layout-parts.js",
    "./node_modules/mermaid/dist/version.js",
    "./node_modules/mermaid/dist/generated/**/*.js",
    "./node_modules/mermaid/dist/ascii/**/*.js",
    "./node_modules/mermaid/dist/font-table/**/*.js",
    "./node_modules/mermaid/dist/fonts/**/*.{js,json}",
    "./node_modules/mermaid/dist/chunks/mermaid.core/**/*.mjs",
  ];

  if (!webRoot) {
    return baseIncludes;
  }

  const rootNodeModules = path.join(webRoot, "node_modules");
  const mermaidRoot = path.join(rootNodeModules, "mermaid");
  const visitedRealDirs = new Set<string>();
  const tracedPackagePaths = new Set<string>();
  const queue: string[] = [mermaidRoot];

  while (queue.length > 0) {
    const pkgDir = queue.shift()!;
    let realDir = pkgDir;
    try {
      realDir = fs.realpathSync(pkgDir);
    } catch {
      continue;
    }
    if (visitedRealDirs.has(realDir)) continue;
    visitedRealDirs.add(realDir);

    const relFromRoot = path.relative(rootNodeModules, pkgDir).replace(/\\/g, "/");
    if (!relFromRoot.startsWith("..")) {
      const isNestedUnderTrimmedPkg =
        relFromRoot.startsWith("mermaid/node_modules/") ||
        relFromRoot.startsWith("dompurify/node_modules/");
      if (!relFromRoot.includes("/node_modules/") || isNestedUnderTrimmedPkg) {
        tracedPackagePaths.add(relFromRoot);
      }
    }

    let pkgJson: {
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    };
    try {
      pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    } catch {
      continue;
    }

    const deps = {
      ...(pkgJson.dependencies ?? {}),
      ...(pkgJson.optionalDependencies ?? {}),
    };
    for (const depName of Object.keys(deps)) {
      if (depName.startsWith("@types/")) continue;
      const depDir = resolvePackageDir(pkgDir, rootNodeModules, depName);
      if (depDir) {
        queue.push(depDir);
      }
    }
  }

  const includes = [...baseIncludes];
  for (const relPkgPath of Array.from(tracedPackagePaths).sort()) {
    if (relPkgPath === "mermaid" || relPkgPath === "dompurify") continue;
    includes.push(`./node_modules/${relPkgPath}/**/*.{js,mjs,cjs,json,wasm}`);
  }
  return includes;
}

const nextConfig: NextConfig = {
  output: "standalone",
  outputFileTracingIncludes: {
    "/internal/validate-mermaid": resolveMermaidTracingIncludes(),
  },
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${apiTarget}/api/:path*`,
      },
      {
        source: "/healthz",
        destination: `${apiTarget}/healthz`,
      },
    ];
  },
};

export default nextConfig;
