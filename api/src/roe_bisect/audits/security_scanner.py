"""Zero-token deterministic Security scanner: lockfiles, OSV.dev, Dependabot, major-version drift, SAST, secrets."""
from __future__ import annotations

import json
import logging
import re
import shlex
import shutil
import subprocess
import tomllib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from roe_bisect.audits.attack_surface import build_attack_surface_inventory
from roe_bisect.audits.github_signals import (
    fetch_code_scanning_alerts,
    fetch_dependabot_alerts,
    fetch_secret_scanning_alerts,
)
from roe_bisect.audits.schemas import (
    AuditCandidate,
    AuditRisk,
    AuditSeverity,
    DependencyRecord,
    SecurityScanBundle,
    make_audit_fingerprint,
)
from roe_bisect.github_client import GitHubClient
from roe_bisect.reviewer.prechecks import (
    BUNDLED_SEMGREP_RULES,
    SEMGREP_EXTENSIONS,
    check_semgrep,
    resolve_sast_binary,
)
from roe_bisect.reviewer.routing import is_non_test_code_path
from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

AUDIT_SEMGREP_RULES = BUNDLED_SEMGREP_RULES.parent / "security_audit.yaml"

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
PYPI_JSON_URL = "https://pypi.org/pypi/{pkg}/json"
NPM_LATEST_URL = "https://registry.npmjs.org/{pkg}/latest"
GO_LATEST_URL = "https://proxy.golang.org/{mod}/@latest"

SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$")
REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:===|==|>=|~=)\s*([0-9][A-Za-z0-9.*+_!-]*)"
)
PYPROJECT_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
GO_REQUIRE_LINE_RE = re.compile(r"^\s*([A-Za-z0-9._/\-]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)")
DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([a-zA-Z0-9._/\-]+):([a-zA-Z0-9._\-]+)",
    re.IGNORECASE,
)
GH_ACTION_USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+)@([^\s'\"#]+)")
GH_INJECTION_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|issue\.(?:title|body)|comment\.body|review\.body|commits\[[^\]]*\]\.message)"
    r"|\$\{\{\s*github\.head_ref\s*\}\}",
    re.IGNORECASE,
)

# High-confidence secret patterns for committed files (excluding examples/tests).
SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        "Hardcoded private key material committed in repository",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "aws_access_key",
        "Potential AWS access key ID committed in repository",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github_pat",
        "Potential GitHub personal access token committed in repository",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    ),
    (
        "stripe_live_key",
        "Potential Stripe live secret key committed in repository",
        re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "slack_token",
        "Potential Slack API token committed in repository",
        re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b"),
    ),
)

EOL_DOCKER_RUNTIMES: dict[str, tuple[tuple[int, int], str]] = {
    "python": ((3, 10), "Python 3.9 and earlier are EOL; upgrade base image to Python 3.12+."),
    "node": ((20, 0), "Node.js 18 and earlier are EOL; upgrade base image to Node 20 or 22 LTS."),
    "alpine": ((3, 19), "Alpine 3.18 and earlier are EOL; upgrade to a supported Alpine release."),
    "golang": ((1, 22), "Go 1.21 and earlier are unsupported; upgrade to Go 1.23+."),
}

SAFE_PYPI_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_NPM_PKG_RE = re.compile(r"^(?:@[A-Za-z0-9._-]{1,64}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_GO_MOD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,200}$")
SAFE_OSV_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")

TRUSTED_ACTION_OWNERS = frozenset({"actions", "github", "docker", "astral-sh", "codecov", "aws-actions"})


def _is_safe_pkg_name(ecosystem: str, name: str) -> bool:
    if not name or ".." in name:
        return False
    if ecosystem == "PyPI":
        return bool(SAFE_PYPI_PKG_RE.match(name))
    if ecosystem == "npm":
        return bool(SAFE_NPM_PKG_RE.match(name))
    if ecosystem == "Go":
        return bool(SAFE_GO_MOD_RE.match(name))
    return False


def _normalize_pkg(ecosystem: str, name: str) -> str:
    cleaned = name.strip().lower()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def _parse_semver(version: str) -> tuple[int, int, int, bool] | None:
    cleaned = version.strip().lstrip("^~>=<! ")
    if not cleaned or cleaned in ("*", "latest"):
        return None
    m = SEMVER_RE.match(cleaned)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    patch = int(m.group(3) or 0)
    suffix = (m.group(4) or "").strip()
    is_prerelease = bool(suffix and re.search(r"(alpha|beta|rc|dev|pre|canary|next|a\d|b\d)", suffix, re.I))
    return major, minor, patch, is_prerelease


def _cvss_to_severity(score: float | None, raw_level: str | None = None) -> AuditSeverity:
    level = (raw_level or "").strip().lower()
    if level == "critical":
        return "P0"
    if level == "high":
        return "P1"
    if level in ("medium", "moderate"):
        return "P1" if (score is not None and score >= 7.0) else "P2"
    if level == "low":
        return "P2"
    if score is not None:
        if score >= 9.0:
            return "P0"
        if score >= 7.0:
            return "P1"
    return "P2"


def _extract_osv_severity(vuln: dict[str, Any]) -> tuple[AuditSeverity, float | None]:
    db_spec = vuln.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "")
    best_score: float | None = None
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("score") or "")
        try:
            best_score = max(best_score or 0.0, float(raw))
        except ValueError:
            pass
    return _cvss_to_severity(best_score, raw_sev), best_score


def _extract_osv_fixed_version(vuln: dict[str, Any], ecosystem: str, pkg_name: str) -> str | None:
    norm_target = _normalize_pkg(ecosystem, pkg_name)
    fixed_versions: list[str] = []
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if _normalize_pkg(ecosystem, str(pkg.get("name") or "")) != norm_target:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed_versions.append(str(ev["fixed"]))
    if not fixed_versions:
        return None
    # Pick the lowest valid semver fix version when multiple branches exist, else first.
    parsed = [(v, _parse_semver(v)) for v in fixed_versions]
    valid = [(v, p) for v, p in parsed if p is not None and not p[3]]
    if valid:
        valid.sort(key=lambda item: item[1][:3])
        return valid[-1][0]
    return fixed_versions[0]


def _list_tracked_files(root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "ls-files"],
        cwd=root,
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())
    return sorted(
        str(p.relative_to(root))
        for p in root.rglob("*")
        if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts
    )


def discover_verify_commands(worktree_root: Path, tracked_files: list[str]) -> list[str]:
    """Infer repo-local test and build commands so MCP remediation packs can run real checks."""
    cmds: list[str] = []
    tracked_set = set(tracked_files)

    # Python (uv or pytest)
    for rel in sorted(tracked_files):
        if Path(rel).name == "pyproject.toml":
            parent = Path(rel).parent
            prefix = f"cd {shlex.quote(str(parent))} && " if parent != Path(".") else ""
            has_uv = str(parent / "uv.lock") in tracked_set or (
                parent == Path(".") and "uv.lock" in tracked_set
            )
            cmds.append(f"{prefix}uv run pytest" if has_uv else f"{prefix}pytest")

    # Node / Next.js / Vite
    for rel in sorted(tracked_files):
        if Path(rel).name == "package.json" and "node_modules" not in Path(rel).parts:
            full = worktree_root / rel
            try:
                data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            scripts = data.get("scripts") if isinstance(data, dict) else None
            if not isinstance(scripts, dict):
                continue
            parent = Path(rel).parent
            prefix = f"cd {shlex.quote(str(parent))} && " if parent != Path(".") else ""
            if "test" in scripts:
                cmds.append(f"{prefix}npm test")
            if "build" in scripts:
                cmds.append(f"{prefix}npm run build")

    # Go
    for rel in sorted(tracked_files):
        if Path(rel).name == "go.mod":
            parent = Path(rel).parent
            prefix = f"cd {shlex.quote(str(parent))} && " if parent != Path(".") else ""
            cmds.append(f"{prefix}go test ./...")

    # Deduplicate preserving order
    seen: set[str] = set()
    out: list[str] = []
    for c in cmds:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out[:6]


def _extract_pyproject_direct_deps(pyproject_path: Path) -> tuple[set[str], set[str]]:
    """Return `(direct_runtime_names, direct_dev_names)` normalized for PyPI."""
    runtime: set[str] = set()
    dev: set[str] = set()
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return runtime, dev
    project = data.get("project") or {}
    for spec in project.get("dependencies") or []:
        if isinstance(spec, str):
            m = PYPROJECT_DEP_NAME_RE.match(spec)
            if m:
                runtime.add(_normalize_pkg("PyPI", m.group(1)))
    opt = project.get("optional-dependencies") or {}
    if isinstance(opt, dict):
        for group_name, specs in opt.items():
            target = dev if group_name.lower() in ("dev", "test", "tests", "lint") else runtime
            for spec in specs or []:
                if isinstance(spec, str):
                    m = PYPROJECT_DEP_NAME_RE.match(spec)
                    if m:
                        target.add(_normalize_pkg("PyPI", m.group(1)))
    dep_groups = data.get("dependency-groups") or {}
    if isinstance(dep_groups, dict):
        for specs in dep_groups.values():
            for spec in specs or []:
                if isinstance(spec, str):
                    m = PYPROJECT_DEP_NAME_RE.match(spec)
                    if m:
                        dev.add(_normalize_pkg("PyPI", m.group(1)))
    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    if isinstance(poetry_deps, dict):
        for name in poetry_deps:
            if name.lower() != "python":
                runtime.add(_normalize_pkg("PyPI", name))
    return runtime, dev


def parse_repository_dependencies(
    worktree_root: Path, tracked_files: list[str]
) -> list[DependencyRecord]:
    """Parse pinned dependencies from Python, npm/pnpm, and Go lockfiles/manifests."""
    records: list[DependencyRecord] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def _add(rec: DependencyRecord) -> None:
        key = (rec.ecosystem, _normalize_pkg(rec.ecosystem, rec.name), rec.version, rec.manifest_path)
        if key in seen_keys or not rec.name or not rec.version:
            return
        seen_keys.add(key)
        records.append(rec)

    # Pre-index pyproject.toml direct deps by directory
    direct_py_by_dir: dict[Path, tuple[set[str], set[str]]] = {}
    for rel in tracked_files:
        p = Path(rel)
        if p.name == "pyproject.toml":
            direct_py_by_dir[p.parent] = _extract_pyproject_direct_deps(worktree_root / rel)

    # 1. uv.lock & poetry.lock
    for rel in tracked_files:
        p = Path(rel)
        if p.name not in ("uv.lock", "poetry.lock"):
            continue
        full = worktree_root / rel
        try:
            data = tomllib.loads(full.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        direct_rt, direct_dev = direct_py_by_dir.get(p.parent, (set(), set()))
        for pkg in data.get("package") or []:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            version = str(pkg.get("version") or "").strip()
            source = pkg.get("source")
            # Skip editable/workspace self packages.
            if isinstance(source, dict) and (source.get("editable") or source.get("virtual")):
                continue
            if not name or not version:
                continue
            norm = _normalize_pkg("PyPI", name)
            _add(
                DependencyRecord(
                    ecosystem="PyPI",
                    name=name,
                    version=version,
                    manifest_path=rel,
                    is_direct=(norm in direct_rt or norm in direct_dev),
                    is_dev=(norm in direct_dev and norm not in direct_rt),
                )
            )

    # 2. requirements*.txt (fallback when no lockfile or standalone service)
    for rel in tracked_files:
        p = Path(rel)
        if not (p.name.startswith("requirements") and p.suffix == ".txt"):
            continue
        full = worktree_root / rel
        is_dev_file = any(tok in p.name.lower() for tok in ("dev", "test", "lint"))
        try:
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue
        for idx, line in enumerate(lines, start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = REQ_LINE_RE.match(stripped)
            if m:
                _add(
                    DependencyRecord(
                        ecosystem="PyPI",
                        name=m.group(1),
                        version=m.group(2),
                        manifest_path=rel,
                        is_direct=True,
                        is_dev=is_dev_file,
                        line=idx,
                    )
                )

    # 3. package.json + package-lock.json
    direct_npm_by_dir: dict[Path, tuple[set[str], set[str]]] = {}
    for rel in tracked_files:
        p = Path(rel)
        if p.name != "package.json" or "node_modules" in p.parts:
            continue
        full = worktree_root / rel
        try:
            data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        rt = {str(k).lower() for k in (data.get("dependencies") or {})}
        dv = {str(k).lower() for k in (data.get("devDependencies") or {})}
        direct_npm_by_dir[p.parent] = (rt, dv)

    lock_dirs_npm: set[Path] = set()
    for rel in tracked_files:
        p = Path(rel)
        if p.name != "package-lock.json" or "node_modules" in p.parts:
            continue
        lock_dirs_npm.add(p.parent)
        full = worktree_root / rel
        try:
            data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        rt, dv = direct_npm_by_dir.get(p.parent, (set(), set()))
        packages = data.get("packages")
        if isinstance(packages, dict):
            for pkg_path, info in packages.items():
                if not pkg_path or not isinstance(info, dict):
                    continue
                if "node_modules/" not in pkg_path:
                    continue
                name = pkg_path.rsplit("node_modules/", 1)[-1]
                version = str(info.get("version") or "").strip()
                if not name or not version:
                    continue
                is_direct = pkg_path.count("node_modules/") == 1 and (
                    name.lower() in rt or name.lower() in dv
                )
                is_dev = bool(info.get("dev")) or (name.lower() in dv and name.lower() not in rt)
                _add(
                    DependencyRecord(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        manifest_path=rel,
                        is_direct=is_direct,
                        is_dev=is_dev,
                    )
                )
        elif isinstance(data.get("dependencies"), dict):
            for name, info in (data.get("dependencies") or {}).items():
                if not isinstance(info, dict):
                    continue
                version = str(info.get("version") or "").strip()
                if not version:
                    continue
                _add(
                    DependencyRecord(
                        ecosystem="npm",
                        name=str(name),
                        version=version,
                        manifest_path=rel,
                        is_direct=(str(name).lower() in rt or str(name).lower() in dv),
                        is_dev=bool(info.get("dev")),
                    )
                )

    # Fallback: package.json without package-lock.json (e.g. pnpm/yarn repos)
    for rel in tracked_files:
        p = Path(rel)
        if p.name != "package.json" or "node_modules" in p.parts or p.parent in lock_dirs_npm:
            continue
        full = worktree_root / rel
        try:
            data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for field_name, is_dev in (("dependencies", False), ("devDependencies", True)):
            deps = data.get(field_name)
            if not isinstance(deps, dict):
                continue
            for name, raw_ver in deps.items():
                if not isinstance(raw_ver, str):
                    continue
                if raw_ver.startswith(("workspace:", "file:", "git+", "http")):
                    continue
                cleaned = raw_ver.lstrip("^~>=< ")
                if _parse_semver(cleaned) is None:
                    continue
                _add(
                    DependencyRecord(
                        ecosystem="npm",
                        name=str(name),
                        version=cleaned,
                        manifest_path=rel,
                        is_direct=True,
                        is_dev=is_dev,
                    )
                )

    # 4. go.mod
    for rel in tracked_files:
        p = Path(rel)
        if p.name != "go.mod":
            continue
        full = worktree_root / rel
        try:
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue
        in_block = False
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if stripped.startswith("require ("):
                in_block = True
                continue
            if in_block and stripped == ")":
                in_block = False
                continue
            candidate_line = stripped
            if stripped.startswith("require ") and not in_block:
                candidate_line = stripped.removeprefix("require ").strip()
            elif not in_block:
                continue
            is_indirect = "// indirect" in raw_line
            clean_part = candidate_line.split("//", 1)[0].strip()
            m = GO_REQUIRE_LINE_RE.match(clean_part)
            if m:
                _add(
                    DependencyRecord(
                        ecosystem="Go",
                        name=m.group(1),
                        version=m.group(2),
                        manifest_path=rel,
                        is_direct=not is_indirect,
                        is_dev=False,
                        line=idx,
                    )
                )

    return records


def query_osv_vulnerabilities(
    deps: list[DependencyRecord],
    *,
    http_client: httpx.Client | None = None,
    timeout: float = 20.0,
) -> tuple[list[tuple[DependencyRecord, dict[str, Any]]], bool]:
    """Query OSV.dev batch API for known vulnerabilities. Returns `(hits, complete)`."""
    queryable = [
        d for d in deps if d.ecosystem in ("PyPI", "npm", "Go") and _is_safe_pkg_name(d.ecosystem, d.name)
    ]
    if not queryable:
        return [], True

    own_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout)
    hits: list[tuple[DependencyRecord, dict[str, Any]]] = []
    vuln_cache: dict[str, dict[str, Any]] = {}
    complete = True
    try:
        # Chunk batch queries by 400 to stay well within OSV limits.
        matched_ids_per_dep: list[tuple[DependencyRecord, list[str]]] = []
        unique_vuln_ids: set[str] = set()
        for offset in range(0, len(queryable), 400):
            chunk = queryable[offset : offset + 400]
            payload = {
                "queries": [
                    {
                        "package": {"name": d.name, "ecosystem": d.ecosystem},
                        "version": d.version.lstrip("v") if d.ecosystem == "Go" else d.version,
                    }
                    for d in chunk
                ]
            }
            try:
                resp = client.post(OSV_BATCH_URL, json=payload)
                resp.raise_for_status()
                results = (resp.json() or {}).get("results") or []
            except Exception as exc:
                logger.warning("OSV.dev querybatch failed: %s", exc)
                complete = False
                break
            for dep, res in zip(chunk, results, strict=False):
                vulns = res.get("vulns") if isinstance(res, dict) else None
                if not vulns:
                    continue
                ids = [
                    str(v["id"])
                    for v in vulns
                    if isinstance(v, dict) and v.get("id") and SAFE_OSV_ID_RE.match(str(v["id"]))
                ]
                if ids:
                    matched_ids_per_dep.append((dep, ids))
                    unique_vuln_ids.update(ids)

        if not unique_vuln_ids:
            return [], complete

        def _fetch_detail(vid: str) -> tuple[str, dict[str, Any] | None]:
            try:
                r = client.get(OSV_VULN_URL.format(vuln_id=quote(vid, safe="")))
                r.raise_for_status()
                data = r.json()
                return vid, data if isinstance(data, dict) else None
            except Exception:
                return vid, None

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_fetch_detail, vid) for vid in sorted(unique_vuln_ids)[:80]]
            for fut in as_completed(futs):
                vid, detail = fut.result()
                if detail is not None:
                    vuln_cache[vid] = detail

        for dep, ids in matched_ids_per_dep:
            for vid in ids:
                detail = vuln_cache.get(vid) or {"id": vid, "summary": f"Vulnerability {vid}"}
                hits.append((dep, detail))
        return hits, complete
    finally:
        if own_client:
            client.close()


def is_version_only_outdated_candidate(cand: AuditCandidate) -> bool:
    """Return True for registry version/deprecation drift without a known CVE/advisory."""
    return (
        cand.category == "dep_outdated"
        and cand.source == "registry"
        and not cand.advisory_ids
    )


def check_major_outdated_dependencies(
    deps: list[DependencyRecord],
    *,
    http_client: httpx.Client | None = None,
    timeout: float = 10.0,
    max_checks: int = 250,
) -> tuple[list[AuditCandidate], bool]:
    """Flag direct dependencies that are at least one MAJOR version behind latest stable as P2 informational.

    Version-only lag without a known CVE/vulnerability/advisory is always capped at `P2` so it
    never creates high-priority P0/P1 noise duplicating dependency trackers.
    Returns `(items, complete)`.
    """
    # Only check direct dependencies (avoid transitive noise); cap to keep scans fast.
    direct = [
        d
        for d in deps
        if d.is_direct
        and d.ecosystem in ("PyPI", "npm", "Go")
        and _is_safe_pkg_name(d.ecosystem, d.name)
        and not d.name.startswith("roe-")
    ]
    # Deduplicate by (ecosystem, normalized name, manifest_path)
    unique: list[DependencyRecord] = []
    seen: set[tuple[str, str, str]] = set()
    for d in direct:
        key = (d.ecosystem, _normalize_pkg(d.ecosystem, d.name), d.manifest_path)
        if key not in seen:
            seen.add(key)
            unique.append(d)
    truncated = len(unique) > max_checks
    unique = unique[:max_checks]
    if not unique:
        return [], True

    own_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout)
    latest_cache: dict[tuple[str, str], tuple[str | None, bool, bool]] = {}

    def _lookup_latest(dep: DependencyRecord) -> tuple[tuple[str, str], str | None, bool, bool]:
        ckey = (dep.ecosystem, _normalize_pkg(dep.ecosystem, dep.name))
        try:
            if dep.ecosystem == "PyPI":
                resp = client.get(PYPI_JSON_URL.format(pkg=quote(dep.name, safe="")))
                if resp.status_code == 404:
                    return ckey, None, False, True
                if resp.status_code != 200:
                    return ckey, None, False, False
                data = resp.json()
                info = data.get("info") or {}
                ver = str(info.get("version") or "").strip() or None
                yanked = bool(info.get("yanked"))
                return ckey, ver, yanked, True
            if dep.ecosystem == "npm":
                encoded = quote(dep.name, safe="")
                resp = client.get(NPM_LATEST_URL.format(pkg=encoded))
                if resp.status_code == 404:
                    return ckey, None, False, True
                if resp.status_code != 200:
                    return ckey, None, False, False
                data = resp.json()
                ver = str(data.get("version") or "").strip() or None
                deprecated = bool(data.get("deprecated"))
                return ckey, ver, deprecated, True
            if dep.ecosystem == "Go":
                mod_escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), dep.name)
                resp = client.get(GO_LATEST_URL.format(mod=quote(mod_escaped, safe="/!")))
                if resp.status_code == 404:
                    return ckey, None, False, True
                if resp.status_code != 200:
                    return ckey, None, False, False
                data = resp.json()
                ver = str(data.get("Version") or "").strip() or None
                return ckey, ver, False, True
        except Exception:
            return ckey, None, False, False
        return ckey, None, False, True

    try:
        distinct_lookups: dict[tuple[str, str], DependencyRecord] = {}
        for d in unique:
            distinct_lookups.setdefault((d.ecosystem, _normalize_pkg(d.ecosystem, d.name)), d)
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_lookup_latest, d) for d in distinct_lookups.values()]
            for fut in as_completed(futs):
                ckey, latest_ver, is_deprecated, ok = fut.result()
                latest_cache[ckey] = (latest_ver, is_deprecated, ok)
    finally:
        if own_client:
            client.close()

    had_errors = truncated or any(not ok for _, _, ok in latest_cache.values())
    candidates: list[AuditCandidate] = []
    for dep in unique:
        ckey = (dep.ecosystem, _normalize_pkg(dep.ecosystem, dep.name))
        latest_ver, is_deprecated, _ok = latest_cache.get(ckey, (None, False, False))
        cur_sem = _parse_semver(dep.version)
        lat_sem = _parse_semver(latest_ver) if latest_ver else None
        if not is_deprecated:
            if cur_sem is None or lat_sem is None:
                continue
            if lat_sem[3]:  # ignore prerelease latest
                continue
            # Strictly major versions behind only (user requirement #2).
            if lat_sem[0] <= cur_sem[0]:
                continue
            major_lag = lat_sem[0] - cur_sem[0]
        else:
            major_lag = max(0, (lat_sem[0] - cur_sem[0]) if (cur_sem and lat_sem) else 0)

        # Version-only major lag or upstream deprecation without a known CVE/advisory
        # must never be emitted as P0/P1 security noise. Real CVEs are reported via `dep_vuln`.
        severity: AuditSeverity = "P2"
        risk: AuditRisk = "medium" if is_deprecated else "low"
        title = (
            f"Deprecated package: {dep.name} ({dep.version})"
            if is_deprecated
            else f"Major version behind: {dep.name} ({dep.version} → {latest_ver})"
        )
        summary = (
            f"`{dep.name}` in `{dep.manifest_path}` is marked deprecated/yanked upstream (pinned `{dep.version}`)."
            if is_deprecated
            else (
                f"Direct dependency `{dep.name}` in `{dep.manifest_path}` is {major_lag} major "
                f"version{'s' if major_lag != 1 else ''} behind latest stable (`{dep.version}` → `{latest_ver}`)."
            )
        )
        upgrade_cmd = _default_upgrade_command(dep.ecosystem, dep.name, latest_ver, dep.manifest_path)
        fp = make_audit_fingerprint("dep_outdated", dep.ecosystem, _normalize_pkg(dep.ecosystem, dep.name), dep.manifest_path)
        candidates.append(
            AuditCandidate(
                audit_kind="security",
                fingerprint=fp,
                category="dep_outdated",
                action_type="upgrade",
                severity=severity,
                risk_level=risk,
                reachability="dev_only" if dep.is_dev else "needs_review",
                source="registry",
                title=title,
                summary=summary,
                path=dep.manifest_path,
                start_line=dep.line,
                package_name=dep.name,
                ecosystem=dep.ecosystem,
                current_version=dep.version,
                target_version=latest_ver,
                bundle_key=f"{dep.ecosystem.lower()}-major-upgrades",
                evidence={
                    "is_direct": dep.is_direct,
                    "is_dev": dep.is_dev,
                    "major_lag": major_lag,
                    "deprecated": is_deprecated,
                },
                remediation={"upgrade_commands": [upgrade_cmd] if upgrade_cmd else []},
            )
        )
    return candidates, (not had_errors)


def _default_upgrade_command(
    ecosystem: str, pkg_name: str, target_version: str | None, manifest_path: str
) -> str:
    if not _is_safe_pkg_name(ecosystem, pkg_name):
        return ""
    parent = Path(manifest_path).parent
    cd_prefix = f"cd {shlex.quote(str(parent))} && " if parent != Path(".") else ""
    safe_pkg = shlex.quote(pkg_name)
    safe_ver = target_version.strip() if target_version and re.match(r"^[A-Za-z0-9._+-]+$", target_version.strip()) else None
    if ecosystem == "PyPI":
        if Path(manifest_path).name == "uv.lock":
            return f"{cd_prefix}uv lock --upgrade-package {safe_pkg}"
        if safe_ver:
            return f"{cd_prefix}uv add {shlex.quote(f'{pkg_name}>={safe_ver}')}"
        return f"{cd_prefix}uv lock --upgrade-package {safe_pkg}"
    if ecosystem == "npm":
        spec = f"{pkg_name}@{safe_ver}" if safe_ver else f"{pkg_name}@latest"
        return f"{cd_prefix}npm install {shlex.quote(spec)}"
    if ecosystem == "Go":
        spec = f"{pkg_name}@{safe_ver}" if safe_ver else f"{pkg_name}@latest"
        return f"{cd_prefix}go get {shlex.quote(spec)} && go mod tidy"
    return ""


def scan_dockerfiles_and_workflows(
    worktree_root: Path, tracked_files: list[str]
) -> list[AuditCandidate]:
    """Inspect Dockerfiles for EOL base images and GitHub Actions workflows for security risks."""
    candidates: list[AuditCandidate] = []
    for rel in tracked_files:
        p = Path(rel)
        full = worktree_root / rel
        if not full.is_file():
            continue

        # Dockerfiles: EOL base runtime images
        if p.name == "Dockerfile" or p.name.startswith("Dockerfile."):
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
            for idx, line in enumerate(lines, start=1):
                m = DOCKER_FROM_RE.match(line)
                if not m:
                    continue
                image = m.group(1).rsplit("/", 1)[-1].lower()
                tag = m.group(2).strip()
                if image in EOL_DOCKER_RUNTIMES:
                    min_ver, advice = EOL_DOCKER_RUNTIMES[image]
                    ver_match = re.match(r"^(\d+)(?:\.(\d+))?", tag)
                    if ver_match:
                        cur_tuple = (int(ver_match.group(1)), int(ver_match.group(2) or 0))
                        if cur_tuple < min_ver:
                            fp = make_audit_fingerprint("docker_eol", rel, image, tag)
                            candidates.append(
                                AuditCandidate(
                                    audit_kind="security",
                                    fingerprint=fp,
                                    category="dep_outdated",
                                    action_type="upgrade",
                                    severity="P1",
                                    risk_level="medium",
                                    reachability="reachable",
                                    source="static_config",
                                    title=f"EOL Docker base image: {image}:{tag}",
                                    summary=f"`{rel}:{idx}` uses `{image}:{tag}`. {advice}",
                                    path=rel,
                                    start_line=idx,
                                    end_line=idx,
                                    package_name=image,
                                    ecosystem="Docker",
                                    current_version=tag,
                                    bundle_key="docker-base-images",
                                    evidence={"from_line": line.strip()},
                                )
                            )

        # GitHub Actions workflows: mutable third-party refs + script injection
        if rel.startswith(".github/workflows/") and p.suffix in (".yml", ".yaml"):
            text = full.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            for idx, line in enumerate(lines, start=1):
                m = GH_ACTION_USES_RE.match(line)
                if m:
                    action_ref = m.group(1)
                    version_ref = m.group(2)
                    owner = action_ref.split("/", 1)[0].lower()
                    if owner not in TRUSTED_ACTION_OWNERS and version_ref.lower() in (
                        "main",
                        "master",
                        "head",
                    ):
                        fp = make_audit_fingerprint("ci_unpinned_action", rel, action_ref, version_ref)
                        candidates.append(
                            AuditCandidate(
                                audit_kind="security",
                                fingerprint=fp,
                                category="ci_security",
                                action_type="pin_action",
                                severity="P1",
                                risk_level="low",
                                reachability="reachable",
                                source="static_config",
                                title=f"Unpinned third-party GitHub Action: {action_ref}@{version_ref}",
                                summary=(
                                    f"`{rel}:{idx}` references `{action_ref}@{version_ref}` on a mutable branch. "
                                    "Pin third-party actions to a full 40-char commit SHA to prevent supply-chain compromise."
                                ),
                                path=rel,
                                start_line=idx,
                                end_line=idx,
                                package_name=action_ref,
                                ecosystem="GitHub Actions",
                                current_version=version_ref,
                                evidence={"line": line.strip()},
                            )
                        )
                if GH_INJECTION_EXPR_RE.search(line):
                    fp = make_audit_fingerprint("ci_script_injection", rel, str(idx))
                    candidates.append(
                        AuditCandidate(
                            audit_kind="security",
                            fingerprint=fp,
                            category="ci_security",
                            action_type="patch",
                            severity="P0",
                            risk_level="high",
                            reachability="reachable",
                            source="static_config",
                            title=f"GitHub Actions script injection risk in {p.name}",
                            summary=(
                                f"`{rel}:{idx}` interpolates untrusted PR/issue metadata directly in a workflow expression. "
                                "Pass the value through an `env:` variable instead of `${{ ... }}` inside shell `run:` blocks."
                            ),
                            path=rel,
                            start_line=idx,
                            end_line=idx,
                            ecosystem="GitHub Actions",
                            advisory_ids=["CWE-78"],
                            evidence={"line": line.strip()[:240]},
                        )
                    )
    return candidates


def scan_committed_secrets(worktree_root: Path, tracked_files: list[str]) -> list[AuditCandidate]:
    """Deterministic scan for accidentally committed private keys, API tokens, or live .env files."""
    candidates: list[AuditCandidate] = []
    for rel in tracked_files:
        p = Path(rel)
        if not is_non_test_code_path(rel):
            continue
        # Flag committed .env files (not .env.example / .env.template / .env.sample)
        if p.name == ".env" or (
            p.name.startswith(".env.")
            and not any(tok in p.name.lower() for tok in ("example", "sample", "template", "dist", "test"))
        ):
            fp = make_audit_fingerprint("secret_env_file", rel)
            candidates.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="secret",
                    action_type="rotate_secret",
                    severity="P0",
                    risk_level="high",
                    reachability="reachable",
                    source="secret_scan",
                    title=f"Tracked environment secret file: {rel}",
                    summary=f"`{rel}` is committed to git. Remove from git history, ignore via `.gitignore`, and rotate any exposed credentials.",
                    path=rel,
                    advisory_ids=["CWE-798"],
                )
            )
            continue

        if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".lock", ".pdf", ".woff", ".woff2"):
            continue
        full = worktree_root / rel
        if not full.is_file() or full.stat().st_size > 512_000:
            continue
        text = full.read_text(encoding="utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            lower = line.lower()
            if "example" in lower or "placeholder" in lower or "dummy" in lower or "fake" in lower:
                continue
            for code, desc, regex in SECRET_PATTERNS:
                if regex.search(line):
                    fp = make_audit_fingerprint("secret_pattern", rel, code, str(idx))
                    candidates.append(
                        AuditCandidate(
                            audit_kind="security",
                            fingerprint=fp,
                            category="secret",
                            action_type="rotate_secret",
                            severity="P0",
                            risk_level="high",
                            reachability="reachable",
                            source="secret_scan",
                            title=f"{desc} ({p.name}:{idx})",
                            summary=f"Matched `{code}` pattern at `{rel}:{idx}`. Verify whether this is a live credential; if so, revoke/rotate immediately and remove from git.",
                            path=rel,
                            start_line=idx,
                            end_line=idx,
                            advisory_ids=["CWE-798"],
                            evidence={"pattern": code},
                        )
                    )
                    break
    return candidates


def run_whole_repo_semgrep_chunked(
    worktree_root: Path,
    tracked_files: list[str],
    *,
    semgrep_bin: str = "semgrep",
    opengrep_bin: str = "opengrep",
    extra_configs: tuple[str, ...] = (),
    timeout_per_chunk: float = 45.0,
    total_timeout: float = 180.0,
    chunk_size: int = 200,
) -> tuple[list[AuditCandidate], bool, str]:
    """Run bundled core + audit Opengrep/Semgrep rules across ALL tracked non-test files in chunks.

    Removes the legacy 250-file truncation cap while keeping per-chunk and overall wall-clock bounds.
    Returns `(candidates, complete, engine_name)`.
    """
    import time

    resolved_bin, engine_name = resolve_sast_binary(semgrep_bin, opengrep_bin)
    if not resolved_bin:
        return [], False, engine_name

    configs: list[str] = []
    if AUDIT_SEMGREP_RULES.is_file():
        configs.append(str(AUDIT_SEMGREP_RULES))
    configs.extend(extra_configs)

    eligible: list[str] = []
    for rel in tracked_files:
        if not is_non_test_code_path(rel):
            continue
        p = Path(rel)
        if p.suffix.lower() not in SEMGREP_EXTENSIONS and p.name != "Dockerfile":
            continue
        eligible.append(rel)

    if not eligible:
        return [], True, engine_name

    started = time.monotonic()
    candidates: list[AuditCandidate] = []
    seen_fps: set[str] = set()
    complete = True

    for offset in range(0, len(eligible), max(25, chunk_size)):
        elapsed = time.monotonic() - started
        remaining = total_timeout - elapsed
        if remaining < 5.0:
            complete = False
            break
        chunk = eligible[offset : offset + max(25, chunk_size)]
        chunk_status: list[str] = []
        warnings = check_semgrep(
            worktree_root,
            chunk,
            semgrep_bin=resolved_bin,
            opengrep_bin="",
            extra_configs=configs,
            hunk_map=None,
            timeout=min(timeout_per_chunk, remaining),
            max_files=None,
            max_warnings=200,
            status_out=chunk_status,
        )
        if chunk_status and chunk_status[-1] != "ok":
            complete = False
        for w in warnings:
            fp = make_audit_fingerprint("sast", w.path, w.code, str(w.line))
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            combined_text = f"{w.title} {w.detail}"
            cwe_matches = re.findall(r"CWE-\d+", combined_text)
            asvs_matches = re.findall(r"ASVS-(V\d+(?:\.\d+)*)", combined_text)
            asvs_id = asvs_matches[0] if asvs_matches else None
            candidates.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="sast",
                    action_type="patch",
                    severity=w.severity,
                    risk_level="medium" if w.severity == "P1" else "low",
                    reachability="needs_review",
                    verification_status="static_only",
                    asvs_id=asvs_id,
                    source=engine_name,
                    title=w.title,
                    summary=w.detail,
                    path=w.path,
                    start_line=w.line,
                    end_line=w.line,
                    advisory_ids=sorted(set(cwe_matches)),
                    evidence={"semgrep_rule": w.code, "sast_engine": engine_name},
                )
            )
    return candidates, complete, engine_name


def run_whole_repo_semgrep(
    worktree_root: Path,
    tracked_files: list[str],
    *,
    semgrep_bin: str = "semgrep",
    opengrep_bin: str = "opengrep",
    extra_configs: tuple[str, ...] = (),
    timeout: float = 45.0,
) -> list[AuditCandidate]:
    """Run bundled core + audit Opengrep/Semgrep rules across all tracked non-test source files."""
    candidates, _complete, _engine = run_whole_repo_semgrep_chunked(
        worktree_root,
        tracked_files,
        semgrep_bin=semgrep_bin,
        opengrep_bin=opengrep_bin,
        extra_configs=extra_configs,
        timeout_per_chunk=timeout,
    )
    return candidates


def run_gitleaks_scan(
    worktree_root: Path,
    *,
    gitleaks_bin: str = "gitleaks",
    timeout: float = 45.0,
) -> tuple[list[AuditCandidate], str]:
    """Run offline Gitleaks secret detection (`--no-git`) when binary is available.

    Returns `(candidates, status)` where status is `'ok' | 'unavailable' | 'error'`.
    """
    resolved = shutil.which((gitleaks_bin or "").strip() or "gitleaks")
    if not resolved:
        return [], "unavailable"
    import tempfile

    report_fd, report_path_str = tempfile.mkstemp(prefix="bisect-gitleaks-", suffix=".json")
    report_path = Path(report_path_str)
    try:
        import os

        os.close(report_fd)
        proc = subprocess.run(
            [
                resolved,
                "detect",
                "--source",
                str(worktree_root.resolve()),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--exit-code",
                "0",
                "--no-banner",
            ],
            cwd=worktree_root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(5.0, timeout),
            check=False,
        )
        if proc.returncode not in (0, 1) or not report_path.is_file():
            return [], "error"
        raw = report_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            return [], "ok"
        items = json.loads(raw)
        if not isinstance(items, list):
            return [], "ok"
        root = worktree_root.resolve()
        out: list[AuditCandidate] = []
        for entry in items[:80]:
            if not isinstance(entry, dict):
                continue
            file_raw = str(entry.get("File") or "").strip()
            if not file_raw:
                continue
            cand_p = Path(file_raw)
            try:
                rel = str((cand_p.resolve() if cand_p.is_absolute() else (root / cand_p).resolve()).relative_to(root))
            except ValueError:
                rel = file_raw.lstrip("/")
            if not is_non_test_code_path(rel):
                continue
            line_no = int(entry.get("StartLine") or 1)
            rule_id = str(entry.get("RuleID") or "secret")
            desc = str(entry.get("Description") or rule_id)
            fp = make_audit_fingerprint("gitleaks", rel, rule_id, str(line_no))
            out.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="secret",
                    action_type="rotate_secret",
                    severity="P0",
                    risk_level="high",
                    reachability="reachable",
                    sensitivity="restricted",
                    verification_status="static_only",
                    asvs_id="V14.3.1",
                    source="gitleaks",
                    title=f"Gitleaks: {desc} ({Path(rel).name}:{line_no})",
                    summary=(
                        f"Gitleaks rule `{rule_id}` matched potential secret material at `{rel}:{line_no}`. "
                        "Never store credentials in source; revoke/rotate immediately if live."
                    ),
                    path=rel,
                    start_line=line_no,
                    end_line=line_no,
                    advisory_ids=["CWE-798", "ASVS-V14.3.1"],
                    evidence={"rule_id": rule_id},
                )
            )
        return out, "ok"
    except Exception as exc:
        logger.warning("Gitleaks scan failed (%s).", type(exc).__name__)
        return [], "error"
    finally:
        try:
            report_path.unlink(missing_ok=True)
        except OSError:
            pass


def run_trivy_config_scan(
    worktree_root: Path,
    *,
    trivy_bin: str = "trivy",
    timeout: float = 60.0,
) -> tuple[list[AuditCandidate], str]:
    """Run offline Trivy IaC/misconfiguration scan (`trivy config`) when binary is available.

    Returns `(candidates, status)` where status is `'ok' | 'unavailable' | 'error'`.
    """
    resolved = shutil.which((trivy_bin or "").strip() or "trivy")
    if not resolved:
        return [], "unavailable"
    try:
        proc = subprocess.run(
            [
                resolved,
                "config",
                "--format",
                "json",
                "--quiet",
                "--severity",
                "HIGH,CRITICAL",
                str(worktree_root.resolve()),
            ],
            cwd=worktree_root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(5.0, timeout),
            check=False,
        )
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            return [], "error"
        payload = json.loads(proc.stdout)
        results = payload.get("Results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            return [], "ok"
        out: list[AuditCandidate] = []
        for res in results:
            if not isinstance(res, dict):
                continue
            target = str(res.get("Target") or "").strip().lstrip("/")
            for mis in (res.get("Misconfigurations") or [])[:40]:
                if not isinstance(mis, dict) or str(mis.get("Status") or "").upper() == "PASS":
                    continue
                mid = str(mis.get("ID") or mis.get("AVDID") or "trivy-iac")
                title = str(mis.get("Title") or mid)[:180]
                desc = str(mis.get("Message") or mis.get("Description") or title)[:1000]
                raw_sev = str(mis.get("Severity") or "HIGH")
                sev = _cvss_to_severity(None, raw_sev)
                meta = mis.get("CauseMetadata") or {}
                start_line = meta.get("StartLine")
                end_line = meta.get("EndLine") or start_line
                fp = make_audit_fingerprint("trivy_iac", target, mid, str(start_line or 0))
                out.append(
                    AuditCandidate(
                        audit_kind="security",
                        fingerprint=fp,
                        category="iac_misconfig",
                        action_type="patch",
                        severity=sev,
                        risk_level="high" if sev == "P0" else "medium",
                        reachability="reachable",
                        sensitivity="restricted",
                        verification_status="static_only",
                        asvs_id="V13.1.1",
                        source="trivy",
                        title=f"IaC ({mid}): {title}",
                        summary=desc,
                        path=target,
                        start_line=int(start_line) if isinstance(start_line, int) else None,
                        end_line=int(end_line) if isinstance(end_line, int) else None,
                        advisory_ids=[mid, "ASVS-V13.1.1"],
                        evidence={
                            "playbook": "iac_misconfig",
                            "trivy_id": mid,
                            "resolution": str(mis.get("Resolution") or "")[:500],
                        },
                    )
                )
        return out[:80], "ok"
    except Exception as exc:
        logger.warning("Trivy IaC scan failed (%s).", type(exc).__name__)
        return [], "error"


def _dependabot_ecosystem(raw: str | None) -> str:
    low = (raw or "").strip().lower()
    mapping = {
        "pip": "PyPI",
        "pypi": "PyPI",
        "npm": "npm",
        "go": "Go",
        "gomod": "Go",
        "actions": "GitHub Actions",
        "rubygems": "RubyGems",
        "cargo": "crates.io",
        "maven": "Maven",
    }
    return mapping.get(low, raw or "unknown")


def run_deterministic_security_scan(
    worktree_root: Path,
    *,
    owner: str,
    repo_name: str,
    gh: GitHubClient | None = None,
    enable_semgrep: bool = True,
    semgrep_bin: str = "semgrep",
    opengrep_bin: str = "opengrep",
    gitleaks_bin: str = "gitleaks",
    trivy_bin: str = "trivy",
    semgrep_configs: tuple[str, ...] = (),
    query_external_apis: bool = True,
    http_client: httpx.Client | None = None,
) -> SecurityScanBundle:
    """Execute all zero-token Security scanners and merge Dependabot + OSV + SAST + Major Drift."""
    tracked = _list_tracked_files(worktree_root)
    verify_commands = discover_verify_commands(worktree_root, tracked)
    deps = parse_repository_dependencies(worktree_root, tracked)

    # Deduplicated vulnerability map keyed by (ecosystem, normalized_pkg, primary_advisory)
    vuln_by_key: dict[tuple[str, str, str], AuditCandidate] = {}
    dependabot_status = "skipped"
    secret_scanning_status = "skipped"
    code_scanning_status = "skipped"
    dependabot_count = 0
    osv_count = 0

    # 1. GitHub Dependabot, Secret Scanning, and Code Scanning alerts (lean on GitHub first!)
    gh_extra_candidates: list[AuditCandidate] = []
    if gh is not None:
        dep_alerts, dependabot_status = fetch_dependabot_alerts(gh, owner, repo_name)
        for alert in dep_alerts:
            dep_info = alert.get("dependency") or {}
            pkg_info = dep_info.get("package") or {}
            adv = alert.get("security_advisory") or {}
            vuln_info = alert.get("security_vulnerability") or {}
            eco = _dependabot_ecosystem(pkg_info.get("ecosystem"))
            pkg_name = str(pkg_info.get("name") or "").strip()
            if not pkg_name:
                continue
            ghsa_id = str(adv.get("ghsa_id") or "").strip()
            cve_id = str(adv.get("cve_id") or "").strip()
            primary_id = cve_id or ghsa_id or f"dependabot-{alert.get('number')}"
            advisories = [x for x in (cve_id, ghsa_id) if x]
            manifest_path = str(dep_info.get("manifest_path") or "")
            fixed_ver = str(((vuln_info.get("first_patched_version") or {}).get("identifier")) or "") or None
            vulnerable_range = str(vuln_info.get("vulnerable_version_range") or "")
            cvss_score = (adv.get("cvss") or {}).get("score")
            sev = _cvss_to_severity(
                float(cvss_score) if isinstance(cvss_score, int | float) else None,
                str(adv.get("severity") or vuln_info.get("severity") or ""),
            )
            scope = str(dep_info.get("scope") or "").lower()
            norm_pkg = _normalize_pkg(eco, pkg_name)
            fp = make_audit_fingerprint("dep_vuln", eco, norm_pkg, primary_id, manifest_path)
            cand = AuditCandidate(
                audit_kind="security",
                fingerprint=fp,
                category="dep_vuln",
                action_type="upgrade",
                severity=sev,
                risk_level="high" if sev == "P0" else ("medium" if sev == "P1" else "low"),
                reachability="dev_only" if scope == "development" else "needs_review",
                source="dependabot",
                title=f"{pkg_name}: {str(adv.get('summary') or primary_id)[:180]}",
                summary=str(adv.get("description") or adv.get("summary") or "")[:1200],
                path=manifest_path,
                package_name=pkg_name,
                ecosystem=eco,
                current_version=vulnerable_range or None,
                target_version=fixed_ver,
                bundle_key=f"{eco.lower()}-security-patches",
                advisory_ids=advisories or [primary_id],
                evidence={
                    "dependabot_alert_number": alert.get("number"),
                    "dependabot_url": alert.get("html_url"),
                    "cvss_score": cvss_score,
                    "scope": scope or "runtime",
                },
                remediation={
                    "upgrade_commands": [
                        c
                        for c in [_default_upgrade_command(eco, pkg_name, fixed_ver, manifest_path)]
                        if c
                    ],
                    "verify_commands": verify_commands,
                },
            )
            for aid in advisories or [primary_id]:
                vuln_by_key[(eco, norm_pkg, aid.upper())] = cand
            dependabot_count += 1

        sec_alerts, secret_scanning_status = fetch_secret_scanning_alerts(gh, owner, repo_name)
        for alert in sec_alerts:
            num = alert.get("number")
            secret_type = str(alert.get("secret_type_display_name") or alert.get("secret_type") or "secret")
            fp = make_audit_fingerprint("gh_secret_alert", str(num or secret_type))
            gh_extra_candidates.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="secret",
                    action_type="rotate_secret",
                    severity="P0",
                    risk_level="high",
                    reachability="reachable",
                    source="secret_scanning",
                    title=f"GitHub Secret Scanning: {secret_type} (#{num})",
                    summary=f"Open GitHub secret scanning alert #{num} for `{secret_type}`. Revoke/rotate the exposed secret immediately.",
                    advisory_ids=[f"GH-SECRET-{num}"],
                    evidence={"alert_url": alert.get("html_url"), "secret_type": secret_type},
                )
            )

        code_alerts, code_scanning_status = fetch_code_scanning_alerts(gh, owner, repo_name)
        for alert in code_alerts:
            rule = alert.get("rule") or {}
            inst = alert.get("most_recent_instance") or {}
            loc = inst.get("location") or {}
            rel_path = str(loc.get("path") or "")
            rule_id = str(rule.get("id") or f"code-scan-{alert.get('number')}")
            fp = make_audit_fingerprint("gh_code_scan", rel_path, rule_id, str(loc.get("start_line") or 0))
            sev = _cvss_to_severity(None, str(rule.get("security_severity_level") or rule.get("severity") or ""))
            gh_extra_candidates.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="sast",
                    action_type="patch",
                    severity=sev,
                    risk_level="high" if sev == "P0" else "medium",
                    reachability="needs_review",
                    source="code_scanning",
                    title=f"Code Scanning: {str(rule.get('description') or rule_id)[:180]}",
                    summary=str((inst.get("message") or {}).get("text") or rule.get("full_description") or "")[:1000],
                    path=rel_path,
                    start_line=loc.get("start_line"),
                    end_line=loc.get("end_line"),
                    advisory_ids=[rule_id],
                    evidence={"alert_url": alert.get("html_url"), "tool": (alert.get("tool") or {}).get("name")},
                    remediation={"verify_commands": verify_commands},
                )
            )

    # 2. OSV.dev vulnerability check (catches vulns even when Dependabot isn't enabled or misses uv.lock)
    incomplete_sources: set[str] = set()
    if gh is None or dependabot_status != "ok":
        incomplete_sources.add("dependabot")
    if gh is None or secret_scanning_status != "ok":
        incomplete_sources.add("secret_scanning")
    if gh is None or code_scanning_status != "ok":
        incomplete_sources.add("code_scanning")

    if query_external_apis and deps:
        osv_hits, osv_complete = query_osv_vulnerabilities(deps, http_client=http_client)
        if not osv_complete:
            incomplete_sources.add("osv")
        for dep, vuln in osv_hits:
            vid = str(vuln.get("id") or "")
            aliases = [str(a) for a in (vuln.get("aliases") or []) if isinstance(a, str)]
            all_ids = [x for x in dict.fromkeys([*aliases, vid]) if x]
            norm_pkg = _normalize_pkg(dep.ecosystem, dep.name)
            # Check if Dependabot already reported this exact advisory for this package.
            existing: AuditCandidate | None = None
            for aid in all_ids:
                existing = vuln_by_key.get((dep.ecosystem, norm_pkg, aid.upper()))
                if existing is not None:
                    break
            fixed_ver = _extract_osv_fixed_version(vuln, dep.ecosystem, dep.name)
            if existing is not None:
                # Enrich Dependabot alert with exact pinned lockfile version & direct flag!
                existing.current_version = dep.version
                if fixed_ver and not existing.target_version:
                    existing.target_version = fixed_ver
                existing.evidence["is_direct"] = dep.is_direct
                existing.evidence["lockfile_path"] = dep.manifest_path
                continue
            sev, cvss = _extract_osv_severity(vuln)
            primary_id = next((a for a in aliases if a.startswith("CVE-")), vid)
            fp = make_audit_fingerprint("dep_vuln", dep.ecosystem, norm_pkg, primary_id, dep.manifest_path)
            cand = AuditCandidate(
                audit_kind="security",
                fingerprint=fp,
                category="dep_vuln",
                action_type="upgrade",
                severity=sev,
                risk_level="high" if sev == "P0" else ("medium" if sev == "P1" else "low"),
                reachability="dev_only" if dep.is_dev else "needs_review",
                source="osv",
                title=f"{dep.name} ({dep.version}): {str(vuln.get('summary') or primary_id)[:180]}",
                summary=str(vuln.get("details") or vuln.get("summary") or "")[:1200],
                path=dep.manifest_path,
                start_line=dep.line,
                package_name=dep.name,
                ecosystem=dep.ecosystem,
                current_version=dep.version,
                target_version=fixed_ver,
                bundle_key=f"{dep.ecosystem.lower()}-security-patches",
                advisory_ids=all_ids,
                evidence={
                    "cvss_score": cvss,
                    "is_direct": dep.is_direct,
                    "is_dev": dep.is_dev,
                    "osv_id": vid,
                },
                remediation={
                    "upgrade_commands": [
                        c
                        for c in [_default_upgrade_command(dep.ecosystem, dep.name, fixed_ver, dep.manifest_path)]
                        if c
                    ],
                    "verify_commands": verify_commands,
                },
            )
            for aid in all_ids or [primary_id]:
                vuln_by_key[(dep.ecosystem, norm_pkg, aid.upper())] = cand
            osv_count += 1

    else:
        if not query_external_apis:
            incomplete_sources.add("osv")

    # Deduplicate merged vuln candidates by fingerprint
    unique_vulns: dict[str, AuditCandidate] = {}
    for cand in vuln_by_key.values():
        unique_vulns[cand.fingerprint] = cand

    # 3. Direct dependency major-version lag (major only unless security patch above!)
    if query_external_apis:
        outdated_candidates, registry_complete = check_major_outdated_dependencies(
            deps, http_client=http_client
        )
        if not registry_complete:
            incomplete_sources.add("registry")
    else:
        outdated_candidates = []
        incomplete_sources.add("registry")
    for c in outdated_candidates:
        c.remediation.setdefault("verify_commands", verify_commands)

    # 4. Dockerfiles, GitHub Actions security, committed secrets, Attack-Surface Cartographer,
    #    whole-repo chunked Opengrep/Semgrep SAST, and optional Gitleaks/Trivy CLI scanners
    config_candidates = scan_dockerfiles_and_workflows(worktree_root, tracked)
    secret_candidates = scan_committed_secrets(worktree_root, tracked)
    attack_surface = build_attack_surface_inventory(worktree_root, tracked)
    gitleaks_candidates, gitleaks_status = run_gitleaks_scan(
        worktree_root, gitleaks_bin=gitleaks_bin
    )
    if gitleaks_status != "ok":
        incomplete_sources.add("gitleaks")
    trivy_candidates, trivy_status = run_trivy_config_scan(
        worktree_root, trivy_bin=trivy_bin
    )
    if trivy_status != "ok":
        incomplete_sources.add("trivy")

    sast_engine = "semgrep"
    if enable_semgrep:
        sast_candidates, sast_complete, sast_engine = run_whole_repo_semgrep_chunked(
            worktree_root,
            tracked,
            semgrep_bin=semgrep_bin,
            opengrep_bin=opengrep_bin,
            extra_configs=semgrep_configs,
        )
        if not sast_complete:
            incomplete_sources.add(sast_engine)
            incomplete_sources.add("semgrep")
            incomplete_sources.add("opengrep")
    else:
        sast_candidates = []
        incomplete_sources.add("semgrep")
        incomplete_sources.add("opengrep")
    for c in (
        *config_candidates,
        *secret_candidates,
        *attack_surface.deterministic_candidates,
        *gitleaks_candidates,
        *trivy_candidates,
        *sast_candidates,
    ):
        c.remediation.setdefault("verify_commands", verify_commands)

    all_candidates = [
        *unique_vulns.values(),
        *gh_extra_candidates,
        *outdated_candidates,
        *config_candidates,
        *secret_candidates,
        *attack_surface.deterministic_candidates,
        *gitleaks_candidates,
        *trivy_candidates,
        *sast_candidates,
    ]
    # Final dedup by fingerprint
    by_fp: dict[str, AuditCandidate] = {}
    for c in all_candidates:
        by_fp[c.fingerprint] = c
    deduped = list(by_fp.values())

    metrics = {
        "total_dependencies": len(deps),
        "direct_dependencies": sum(1 for d in deps if d.is_direct),
        "vulnerable_packages": len({c.package_name for c in unique_vulns.values() if c.package_name}),
        "dependabot_alerts": dependabot_count,
        "osv_advisories": osv_count,
        "major_outdated_packages": len(outdated_candidates),
        "sast_findings": sum(1 for c in deduped if c.category == "sast"),
        "secret_findings": sum(1 for c in deduped if c.category == "secret"),
        "ci_security_findings": sum(1 for c in deduped if c.category == "ci_security"),
        "appsec_static_findings": len(attack_surface.deterministic_candidates) + len(trivy_candidates),
        "sast_engine": sast_engine,
        "gitleaks_status": gitleaks_status,
        "trivy_status": trivy_status,
        "attack_surface": attack_surface.to_summary_dict(),
        "dependabot_api_status": dependabot_status,
        "secret_scanning_status": secret_scanning_status,
        "code_scanning_status": code_scanning_status,
        "incomplete_sources": sorted(incomplete_sources),
    }
    return SecurityScanBundle(
        candidates=deduped,
        metrics=metrics,
        verify_commands=verify_commands,
        dependencies_scanned=len(deps),
        attack_surface=attack_surface,
    )
