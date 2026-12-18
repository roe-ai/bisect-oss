"""Zero-token deterministic CI/CD & Test Suite forensics scanner.

Detects LLM-era test bloat, dead production code kept alive only by tests, mock-theater,
brittle private-symbol coupling, duplicate test clusters, skipped test graveyards,
static GitHub Actions inefficiencies, and real CI job latency/flakiness telemetry.
"""
from __future__ import annotations

import ast
import hashlib
import logging
import re
import subprocess
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from roe_bisect.audits.github_signals import fetch_actions_ci_metrics
from roe_bisect.audits.schemas import (
    AuditCandidate,
    CiTestScanBundle,
    TestFileMetrics,
    make_audit_fingerprint,
)
from roe_bisect.audits.security_scanner import _list_tracked_files, discover_verify_commands
from roe_bisect.github_client import GitHubClient
from roe_bisect.reviewer.routing import is_non_test_code_path
from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

CODE_EXTENSIONS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go"})
SAFETY_COMMIT_RE = re.compile(
    r"\b(revert|hotfix|cve-\d+|security|regression|incident|postmortem|vuln|exploit)\b",
    re.IGNORECASE,
)

# Production filenames that are framework entrypoints (invoked dynamically rather than imported directly).
ENTRYPOINT_FILENAMES = frozenset(
    {
        "__init__.py",
        "__main__.py",
        "main.py",
        "app.py",
        "wsgi.py",
        "asgi.py",
        "manage.py",
        "cli.py",
        "conftest.py",
        "settings.py",
        "urls.py",
        "admin.py",
        "apps.py",
        "celery.py",
        "tasks.py",
        "worker.py",
        "scheduler.py",
        "page.tsx",
        "layout.tsx",
        "route.ts",
        "route.tsx",
        "loading.tsx",
        "error.tsx",
        "middleware.ts",
        "proxy.ts",
        "index.ts",
        "index.tsx",
        "next.config.ts",
        "next.config.mjs",
        "next.config.js",
    }
)
ENTRYPOINT_DIR_TOKENS = frozenset({"migrations", "alembic", "scripts", "bin", "commands", "management"})

TS_TEST_CASE_RE = re.compile(r"\b(?:it|test)(?:\.(?:only|concurrent))?\s*\(")
TS_SKIP_RE = re.compile(r"\b(?:it|test|describe)\.skip\s*\(|\bx(?:it|test|describe)\s*\(")
TS_MOCK_CALL_RE = re.compile(r"\b(?:jest|vi)\.(?:mock|spyOn|fn)\s*\(")
TS_MOCK_ASSERT_RE = re.compile(r"\.toHaveBeen(?:Called|LastCalled|NthCalled)\w*\s*\(")
TS_EXPECT_RE = re.compile(r"\bexpect\s*\(")
TS_SLEEP_RE = re.compile(r"\b(?:setTimeout|waitForTimeout|sleep)\s*\(")
TS_IMPORT_RE = re.compile(r"""(?:from\s+['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\))""")


def _is_test_code_file(rel: str) -> bool:
    p = Path(rel)
    if p.suffix.lower() not in CODE_EXTENSIONS:
        return False
    if p.name in ("conftest.py", "__init__.py"):
        return False
    return not is_non_test_code_path(rel)


def _is_prod_code_file(rel: str) -> bool:
    p = Path(rel)
    if p.suffix.lower() not in CODE_EXTENSIONS:
        return False
    return is_non_test_code_path(rel)


def _python_module_candidates(rel: str) -> set[str]:
    """Return dotted module names by which `rel` (a `.py` file) might be imported."""
    p = Path(rel)
    if p.suffix != ".py":
        return set()
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()
    names: set[str] = {".".join(parts)}
    for marker in ("src", "api", "backend", "packages", "apps"):
        if marker in parts:
            idx = parts.index(marker)
            sub = parts[idx + 1 :]
            if sub:
                names.add(".".join(sub))
            if len(sub) > 1 and sub[0] == "src":
                names.add(".".join(sub[1:]))
    # Also register suffix from second segment (monorepo `<pkg>/src/<mod>` or `<pkg>/<mod>`)
    if len(parts) >= 2:
        names.add(".".join(parts[1:]))
    return {n for n in names if n}


def _extract_python_imports(tree: ast.AST) -> tuple[set[str], list[str]]:
    """Return `(imported_module_names, private_symbol_refs)` from a Python AST."""
    modules: set[str] = set()
    private_refs: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name:
                    modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if base:
                modules.add(base)
            for alias in node.names:
                name = alias.name
                if name and base:
                    modules.add(f"{base}.{name}")
                if name.startswith("_") and not name.startswith("__"):
                    private_refs.append(f"{base}.{name}" if base else name)
    return modules, sorted(set(private_refs))


def _normalize_python_func_fingerprint(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Hash the structural shape of a test function (ignoring names/literals) to spot copy-paste bloat."""
    tokens: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            fn = child.func
            if isinstance(fn, ast.Attribute):
                tokens.append(f"CALL:.{fn.attr}")
            elif isinstance(fn, ast.Name):
                tokens.append(f"CALL:{fn.id}")
            else:
                tokens.append("CALL")
        elif isinstance(child, ast.Assert):
            tokens.append("ASSERT")
        elif isinstance(child, (ast.If, ast.For, ast.While, ast.With, ast.AsyncWith, ast.Try)):
            tokens.append(type(child).__name__)
    if len(tokens) < 6:
        return ""
    return hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()[:16]


def _analyze_python_test_file(
    rel: str,
    text: str,
    prod_mod_to_file: dict[str, str],
) -> tuple[dict[str, Any], list[tuple[str, str, str]]]:
    """Analyze a Python test file via AST, returning metrics dict and `(dup_hash, rel, func_name)` list."""
    loc = len(text.splitlines())
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return (
            {
                "test_cases": 0,
                "loc": loc,
                "mock_calls": 0,
                "mock_assertions": 0,
                "real_assertions": 0,
                "zero_assertion_tests": 0,
                "private_symbol_refs": [],
                "skipped_tests": 0,
                "sleep_calls": 0,
                "imported_prod_files": [],
            },
            [],
        )

    imported_mods, private_refs = _extract_python_imports(tree)
    imported_prod: set[str] = set()
    for mod in imported_mods:
        if mod in prod_mod_to_file:
            imported_prod.add(prod_mod_to_file[mod])
        elif "." in mod:
            parent = mod.rsplit(".", 1)[0]
            if parent in prod_mod_to_file:
                imported_prod.add(prod_mod_to_file[parent])

    test_cases = 0
    mock_calls = 0
    mock_assertions = 0
    real_assertions = 0
    zero_assertion_tests = 0
    skipped_tests = 0
    sleep_calls = 0
    dup_sigs: list[tuple[str, str, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            attr_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if attr_name in ("MagicMock", "AsyncMock", "Mock", "patch", "object", "setattr", "create_autospec"):
                if isinstance(fn, ast.Name) or (
                    isinstance(fn, ast.Attribute)
                    and attr_name in ("patch", "object", "setattr", "MagicMock", "AsyncMock", "Mock")
                ):
                    mock_calls += 1
            if attr_name.startswith("assert_called") or attr_name == "assert_not_called":
                mock_assertions += 1
            if attr_name == "sleep":
                sleep_calls += 1

    # Inspect top-level and class-level test functions
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        test_cases += 1
        # Check decorators for skip / xfail / parametrize
        for dec in node.decorator_list:
            dec_src = ast.unparse(dec) if hasattr(ast, "unparse") else ""
            if "skip" in dec_src.lower() or "xfail" in dec_src.lower():
                skipped_tests += 1
        fn_asserts = 0
        fn_mock_asserts = 0
        for sub in ast.walk(node):
            if isinstance(sub, ast.Assert):
                fn_asserts += 1
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                aname = sub.func.attr
                if aname.startswith("assert_called") or aname == "assert_not_called":
                    fn_mock_asserts += 1
                elif aname.startswith("assert") or aname == "raises":
                    fn_asserts += 1
        real_assertions += fn_asserts
        if fn_asserts == 0 and fn_mock_asserts == 0:
            zero_assertion_tests += 1
        fp = _normalize_python_func_fingerprint(node)
        if fp:
            dup_sigs.append((fp, rel, node.name))

    return (
        {
            "test_cases": test_cases,
            "loc": loc,
            "mock_calls": mock_calls,
            "mock_assertions": mock_assertions,
            "real_assertions": real_assertions,
            "zero_assertion_tests": zero_assertion_tests,
            "private_symbol_refs": private_refs[:15],
            "skipped_tests": skipped_tests,
            "sleep_calls": sleep_calls,
            "imported_prod_files": sorted(imported_prod),
        },
        dup_sigs,
    )


def _resolve_ts_import(rel_file: str, spec: str, prod_files_set: set[str]) -> str | None:
    if not spec.startswith("."):
        return None
    base_dir = Path(rel_file).parent
    raw = (base_dir / spec).as_posix()
    # Normalize ../ segments
    parts: list[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    norm = "/".join(parts)
    for cand in (
        norm,
        f"{norm}.ts",
        f"{norm}.tsx",
        f"{norm}.js",
        f"{norm}.jsx",
        f"{norm}/index.ts",
        f"{norm}/index.tsx",
        f"{norm}/index.js",
    ):
        if cand in prod_files_set:
            return cand
    return None


def _analyze_ts_test_file(rel: str, text: str, prod_files_set: set[str]) -> dict[str, Any]:
    loc = len(text.splitlines())
    test_cases = len(TS_TEST_CASE_RE.findall(text))
    skipped = len(TS_SKIP_RE.findall(text))
    mock_calls = len(TS_MOCK_CALL_RE.findall(text))
    mock_assertions = len(TS_MOCK_ASSERT_RE.findall(text))
    total_expects = len(TS_EXPECT_RE.findall(text))
    real_assertions = max(0, total_expects - mock_assertions)
    sleep_calls = len(TS_SLEEP_RE.findall(text))
    imported_prod: set[str] = set()
    for m in TS_IMPORT_RE.finditer(text):
        spec = m.group(1) or m.group(2) or ""
        resolved = _resolve_ts_import(rel, spec, prod_files_set)
        if resolved:
            imported_prod.add(resolved)
    return {
        "test_cases": test_cases,
        "loc": loc,
        "mock_calls": mock_calls,
        "mock_assertions": mock_assertions,
        "real_assertions": real_assertions,
        "zero_assertion_tests": 1 if (test_cases > 0 and total_expects == 0) else 0,
        "private_symbol_refs": [],
        "skipped_tests": skipped,
        "sleep_calls": sleep_calls,
        "imported_prod_files": sorted(imported_prod),
    }


def _collect_git_test_forensics(
    worktree_root: Path, test_files: list[str]
) -> dict[str, dict[str, Any]]:
    """Collect fast git log stats per test file (last touched, 90d commits, burst adds, safety commits)."""
    if not test_files:
        return {}
    test_set = set(test_files)
    info: dict[str, dict[str, Any]] = {
        f: {
            "last_ts": None,
            "commits_90d": 0,
            "has_burst_commit": False,
            "safety_signals": [],
        }
        for f in test_files
    }
    now_ts = int(datetime.now(UTC).timestamp())
    cutoff_90d = now_ts - 90 * 86400
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "log",
            "--numstat",
            "--max-count=400",
            "--format=COMMIT|%ct|%s",
        ],
        cwd=worktree_root,
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return info

    cur_ts = 0
    cur_subj = ""
    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT|"):
            parts = line.split("|", 2)
            cur_ts = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            cur_subj = parts[2] if len(parts) > 2 else ""
            continue
        if "\t" not in line:
            continue
        pieces = line.split("\t", 2)
        if len(pieces) != 3:
            continue
        added_raw, _del_raw, path = pieces
        if path not in test_set:
            continue
        entry = info[path]
        if entry["last_ts"] is None and cur_ts:
            entry["last_ts"] = cur_ts
        if cur_ts >= cutoff_90d:
            entry["commits_90d"] += 1
        if added_raw.isdigit() and int(added_raw) >= 250:
            entry["has_burst_commit"] = True
        if cur_subj and SAFETY_COMMIT_RE.search(cur_subj):
            if len(entry["safety_signals"]) < 3 and cur_subj not in entry["safety_signals"]:
                entry["safety_signals"].append(cur_subj[:140])

    for entry in info.values():
        ts = entry["last_ts"]
        entry["last_modified_days"] = max(0, int((now_ts - ts) / 86400)) if ts else None
    return info


def lint_github_workflows(
    worktree_root: Path, tracked_files: list[str]
) -> tuple[list[AuditCandidate], int]:
    """Statically inspect `.github/workflows/*.yml` for slow/redundant CI anti-patterns."""
    wf_files = [
        f
        for f in tracked_files
        if f.startswith(".github/workflows/") and Path(f).suffix in (".yml", ".yaml")
    ]
    candidates: list[AuditCandidate] = []
    # Check if repo has multiple top-level code roots (monorepo/multi-service)
    top_dirs = {
        Path(f).parts[0]
        for f in tracked_files
        if len(Path(f).parts) > 1 and not f.startswith(".")
    }
    is_multi_root = len(top_dirs) >= 3

    for rel in wf_files:
        full = worktree_root / rel
        if not full.is_file():
            continue
        raw_text = full.read_text(encoding="utf-8", errors="replace")
        try:
            doc = yaml.safe_load(raw_text)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        # PyYAML parses bare `on:` as boolean True
        on_block = doc.get("on") if "on" in doc else doc.get(True)
        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict) or not jobs:
            continue

        triggers_pr = False
        triggers_push_unscoped = False
        has_paths_filter = False
        if isinstance(on_block, str):
            triggers_pr = on_block == "pull_request"
            triggers_push_unscoped = on_block == "push"
        elif isinstance(on_block, list):
            triggers_pr = "pull_request" in on_block
            triggers_push_unscoped = "push" in on_block
        elif isinstance(on_block, dict):
            if "pull_request" in on_block:
                triggers_pr = True
                pr_cfg = on_block.get("pull_request") or {}
                if isinstance(pr_cfg, dict) and ("paths" in pr_cfg or "paths-ignore" in pr_cfg):
                    has_paths_filter = True
            if "push" in on_block:
                push_cfg = on_block.get("push")
                if not isinstance(push_cfg, dict) or not push_cfg.get("branches"):
                    triggers_push_unscoped = True
                if isinstance(push_cfg, dict) and ("paths" in push_cfg or "paths-ignore" in push_cfg):
                    has_paths_filter = True

        # 1. Missing concurrency cancellation on PR workflows
        if triggers_pr and "concurrency" not in doc:
            fp = make_audit_fingerprint("ci_no_concurrency", rel)
            candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="ci_workflow",
                    action_type="optimize_ci",
                    severity="P2",
                    risk_level="low",
                    source="static_workflow",
                    title=f"Missing `concurrency` cancel-in-progress in {Path(rel).name}",
                    summary=(
                        f"`{rel}` runs on pull requests without `concurrency: cancel-in-progress: true`, "
                        "so rapid pushes pile up redundant test runs and waste runner minutes."
                    ),
                    path=rel,
                    evidence={"workflow": rel},
                    remediation={
                        "est_time_saved_seconds": 60,
                        "patch_sketch": (
                            "concurrency:\n"
                            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
                            "  cancel-in-progress: true"
                        ),
                    },
                )
            )

        # 2. Double-trigger push + pull_request without branch filter
        if triggers_pr and triggers_push_unscoped:
            fp = make_audit_fingerprint("ci_double_trigger", rel)
            candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="ci_workflow",
                    action_type="optimize_ci",
                    severity="P1",
                    risk_level="low",
                    source="static_workflow",
                    title=f"Duplicate push + pull_request runs in {Path(rel).name}",
                    summary=(
                        f"`{rel}` triggers on both unscoped `push` and `pull_request`, running every CI job twice "
                        "for feature branches pushed to the repo. Restrict `push` to `branches: [main]`."
                    ),
                    path=rel,
                    evidence={"workflow": rel},
                    remediation={
                        "est_time_saved_seconds": 180,
                        "patch_sketch": "on:\n  push:\n    branches: [main]\n  pull_request:",
                    },
                )
            )

        # 3. Missing path filters on multi-root repos for test workflows
        looks_like_test_wf = any(
            tok in raw_text.lower() for tok in ("pytest", "npm test", "vitest", "jest", "go test", "playwright")
        )
        if is_multi_root and triggers_pr and looks_like_test_wf and not has_paths_filter:
            fp = make_audit_fingerprint("ci_missing_paths", rel)
            candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="ci_workflow",
                    action_type="optimize_ci",
                    severity="P2",
                    risk_level="low",
                    source="static_workflow",
                    title=f"No `paths` / `paths-ignore` filter in multi-package workflow {Path(rel).name}",
                    summary=(
                        f"`{rel}` runs tests on every PR even for docs-only or unrelated package edits. "
                        "Add `paths-ignore` (e.g. `**.md`) or package-scoped `paths` filters."
                    ),
                    path=rel,
                    evidence={"top_dirs": sorted(top_dirs)[:10]},
                    remediation={"est_time_saved_seconds": 90},
                )
            )

        # 4. Setup actions missing cache config
        for jname, jcfg in jobs.items():
            if not isinstance(jcfg, dict):
                continue
            for step in jcfg.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses") or "")
                with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}
                if ("actions/setup-node" in uses or "actions/setup-python" in uses) and not with_cfg.get("cache"):
                    if "actions/cache" not in raw_text and "setup-uv" not in raw_text:
                        fp = make_audit_fingerprint("ci_no_cache", rel, str(jname), uses.split("@")[0])
                        candidates.append(
                            AuditCandidate(
                                audit_kind="ci_tests",
                                fingerprint=fp,
                                category="ci_workflow",
                                action_type="optimize_ci",
                                severity="P2",
                                risk_level="low",
                                source="static_workflow",
                                title=f"Missing dependency cache in {Path(rel).name} ({jname})",
                                summary=(
                                    f"Job `{jname}` in `{rel}` uses `{uses}` without dependency caching, "
                                    "re-downloading packages on every CI run."
                                ),
                                path=rel,
                                evidence={"job": str(jname), "uses": uses},
                                remediation={"est_time_saved_seconds": 45},
                            )
                        )
                        break

    return candidates, len(wf_files)


def run_deterministic_ci_test_scan(
    worktree_root: Path,
    *,
    owner: str,
    repo_name: str,
    gh: GitHubClient | None = None,
) -> CiTestScanBundle:
    """Run all zero-token static test forensics + GitHub Actions CI telemetry."""
    tracked = _list_tracked_files(worktree_root)
    verify_commands = discover_verify_commands(worktree_root, tracked)

    prod_files = [f for f in tracked if _is_prod_code_file(f)]
    test_files = [f for f in tracked if _is_test_code_file(f)]
    prod_files_set = set(prod_files)

    # Index production modules and compute prod->prod import references
    prod_mod_to_file: dict[str, str] = {}
    prod_loc = 0
    prod_imported_by_prod: set[str] = set()

    for rel in prod_files:
        p = Path(rel)
        if p.suffix == ".py":
            for mod in _python_module_candidates(rel):
                prod_mod_to_file[mod] = rel

    for rel in prod_files:
        full = worktree_root / rel
        if not full.is_file() or full.stat().st_size > 1_000_000:
            continue
        text = full.read_text(encoding="utf-8", errors="replace")
        prod_loc += len(text.splitlines())
        p = Path(rel)
        if p.suffix == ".py":
            try:
                tree = ast.parse(text)
                mods, _ = _extract_python_imports(tree)
                for m in mods:
                    target = prod_mod_to_file.get(m) or (
                        prod_mod_to_file.get(m.rsplit(".", 1)[0]) if "." in m else None
                    )
                    if target and target != rel:
                        prod_imported_by_prod.add(target)
            except SyntaxError:
                pass
        elif p.suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            for match in TS_IMPORT_RE.finditer(text):
                spec = match.group(1) or match.group(2) or ""
                resolved = _resolve_ts_import(rel, spec, prod_files_set)
                if resolved and resolved != rel:
                    prod_imported_by_prod.add(resolved)

    # Analyze all test files
    git_forensics = _collect_git_test_forensics(worktree_root, test_files)
    raw_test_stats: dict[str, dict[str, Any]] = {}
    dup_hash_map: dict[str, list[tuple[str, str]]] = defaultdict(list)
    test_imported_prod: dict[str, set[str]] = defaultdict(set)

    total_test_cases = 0
    total_test_loc = 0
    total_skipped = 0

    for rel in test_files:
        full = worktree_root / rel
        if not full.is_file() or full.stat().st_size > 1_000_000:
            continue
        text = full.read_text(encoding="utf-8", errors="replace")
        p = Path(rel)
        if p.suffix == ".py":
            stats, dups = _analyze_python_test_file(rel, text, prod_mod_to_file)
            lang = "python"
            for h, fpath, fname in dups:
                dup_hash_map[h].append((fpath, fname))
        elif p.suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            stats = _analyze_ts_test_file(rel, text, prod_files_set)
            lang = "typescript"
        else:
            # Basic Go test metrics
            cases = len(re.findall(r"^func\s+Test\w+\s*\(", text, re.MULTILINE))
            skips = len(re.findall(r"\.Skip(?:f|Now)?\s*\(", text))
            sleeps = len(re.findall(r"\btime\.Sleep\s*\(", text))
            stats = {
                "test_cases": cases,
                "loc": len(text.splitlines()),
                "mock_calls": 0,
                "mock_assertions": 0,
                "real_assertions": cases,
                "zero_assertion_tests": 0,
                "private_symbol_refs": [],
                "skipped_tests": skips,
                "sleep_calls": sleeps,
                "imported_prod_files": [],
            }
            lang = "go"

        stats["language"] = lang
        raw_test_stats[rel] = stats
        total_test_cases += int(stats["test_cases"])
        total_test_loc += int(stats["loc"])
        total_skipped += int(stats["skipped_tests"])
        for pf in stats["imported_prod_files"]:
            test_imported_prod[pf].add(rel)

    # Dead prod code kept alive ONLY by tests (imported by >=1 test, 0 prod files, not an entrypoint)
    dead_only_prod_files: set[str] = set()
    for pf in test_imported_prod:
        p = Path(pf)
        if p.name in ENTRYPOINT_FILENAMES or any(tok in p.parts for tok in ENTRYPOINT_DIR_TOKENS):
            continue
        if pf not in prod_imported_by_prod:
            dead_only_prod_files.add(pf)

    # Count duplicate blocks per file (clusters of >=3 structurally identical test functions)
    dup_clusters = {h: items for h, items in dup_hash_map.items() if len(items) >= 3}
    dup_count_by_file: Counter[str] = Counter()
    for items in dup_clusters.values():
        for fpath, _fname in items:
            dup_count_by_file[fpath] += 1

    hotspots: list[TestFileMetrics] = []
    deterministic_candidates: list[AuditCandidate] = []
    mock_heavy_files = 0

    for rel, st in raw_test_stats.items():
        gf = git_forensics.get(rel, {})
        dead_refs = sorted(pf for pf in st["imported_prod_files"] if pf in dead_only_prod_files)
        dup_blocks = dup_count_by_file.get(rel, 0)
        mock_calls = int(st["mock_calls"])
        mock_asserts = int(st["mock_assertions"])
        real_asserts = int(st["real_assertions"])
        cases = int(st["test_cases"])
        loc = int(st["loc"])
        skips = int(st["skipped_tests"])
        sleeps = int(st["sleep_calls"])
        priv_refs = list(st["private_symbol_refs"])
        last_days = gf.get("last_modified_days")
        commits_90d = int(gf.get("commits_90d") or 0)
        burst = bool(gf.get("has_burst_commit"))
        safety_sigs = list(gf.get("safety_signals") or [])

        score = 0.0
        reasons: list[str] = []
        if dead_refs:
            score += 40.0 + 10.0 * min(len(dead_refs), 3)
            reasons.append(f"imports {len(dead_refs)} prod module(s) with zero production callers")
        if mock_calls >= 6 and (mock_asserts >= real_asserts or mock_calls >= max(cases * 2, 8)):
            mock_heavy_files += 1
            score += 28.0
            reasons.append(f"mock-heavy ({mock_calls} mocks, {mock_asserts} mock-call asserts vs {real_asserts} behavioral asserts)")
        if len(priv_refs) >= 3:
            score += 18.0
            reasons.append(f"couples directly to {len(priv_refs)} private `_` symbols")
        if dup_blocks >= 3:
            score += 20.0
            reasons.append(f"{dup_blocks} near-duplicate test functions")
        if skips >= 2:
            score += 16.0
            reasons.append(f"{skips} skipped/xfail tests")
        if sleeps >= 1:
            score += 15.0
            reasons.append(f"{sleeps} explicit sleep/timer call(s) slowing CI")
        if int(st["zero_assertion_tests"]) >= 2:
            score += 14.0
            reasons.append(f"{st['zero_assertion_tests']} test(s) with zero assertions")
        if loc >= 600 or cases >= 40:
            score += 12.0
            reasons.append(f"oversized test module ({cases} tests, {loc} LOC)")
        if burst:
            score += 8.0
            reasons.append("large single-commit test burst (250+ LOC)")
        if last_days is not None and last_days >= 180 and (dead_refs or skips >= 1):
            score += 10.0
            reasons.append(f"untouched for {last_days}d")

        tfm = TestFileMetrics(
            path=rel,
            language=st["language"],
            test_cases=cases,
            loc=loc,
            mock_calls=mock_calls,
            mock_assertions=mock_asserts,
            real_assertions=real_asserts,
            zero_assertion_tests=int(st["zero_assertion_tests"]),
            private_symbol_refs=priv_refs,
            skipped_tests=skips,
            sleep_calls=sleeps,
            imported_prod_files=list(st["imported_prod_files"]),
            dead_only_prod_files=dead_refs,
            duplicate_blocks=dup_blocks,
            last_modified_days=last_days,
            commits_90d=commits_90d,
            has_burst_commit=burst,
            safety_commit_signals=safety_sigs,
            hotspot_score=round(score, 1),
            reasons=reasons,
        )
        if score >= 14.0:
            hotspots.append(tfm)

        # High-confidence deterministic findings (always emitted even without LLM!)
        if skips >= 3 and not safety_sigs:
            fp = make_audit_fingerprint("skipped_graveyard", rel)
            deterministic_candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="skipped_test",
                    action_type="remove",
                    severity="P2",
                    risk_level="low",
                    source="static_ast",
                    title=f"Skipped test graveyard in {Path(rel).name} ({skips} skipped)",
                    summary=(
                        f"`{rel}` contains {skips} skipped/xfail tests"
                        + (f" (file last touched {last_days}d ago)" if last_days is not None else "")
                        + ". Permanently skipped tests add maintenance drag and mislead agents about live contracts."
                    ),
                    path=rel,
                    evidence={
                        "skipped_tests": skips,
                        "test_cases": cases,
                        "last_modified_days": last_days,
                    },
                    remediation={
                        "est_tests_removed": skips,
                        "est_time_saved_seconds": 1.0,
                        "verify_commands": verify_commands,
                    },
                )
            )

        if sleeps >= 2:
            fp = make_audit_fingerprint("sleep_in_tests", rel)
            deterministic_candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="slow_test",
                    action_type="speed_up",
                    severity="P2",
                    risk_level="low",
                    source="static_ast",
                    title=f"Hardcoded sleep/wait timers in {Path(rel).name} ({sleeps} calls)",
                    summary=(
                        f"`{rel}` contains {sleeps} explicit sleep/timeout calls. Replace wall-clock waits with "
                        "deterministic clocks, events, or fake timers to speed up CI and eliminate flakiness."
                    ),
                    path=rel,
                    evidence={"sleep_calls": sleeps, "test_cases": cases},
                    remediation={
                        "est_tests_removed": 0,
                        "est_time_saved_seconds": float(sleeps * 2),
                        "verify_commands": verify_commands,
                    },
                )
            )

    hotspots.sort(key=lambda h: (-h.hotspot_score, -h.loc, h.path))

    # Static GitHub Actions workflow linting
    wf_candidates, wf_count = lint_github_workflows(worktree_root, tracked)
    for c in wf_candidates:
        c.remediation.setdefault("verify_commands", verify_commands)
    deterministic_candidates.extend(wf_candidates)

    # Live GitHub Actions telemetry (durations & flakiness)
    actions_metrics: dict[str, Any] = {"status": "skipped", "workflows": [], "flaky_jobs": []}
    if gh is not None:
        actions_metrics = fetch_actions_ci_metrics(gh, owner, repo_name)
        for fj in actions_metrics.get("flaky_jobs") or []:
            wf_path = str(fj.get("workflow_path") or "")
            jname = str(fj.get("job") or "job")
            fp = make_audit_fingerprint("flaky_ci_job", wf_path or str(fj.get("workflow")), jname)
            deterministic_candidates.append(
                AuditCandidate(
                    audit_kind="ci_tests",
                    fingerprint=fp,
                    category="flaky_ci",
                    action_type="speed_up",
                    severity="P1",
                    risk_level="medium",
                    source="github_actions",
                    title=f"Flaky CI job: {jname} ({fj.get('flaky_shas')} flaky commits)",
                    summary=(
                        f"Job `{jname}` in workflow `{fj.get('workflow')}` both failed and succeeded on the same "
                        f"commit SHA {fj.get('flaky_shas')} time(s) recently (P95 duration {fj.get('p95_seconds')}s). "
                        "Isolate non-deterministic tests, shared DB state, or timing races."
                    ),
                    path=wf_path,
                    evidence=dict(fj),
                    remediation={
                        "est_time_saved_seconds": float(fj.get("p95_seconds") or 60.0),
                        "verify_commands": verify_commands,
                    },
                )
            )
        for wf in actions_metrics.get("workflows") or []:
            p95 = float(wf.get("p95_seconds") or 0.0)
            if p95 >= 600.0:  # >= 10 minutes P95
                wf_path = str(wf.get("path") or "")
                wname = str(wf.get("name") or "workflow")
                fp = make_audit_fingerprint("slow_ci_workflow", wf_path or wname)
                deterministic_candidates.append(
                    AuditCandidate(
                        audit_kind="ci_tests",
                        fingerprint=fp,
                        category="ci_workflow",
                        action_type="optimize_ci",
                        severity="P1" if p95 >= 1200.0 else "P2",
                        risk_level="low",
                        source="github_actions",
                        title=f"Slow CI workflow: {wname} (P95 {round(p95 / 60.0, 1)}m)",
                        summary=(
                            f"Workflow `{wname}` takes {round(p95 / 60.0, 1)} min at P95 "
                            f"({wf.get('weekly_minutes')} min/wk). Consider test sharding (`pytest-xdist`), "
                            "path filtering, or pruning low-value tests."
                        ),
                        path=wf_path,
                        evidence=dict(wf),
                        remediation={
                            "est_time_saved_seconds": round(p95 * 0.3, 1),
                            "verify_commands": verify_commands,
                        },
                    )
                )

    actions_incomplete = actions_metrics.get("status") != "ok"
    incomplete_sources = ["github_actions"] if actions_incomplete else []
    ratio = round(total_test_loc / prod_loc, 2) if prod_loc > 0 else 0.0
    metrics = {
        "test_files": len(test_files),
        "test_cases": total_test_cases,
        "test_loc": total_test_loc,
        "prod_files": len(prod_files),
        "prod_loc": prod_loc,
        "test_to_code_ratio": ratio,
        "dead_prod_symbols": len(dead_only_prod_files),
        "dead_prod_files_sample": sorted(dead_only_prod_files)[:15],
        "mock_heavy_files": mock_heavy_files,
        "skipped_tests": total_skipped,
        "duplicate_clusters": len(dup_clusters),
        "hotspot_files_count": len(hotspots),
        "workflow_count": wf_count,
        "workflow_issues": len(wf_candidates),
        "actions_api_status": actions_metrics.get("status", "skipped"),
        "incomplete_sources": incomplete_sources,
        "ci_p50_seconds": actions_metrics.get("ci_p50_seconds"),
        "ci_p95_seconds": actions_metrics.get("ci_p95_seconds"),
        "ci_weekly_minutes": actions_metrics.get("ci_weekly_minutes"),
        "ci_flaky_jobs": actions_metrics.get("flaky_jobs_count", 0),
        "workflows": actions_metrics.get("workflows") or [],
        "flaky_jobs": actions_metrics.get("flaky_jobs") or [],
    }
    return CiTestScanBundle(
        candidates=deterministic_candidates,
        hotspots=hotspots[:25],
        metrics=metrics,
        verify_commands=verify_commands,
    )
