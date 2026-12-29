"""Zero-token deterministic repository pre-checks handed to the review agent."""
from __future__ import annotations

import ast
import json
import logging
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

from roe_bisect.reviewer.routing import is_non_test_code_path
from roe_bisect.reviewer.schemas import PrecheckWarning, Severity
from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

ROE_LLM_VERSION_RE = re.compile(r'^\s*version\s*=\s*"(\d+)\.(\d+)\.(\d+)"', re.MULTILINE)
BUNDLED_SEMGREP_RULES = Path(__file__).resolve().parent / "semgrep_rules" / "core.yaml"
SEMGREP_EXTENSIONS = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".sql", ".yml", ".yaml"}
)


def _parse_django_migration_deps(py_file: Path, app_label: str) -> tuple[list[str], int | None]:
    """Return same-app parent migration names and line number of `dependencies` assignment."""
    try:
        tree = ast.parse(py_file.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return [], None

    parents: list[str] = []
    dep_line: int | None = None
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name != "Migration":
            continue
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign):
                continue
            if not any(isinstance(t, ast.Name) and t.id == "dependencies" for t in stmt.targets):
                continue
            dep_line = stmt.lineno
            if isinstance(stmt.value, (ast.List, ast.Tuple)):
                for elt in stmt.value.elts:
                    if isinstance(elt, ast.Tuple) and len(elt.elts) == 2:
                        app_node, mig_node = elt.elts
                        if (
                            isinstance(app_node, ast.Constant)
                            and isinstance(mig_node, ast.Constant)
                            and isinstance(app_node.value, str)
                            and isinstance(mig_node.value, str)
                            and app_node.value == app_label
                        ):
                            parents.append(mig_node.value)
    return parents, dep_line


def check_django_migration_leaves(
    worktree_root: Path, changed_files: list[str]
) -> list[PrecheckWarning]:
    """Flag any touched Django migrations/ folder that has multiple leaf migrations."""
    touched_mig_dirs: dict[Path, str] = {}
    for rel in changed_files:
        p = Path(rel)
        if p.parent.name == "migrations" and p.suffix == ".py" and p.name != "__init__.py":
            touched_mig_dirs[worktree_root / p.parent] = rel

    warnings: list[PrecheckWarning] = []
    for mig_dir, sample_rel in sorted(touched_mig_dirs.items()):
        if not mig_dir.is_dir():
            continue
        app_label = mig_dir.parent.name
        nodes: set[str] = set()
        referenced: set[str] = set()
        dep_lines: dict[str, int | None] = {}
        for py_file in sorted(mig_dir.glob("*.py")):
            if py_file.name == "__init__.py":
                continue
            mig_name = py_file.stem
            nodes.add(mig_name)
            parents, line_no = _parse_django_migration_deps(py_file, app_label)
            referenced.update(parents)
            dep_lines[mig_name] = line_no

        leaves = sorted(nodes - referenced)
        if len(leaves) > 1:
            sample_stem = Path(sample_rel).stem
            warnings.append(
                PrecheckWarning(
                    code="django_conflicting_migration_leaves",
                    severity="P1",
                    path=sample_rel,
                    line=dep_lines.get(sample_stem) or 1,
                    title="Multiple Django migration leaf nodes detected",
                    detail=(
                        f"App `{app_label}` has {len(leaves)} leaf migrations: "
                        f"{', '.join(f'`{leaf}`' for leaf in leaves)}. "
                        "Django refuses to run `migrate` until the branch is re-parented or merged."
                    ),
                )
            )
    return warnings


def check_paired_artifacts(
    worktree_root: Path,
    changed_files: list[str],
    *,
    repo_full_name: str | None = None,
) -> list[PrecheckWarning]:
    """Catch repo-specific deterministic invariant violations (e.g. OpenAPI export, roe-llm semver)."""
    if not (repo_full_name or "").strip().lower().startswith("roe-ai/"):
        return []
    changed_set = set(changed_files)
    warnings: list[PrecheckWarning] = []

    schema_export = "roe-common/src/roe_common/_schema_export.py"
    openapi_dist = "roe-common/dist/roe-common-openapi.yml"
    if schema_export in changed_set and openapi_dist not in changed_set:
        if (worktree_root / openapi_dist).is_file():
            warnings.append(
                PrecheckWarning(
                    code="roe_common_openapi_unpaired",
                    severity="P2",
                    path=schema_export,
                    line=1,
                    title="Schema exporter modified without regenerating OpenAPI artifact",
                    detail=(
                        f"`{schema_export}` changed, while `{openapi_dist}` was not updated in this PR. "
                        "Confirm whether the exported OpenAPI spec needs regeneration."
                    ),
                )
            )

    roe_llm_toml = "roe-llm/pyproject.toml"
    if roe_llm_toml in changed_set and (worktree_root / roe_llm_toml).is_file():
        text = (worktree_root / roe_llm_toml).read_text(encoding="utf-8", errors="replace")
        m = ROE_LLM_VERSION_RE.search(text)
        if m and int(m.group(3)) >= 10:
            line_no = text[: m.start()].count("\n") + 1
            warnings.append(
                PrecheckWarning(
                    code="roe_llm_patch_overflow",
                    severity="P1",
                    path=roe_llm_toml,
                    line=line_no,
                    title="roe-llm patch version must remain between 0 and 9",
                    detail=(
                        f"Found `version = \"{m.group(0).split('\"')[1]}\"`. Per CLAUDE.md, "
                        "increment the minor version and reset patch to `.0` instead of `>= 10`."
                    ),
                )
            )

    return warnings


def _semgrep_severity(raw: str, *, is_security: bool) -> Severity:
    upper = raw.strip().upper()
    if upper == "ERROR":
        return "P1"
    if upper == "WARNING":
        return "P1" if is_security else "P2"
    return "P2"


def parse_semgrep_json(
    raw_stdout: str,
    worktree_root: Path,
    *,
    hunk_map: dict[str, set[int]] | None = None,
    hunk_margin: int = 3,
    max_warnings: int = 20,
) -> list[PrecheckWarning]:
    """Parse `semgrep scan --json` stdout into diff-scoped `PrecheckWarning` objects."""
    if not raw_stdout.strip():
        return []
    try:
        payload = json.loads(raw_stdout)
    except json.JSONDecodeError:
        logger.debug("Ignoring malformed Semgrep JSON output.")
        return []
    root = worktree_root.resolve()
    warnings: list[PrecheckWarning] = []
    seen: set[tuple[str, int, str]] = set()
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        raw_path = str(item.get("path") or "")
        if not raw_path:
            continue
        cand = Path(raw_path)
        resolved = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
        try:
            rel_path = str(resolved.relative_to(root))
        except ValueError:
            continue
        start_line = int((item.get("start") or {}).get("line") or 1)
        if hunk_map is not None:
            touched = hunk_map.get(rel_path)
            if not touched or not any((start_line + off) in touched for off in range(-hunk_margin, hunk_margin + 1)):
                continue
        raw_check_id = str(item.get("check_id") or "semgrep.finding")
        bundled_prefix = ".".join(part for part in BUNDLED_SEMGREP_RULES.parent.resolve().parts if part and part != "/")
        if bundled_prefix and raw_check_id.startswith(bundled_prefix + "."):
            check_id = raw_check_id.removeprefix(bundled_prefix + ".")
        else:
            check_id = raw_check_id
        dedup_key = (rel_path, start_line, check_id)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        category = str(meta.get("category") or "").lower()
        is_sec = category == "security" or (not category and bool(meta.get("cwe")))
        cwe = meta.get("cwe")
        cwe_tag = f" ({cwe[0] if isinstance(cwe, list) and cwe else cwe})" if cwe else ""
        msg = str(extra.get("message") or check_id).strip()
        short_rule = check_id.rsplit(".", 1)[-1].replace("-", " ").replace("_", " ")
        compact_id = check_id if len(check_id) <= 80 else check_id[-80:].lstrip(".")
        warnings.append(
            PrecheckWarning(
                code=f"semgrep:{compact_id}",
                severity=_semgrep_severity(str(extra.get("severity") or "WARNING"), is_security=is_sec),
                path=rel_path,
                line=start_line,
                title=f"Semgrep: {short_rule}{cwe_tag}",
                detail=f"{msg} (Verify in context; suppress if sanitized or intentional.)",
            )
        )
        if len(warnings) >= max_warnings:
            break
    return warnings


def resolve_sast_binary(semgrep_bin: str = "semgrep", opengrep_bin: str = "opengrep") -> tuple[str | None, str]:
    """Resolve the preferred SAST CLI binary: Opengrep (LGPL OSS) first when available, else Semgrep."""
    cleaned_og = (opengrep_bin or "").strip()
    cleaned_sg = (semgrep_bin or "").strip()
    # If caller explicitly passed a custom non-default semgrep path (e.g. in tests), respect it first.
    if cleaned_sg and cleaned_sg not in ("semgrep", "auto"):
        found = shutil.which(cleaned_sg)
        if found:
            return found, "opengrep" if "opengrep" in Path(found).name.lower() else "semgrep"
    if cleaned_og:
        found_og = shutil.which(cleaned_og)
        if found_og:
            return found_og, "opengrep"
    if cleaned_sg and cleaned_sg != "auto":
        found_sg = shutil.which(cleaned_sg)
        if found_sg:
            return found_sg, "semgrep"
    return None, "semgrep"


def check_semgrep(
    worktree_root: Path,
    changed_files: list[str],
    *,
    semgrep_bin: str = "semgrep",
    opengrep_bin: str = "opengrep",
    extra_configs: Sequence[str] = (),
    hunk_map: dict[str, set[int]] | None = None,
    timeout: float = 30.0,
    max_files: int | None = 80,
    max_warnings: int = 20,
    status_out: list[str] | None = None,
) -> list[PrecheckWarning]:
    """Run local Opengrep/Semgrep SAST (`--metrics=off`) across non-test source files."""
    resolved_bin, _engine = resolve_sast_binary(semgrep_bin, opengrep_bin)
    if not resolved_bin:
        if status_out is not None:
            status_out.append("missing")
        return []
    root = worktree_root.resolve()
    targets: list[str] = []
    for rel in changed_files:
        if not is_non_test_code_path(rel):
            continue
        p = Path(rel)
        if p.suffix.lower() not in SEMGREP_EXTENSIONS and p.name != "Dockerfile":
            continue
        full = (root / rel).resolve()
        try:
            full.relative_to(root)
        except ValueError:
            continue
        if full.is_file():
            targets.append(str(full.relative_to(root)))
        if max_files is not None and len(targets) >= max_files:
            break
    if not targets:
        if status_out is not None:
            status_out.append("ok")
        return []

    configs: list[str] = []
    if BUNDLED_SEMGREP_RULES.is_file():
        configs.append(str(BUNDLED_SEMGREP_RULES))
    for cfg in extra_configs:
        cleaned = cfg.strip()
        if cleaned and cleaned not in configs:
            configs.append(cleaned)
    if not configs:
        if status_out is not None:
            status_out.append("ok")
        return []

    cmd = [resolved_bin, "scan", "--metrics=off", "--no-git-ignore", "--quiet", "--json"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.extend(["--", *targets])

    env = _sanitized_env()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    try:
        proc = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(5.0, timeout),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        logger.warning("SAST precheck skipped (%s).", exc)
        if status_out is not None:
            status_out.append("timeout")
        return []
    except OSError as exc:
        logger.warning("SAST precheck skipped (%s).", exc)
        if status_out is not None:
            status_out.append("error")
        return []

    if proc.returncode not in (0, 1):
        logger.warning(
            "SAST scanner exited with code %d: %s", proc.returncode, (proc.stderr or "").strip()[:240]
        )
        if status_out is not None:
            status_out.append("error")
        return []
    if status_out is not None:
        status_out.append("ok")
    return parse_semgrep_json(proc.stdout, root, hunk_map=hunk_map, max_warnings=max_warnings)


def run_prechecks(
    worktree_root: Path,
    changed_files: list[str],
    *,
    repo_full_name: str | None = None,
    enable_semgrep: bool = False,
    semgrep_bin: str = "semgrep",
    semgrep_configs: Sequence[str] = (),
    hunk_map: dict[str, set[int]] | None = None,
    semgrep_timeout: float = 30.0,
) -> list[PrecheckWarning]:
    results = [
        *check_django_migration_leaves(worktree_root, changed_files),
        *check_paired_artifacts(worktree_root, changed_files, repo_full_name=repo_full_name),
    ]
    if enable_semgrep:
        results.extend(
            check_semgrep(
                worktree_root,
                changed_files,
                semgrep_bin=semgrep_bin,
                extra_configs=semgrep_configs,
                hunk_map=hunk_map,
                timeout=semgrep_timeout,
            )
        )
    return results
