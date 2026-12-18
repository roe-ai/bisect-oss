import json
import shutil
from pathlib import Path

import pytest
import yaml

from roe_bisect.reviewer.agent import merge_candidate_findings
from roe_bisect.reviewer.prechecks import (
    BUNDLED_SEMGREP_RULES,
    check_semgrep,
    parse_semgrep_json,
    run_prechecks,
)
from roe_bisect.reviewer.schemas import ABLATION_PRESETS, CandidateFinding


def test_detects_django_conflicting_migration_leaves(tmp_path: Path) -> None:
    mig = tmp_path / "backend" / "connections" / "migrations"
    mig.mkdir(parents=True)
    (mig / "__init__.py").write_text("")
    (mig / "0029_base.py").write_text("class Migration:\n    dependencies = []\n")
    (mig / "0031_other.py").write_text(
        "class Migration:\n    dependencies = [('connections', '0029_base')]\n"
    )
    (mig / "0033_new.py").write_text(
        "class Migration:\n    dependencies = [('connections', '0029_base')]\n"
    )

    warnings = run_prechecks(tmp_path, ["backend/connections/migrations/0033_new.py"])
    assert len(warnings) == 1
    assert warnings[0].code == "django_conflicting_migration_leaves"
    assert warnings[0].severity == "P1"
    assert warnings[0].line == 2


def test_linear_django_migrations_pass(tmp_path: Path) -> None:
    mig = tmp_path / "backend" / "connections" / "migrations"
    mig.mkdir(parents=True)
    (mig / "__init__.py").write_text("")
    (mig / "0029_base.py").write_text("class Migration:\n    dependencies = []\n")
    (mig / "0030_next.py").write_text(
        "class Migration:\n    dependencies = [('connections', '0029_base')]\n"
    )
    assert run_prechecks(tmp_path, ["backend/connections/migrations/0030_next.py"]) == []


def test_roe_llm_patch_overflow_flagged(tmp_path: Path) -> None:
    pkg = tmp_path / "roe-llm"
    pkg.mkdir()
    (pkg / "pyproject.toml").write_text('[project]\nname = "roe-llm"\nversion = "1.2.10"\n')
    warnings = run_prechecks(
        tmp_path, ["roe-llm/pyproject.toml"], repo_full_name="roe-ai/roe-main"
    )
    assert [w.code for w in warnings] == ["roe_llm_patch_overflow"]


def test_bundled_semgrep_core_rules_parse() -> None:
    data = yaml.safe_load(BUNDLED_SEMGREP_RULES.read_text(encoding="utf-8"))
    rules = data["rules"]
    ids = [r["id"] for r in rules]
    assert len(rules) == 14
    assert len(set(ids)) == 14
    assert "bisect.python.sql-fstring" in ids
    assert "bisect.python.jwt-signature-unverified" in ids
    assert "bisect.ts.dangerously-set-inner-html" in ids


def test_parse_semgrep_json_filters_hunks_escapes_and_dedups(tmp_path: Path) -> None:
    app_file = tmp_path / "backend" / "views.py"
    app_file.parent.mkdir(parents=True)
    app_file.write_text("# sample\n")

    raw = json.dumps(
        {
            "results": [
                {
                    "check_id": "bisect.python.sql-fstring",
                    "path": str(app_file),
                    "start": {"line": 12},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Raw SQL f-string",
                        "metadata": {"cwe": ["CWE-89"], "category": "security"},
                    },
                },
                # Duplicate entry on same file/line/rule
                {
                    "check_id": "bisect.python.sql-fstring",
                    "path": "backend/views.py",
                    "start": {"line": 12},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Raw SQL f-string",
                        "metadata": {"cwe": "CWE-89", "category": "security"},
                    },
                },
                # Reliability WARNING with CWE stays P2 and within ±3 line margin of line 10
                {
                    "check_id": "bisect.python.http-missing-timeout",
                    "path": "backend/views.py",
                    "start": {"line": 7},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Missing timeout",
                        "metadata": {"cwe": "CWE-1088", "category": "reliability"},
                    },
                },
                # Outside ±3 margin (line 20 vs hunk line 10)
                {
                    "check_id": "bisect.python.broad-except-pass",
                    "path": "backend/views.py",
                    "start": {"line": 20},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Broad except pass",
                        "metadata": {"cwe": "CWE-390", "category": "reliability"},
                    },
                },
                # Path escape outside worktree root
                {
                    "check_id": "bisect.python.sql-fstring",
                    "path": "../outside.py",
                    "start": {"line": 10},
                    "extra": {"severity": "ERROR", "message": "Escape"},
                },
            ]
        }
    )
    warnings = parse_semgrep_json(raw, tmp_path, hunk_map={"backend/views.py": {10}})
    assert [(w.path, w.line, w.severity, w.code) for w in warnings] == [
        ("backend/views.py", 12, "P1", "semgrep:bisect.python.sql-fstring"),
        ("backend/views.py", 7, "P2", "semgrep:bisect.python.http-missing-timeout"),
    ]
    assert "(CWE-89)" in warnings[0].title
    assert "(CWE-1088)" in warnings[1].title


def test_check_semgrep_live_smoke(tmp_path: Path) -> None:
    semgrep_bin = shutil.which("semgrep") or str(Path.home() / ".local" / "bin" / "semgrep")
    if not shutil.which(semgrep_bin):
        pytest.skip("semgrep binary not installed")
    target = tmp_path / "backend" / "query.py"
    target.parent.mkdir(parents=True)
    target.write_text(
        "import subprocess\n\ndef run_cmd(user_arg: str) -> None:\n    subprocess.run(user_arg, shell=True)\n"
    )
    tsx = tmp_path / "web" / "view.tsx"
    tsx.parent.mkdir(parents=True)
    tsx.write_text(
        "export function View({ h }: { h: string }) {\n  return <div className='x' dangerouslySetInnerHTML={{ __html: h }} />;\n}\n"
    )
    warnings = check_semgrep(
        tmp_path,
        ["backend/query.py", "web/view.tsx"],
        semgrep_bin=semgrep_bin,
        hunk_map={"backend/query.py": {4}, "web/view.tsx": {2}},
    )
    assert any(w.code == "semgrep:bisect.python.subprocess-shell-true" and w.line == 4 for w in warnings)
    assert any(w.code == "semgrep:bisect.ts.dangerously-set-inner-html" and w.line == 2 for w in warnings)


def test_a6_multi_preset_and_merge_dedup() -> None:
    assert ABLATION_PRESETS["A6-multi"].run_specialist_pass is True
    assert ABLATION_PRESETS["A5-auto"].run_specialist_pass is False

    base = CandidateFinding(
        path="backend/a.py",
        start_line=10,
        end_line=12,
        severity="P2",
        title="Unfenced stop signal!",
        body="Primary body",
        verification_note="Read a.py:10-12",
    )
    stronger_dup = CandidateFinding(
        path="backend/a.py",
        start_line=11,
        end_line=12,
        severity="P1",
        title="unfenced stop signal",
        body="Specialist body",
        verification_note="Read a.py:10-20",
    )
    distinct = CandidateFinding(
        path="backend/b.py",
        start_line=42,
        end_line=44,
        severity="P1",
        is_security=True,
        title="Blob leaks private contact email",
        body="Specialist security body",
        verification_note="Read b.py:42-44",
    )
    merged = merge_candidate_findings([base], [stronger_dup, distinct])
    assert [(f.path, f.severity, f.title) for f in merged] == [
        ("backend/a.py", "P1", "unfenced stop signal"),
        ("backend/b.py", "P1", "Blob leaks private contact email"),
    ]
