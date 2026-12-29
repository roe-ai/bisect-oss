"""Typer CLI entrypoint for backfills, single-PR reviews, backtests, quota checks, and API server."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

import typer
import uvicorn
from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.audits.runner import run_repo_audit
from roe_bisect.backend_settings import effective_settings
from roe_bisect.backfill.github_org import backfill_github_org
from roe_bisect.backfill.greptile import backfill_greptile_history
from roe_bisect.backfill.vendors import backfill_vendor_history
from roe_bisect.config import (
    Settings,
    check_trigger_authorized,
    default_org_rules_for_repo,
    get_settings,
)
from roe_bisect.d1_schema import generate_d1_schema_sql
from roe_bisect.db import get_session_factory, session_scope
from roe_bisect.evals.dataset import BucketTargets, harvest_eval_dataset, resolve_harvest_vendor
from roe_bisect.evals.report import (
    BacktestSummaryReport,
    RoiAssumptions,
    RoiPricingMode,
    build_experiment_summary_report,
    render_backtest_report_markdown,
)
from roe_bisect.evals.runner import run_eval_experiment
from roe_bisect.github_app import create_github_client, resolve_runtime_github_token
from roe_bisect.github_client import GitHubClient
from roe_bisect.kb.mcp_server import serve_stdio as serve_kb_mcp_stdio
from roe_bisect.kb.pipeline import (
    bootstrap_kb,
    generate_revert_dossiers,
    organize_kb_taxonomy,
    refresh_dirty_kb_docs,
    sync_kb_dir_to_db,
)
from roe_bisect.kb.quality import validate_kb_repo_dir
from roe_bisect.kb.taxonomy import TaxonomyPlan
from roe_bisect.mcp_server import (
    DEFAULT_SERVER_URL,
    login_with_github,
    login_with_setup_code,
)
from roe_bisect.mcp_server import (
    serve_stdio as serve_bisect_mcp_stdio,
)
from roe_bisect.models import Repo

try:
    from roe_bisect.reviewer.agy_cli import get_agy_usage
except ImportError:

    def get_agy_usage(agy_bin: str = "agy", **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {
            "available": False,
            "error": "CLI backend is not available in this open-source distribution.",
        }
from roe_bisect.reviewer.context import LocalKbReader
from roe_bisect.reviewer.factory import create_reviewer
from roe_bisect.reviewer.formatter import render_inline_comment, render_summary_comment
from roe_bisect.reviewer.reconciler import sweep_stale_open_findings
from roe_bisect.reviewer.schemas import ABLATION_PRESETS
from roe_bisect.reviewer.stacked import resolve_stacked_pull_requests
from roe_bisect.reviewer.worktree import MirrorManager
from roe_bisect.scheduler import run_scheduler_loop
from roe_bisect.serve_all import run_serve_all
from roe_bisect.worker import run_worker_loop

app = typer.Typer(help="bisect: self-hosted Gemini 4 Neon code reviewer & analytics CLI.")


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )


def _resolve_cli_kb_settings(
    settings: Settings,
    *,
    repo_full_name: str,
    backend: Literal["agy", "gemini-api"] | None,
    session: Session | None = None,
) -> Settings:
    """Resolve DB `effective_settings` (keys, models, backend) for CLI KB commands, honoring `--backend`."""
    cleaned = repo_full_name.strip()

    def _lookup(db: Session) -> Settings:
        repo = db.scalar(select(Repo).where(Repo.full_name == cleaned))
        if repo is None and "/" not in cleaned:
            rows = list(db.scalars(select(Repo).where(Repo.name == cleaned).limit(2)).all())
            if len(rows) == 1:
                repo = rows[0]
        return effective_settings(db, settings, org_id=repo.org_id if repo is not None else None)

    resolved = settings
    try:
        if session is not None:
            resolved = _lookup(session)
        else:
            with session_scope() as db:
                resolved = _lookup(db)
    except Exception as exc:
        logging.getLogger(__name__).debug(
            "Falling back to env settings for CLI KB command on %s (DB unavailable): %s",
            repo_full_name,
            exc,
        )
    if backend is not None and resolved.backend != backend:
        return resolved.model_copy(update={"backend": backend})
    return resolved


@app.command("backfill-github")
def cmd_backfill_github(
    org: str | None = typer.Option(None, help="GitHub organization (defaults to GITHUB_ORG)."),
    days: int = typer.Option(180, min=1, max=730, help="Lookback window in days."),
    repo: list[str] | None = typer.Option(None, help="Optional repo name filter (repeatable)."),
    include_archived: bool = typer.Option(False, help="Include archived repositories."),
    skip_synced_hours: float = typer.Option(
        0.0, min=0.0, help="Skip repos already synced within the last N hours (for resuming)."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Backfill org repos, teams, users, PRs, human reviews, and inline comments into Postgres."""
    _configure_logging(verbose)
    settings = get_settings()
    target_org = org or settings.github_org
    with create_github_client(settings) as gh, session_scope() as session:
        summary = backfill_github_org(
            session,
            gh,
            org=target_org,
            days=days,
            only_repos=repo,
            include_archived=include_archived,
            skip_synced_within_hours=skip_synced_hours,
        )
    typer.echo(json.dumps(asdict(summary), indent=2))


@app.command("backfill-greptile")
def cmd_backfill_greptile(
    days: int = typer.Option(180, min=1, max=730, help="Lookback window in days."),
    repo: list[str] | None = typer.Option(None, help="Optional repo name filter (repeatable)."),
    limit_per_repo: int | None = typer.Option(None, help="Optional cap on PRs scanned per repo."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Import historical Greptile reviews, findings, replies, and thread statuses from GitHub."""
    _configure_logging(verbose)
    settings = get_settings()
    with create_github_client(settings) as gh, session_scope() as session:
        stats = backfill_greptile_history(
            session,
            gh,
            days=days,
            only_repos=repo,
            limit_per_repo=limit_per_repo,
            credit_usd=settings.greptile_credit_usd,
        )
    typer.echo(json.dumps(asdict(stats), indent=2))


@app.command("backfill-vendor")
def cmd_backfill_vendor(
    vendor: str = typer.Option(
        "auto",
        help="Incumbent PR review vendor: auto, greptile, coderabbit, copilot, cursor_bugbot, qodo, claude, codex, or custom.",
    ),
    bot_login: list[str] | None = typer.Option(
        None,
        help="Optional custom GitHub bot login filter (repeatable, e.g. --bot-login acme-review[bot]).",
    ),
    days: int = typer.Option(180, min=1, max=730, help="Lookback window in days."),
    repo: list[str] | None = typer.Option(None, help="Optional repo name filter (repeatable)."),
    limit_per_repo: int | None = typer.Option(None, help="Optional cap on PRs scanned per repo."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Import historical PR reviews, findings, and replies from any incumbent PR review vendor."""
    _configure_logging(verbose)
    settings = get_settings()
    try:
        with create_github_client(settings) as gh, session_scope() as session:
            stats = backfill_vendor_history(
                session,
                gh,
                vendor=vendor,
                custom_bot_logins=bot_login,
                days=days,
                only_repos=repo,
                limit_per_repo=limit_per_repo,
            )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(asdict(stats), indent=2))


@app.command("review-pr")
def cmd_review_pr(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name, e.g. roe-ai/roe-main."),
    pr_number: int = typer.Argument(..., help="Pull request number."),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None, help="Override execution backend."),
    ablation: str = typer.Option("A4", help=f"Preset: {', '.join(ABLATION_PRESETS)}."),
    model: str | None = typer.Option(None, help="Optional model slug override."),
    head_sha: str | None = typer.Option(None, help="Optional exact head commit SHA to replay."),
    hint: str | None = typer.Option(None, help="Optional inline reviewer context note."),
    local_repo: Path | None = typer.Option(None, help="Optional existing local git clone to reuse."),
    kb_dir: Path | None = typer.Option(None, help="Optional roe-kb checkout path."),
    triggered_by: str | None = typer.Option(None, help="Triggering GitHub login (checked in personal scope)."),
    output_json: Path | None = typer.Option(None, help="Optional path to save full JSON ReviewResult."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run a dry-run review of one GitHub PR in an isolated detached worktree and print Markdown."""
    _configure_logging(verbose)
    if ablation not in ABLATION_PRESETS:
        raise typer.BadParameter(f"Unknown ablation {ablation!r}. Choose from {', '.join(ABLATION_PRESETS)}")
    settings = get_settings()
    chosen_backend = backend or settings.backend
    if chosen_backend == "agy":
        effective = settings.model_copy(update={"backend": "agy"})
        ok, reason = check_trigger_authorized(
            triggered_by=triggered_by, pr_author=None, settings=effective
        )
        if not ok:
            typer.echo(f"Blocked by BISECT_AUTH_SCOPE guard: {reason}", err=True)
            raise typer.Exit(code=2)

    owner, name = repo_full_name.split("/", 1)
    token = resolve_runtime_github_token(settings, repositories=[name])
    with GitHubClient(token) as gh:
        pr = gh.get_pull_request(owner, name, pr_number)

    base_sha = pr["base"]["sha"]
    target_head = head_sha or pr["head"]["sha"]
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    with GitHubClient(token) as gh:
        stacked_prs = resolve_stacked_pull_requests(
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            base_ref=str((pr.get("base") or {}).get("ref") or "main"),
            head_ref=str((pr.get("head") or {}).get("ref") or ""),
            pr_title=pr["title"],
            pr_body=pr.get("body"),
            trigger_hint=hint,
            gh=gh,
            mirrors=mirrors,
            local_source_repo=local_repo,
            as_of=None,
        )
    kb_root = kb_dir or settings.kb_dir
    kb_reader = LocalKbReader(kb_root, repo_full_name) if kb_root.is_dir() else None
    reviewer = create_reviewer(settings, backend=chosen_backend)

    with mirrors.checkout_worktree(
        repo_full_name,
        base_sha=base_sha,
        head_sha=target_head,
        pr_number=pr_number,
        local_source_repo=local_repo,
    ) as sandbox:
        result = reviewer.review(
            sandbox,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            pr_title=pr["title"],
            pr_body=pr.get("body"),
            trigger_hint=hint,
            stacked_prs=stacked_prs,
            custom_rules=default_org_rules_for_repo(
                repo_full_name, github_org=settings.github_org
            ),
            kb_reader=kb_reader,
            ablation=ABLATION_PRESETS[ablation],
            model=model,
        )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    typer.echo(render_summary_comment(result))
    for finding in result.findings:
        typer.echo(f"\n---\n`{finding.path}:{finding.start_line}-{finding.end_line}`\n")
        typer.echo(render_inline_comment(finding))


@app.command("eval-harvest")
def cmd_eval_harvest(
    dataset: str = typer.Option("v1-60pr", help="Dataset identifier."),
    repo: list[str] | None = typer.Option(None, help="Optional repo names (e.g. --repo roe-main)."),
    vendor: str = typer.Option(
        "auto",
        help="Incumbent vendor to harvest against: auto, greptile, coderabbit, copilot, cursor_bugbot, qodo, claude, codex, or custom.",
    ),
    bot_login: str | None = typer.Option(
        None, help="Optional custom bot login filter (matches BotReviewRun.model for custom bots)."
    ),
    incumbent_cost_usd: float | None = typer.Option(
        None,
        min=0.0,
        help="Optional per-review USD cost override stored on harvested baseline cases.",
    ),
    bucket_a: int = typer.Option(20),
    bucket_b: int = typer.Option(15),
    bucket_c: int = typer.Option(10),
    bucket_d: int = typer.Option(10),
    bucket_e: int = typer.Option(5),
    include_p2: bool = typer.Option(
        False, help="Include addressed P2 findings (in addition to P0/P1) in Bucket A ground truth."
    ),
    export: Path | None = typer.Option(None, help="Optional JSON dump path."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Harvest a leakage-free stratified dataset pinned to an incumbent vendor's reviewed SHAs."""
    _configure_logging(verbose)
    targets = BucketTargets(
        confirmed_catches=bucket_a,
        escaped_incidents=bucket_b,
        dismissed_noise=bucket_c,
        clean_and_large=bucket_d,
        rereview_rounds=bucket_e,
    )
    try:
        with session_scope() as session:
            repo_rows = session.scalars(select(Repo).where(Repo.is_archived.is_(False))).all()
            if repo:
                allow = {r.split("/")[-1].lower() for r in repo}
                repo_rows = [r for r in repo_rows if r.name.lower() in allow]
            resolved_spec, resolved_login = resolve_harvest_vendor(
                session,
                vendor=vendor,
                bot_login=bot_login,
                repo_ids=[r.id for r in repo_rows],
            )
            counts = harvest_eval_dataset(
                session,
                dataset_name=dataset,
                repos=repo,
                vendor=vendor,
                bot_login=bot_login,
                incumbent_cost_usd=incumbent_cost_usd,
                targets=targets,
                include_p2=include_p2,
                export_json_path=export,
            )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(
        json.dumps(
            {
                "dataset": dataset,
                "vendor": resolved_spec.id,
                "vendor_label": resolved_login or resolved_spec.display_name,
                "counts": counts,
                "total": sum(counts.values()),
            },
            indent=2,
        )
    )


@app.command("eval-run")
def cmd_eval_run(
    dataset: str = typer.Option("v1-60pr", help="Harvested dataset name."),
    experiment: str = typer.Option("baseline-a1", help="Experiment name recorded in eval_runs."),
    ablation: str = typer.Option("A1", help=f"Preset: {', '.join(ABLATION_PRESETS)}."),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None),
    bucket: list[str] | None = typer.Option(None, help="Optional bucket filter."),
    case_ids: str | None = typer.Option(
        None, help="Optional comma-separated EvalCase IDs/ranges, e.g. '11-20,22-30'."
    ),
    limit: int | None = typer.Option(None, help="Optional case limit for smoke tests."),
    concurrency: int = typer.Option(3, min=1, max=6, help="Concurrent PR evaluation workers."),
    resume: bool = typer.Option(True, help="Skip cases already saved under this experiment name."),
    include_stacked: bool = typer.Option(True, help="Attach point-in-time sibling stacked PR context."),
    skip_judge: bool = typer.Option(False, help="Skip automated Gemini 4 Neon judge pass."),
    max_budget_usd: float | None = typer.Option(
        None,
        min=0.01,
        help="Optional USD budget cap; stops cleanly before exceeding total review + judge spend.",
    ),
    monthly_prs: int = typer.Option(
        100, min=1, help="Monthly PR volume used for projected ROI savings report."
    ),
    team_size: int = typer.Option(
        10, min=1, help="Developer team size used for seat-based incumbent ROI projection."
    ),
    reviews_per_pr: float | None = typer.Option(
        None, min=0.1, help="Override average review rounds per PR for ROI projection."
    ),
    incumbent_pricing_model: RoiPricingMode = typer.Option(
        "auto", help="Incumbent pricing model for ROI report: auto, per_review, per_seat, or custom."
    ),
    incumbent_cost_per_review: float | None = typer.Option(
        None, min=0.0, help="Custom incumbent USD cost per review for ROI calculation."
    ),
    incumbent_seat_usd: float | None = typer.Option(
        None, min=0.0, help="Custom incumbent USD/dev/month seat cost for ROI calculation."
    ),
    include_bisect_platform_fee: bool = typer.Option(
        True,
        "--include-bisect-platform-fee/--no-bisect-platform-fee",
        help="Include Bisect Cloud fee ($0.10/PR, $20/mo min) in projected ROI savings.",
    ),
    report_md: Path | None = typer.Option(
        None, help="Optional path to write the end-of-run Markdown quality & ROI summary report."
    ),
    report_json: Path | None = typer.Option(
        None, help="Optional path to write the end-of-run JSON summary report."
    ),
    print_report: bool = typer.Option(
        False, help="Print the formatted Markdown quality & ROI report instead of JSON."
    ),
    local_repos_root: Path | None = typer.Option(
        None, help="Folder containing local git clones named by repo short name."
    ),
    kb_dir: Path | None = typer.Option(None, help="Point-in-time roe-kb snapshot directory."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Replay harvested PR snapshots, enforce optional USD budget cap, and emit ROI summary."""
    _configure_logging(verbose)
    settings = get_settings()
    from roe_bisect.evals.runner import parse_case_id_spec

    parsed_ids = parse_case_id_spec(case_ids) if case_ids else None
    try:
        with session_scope() as session:
            report = run_eval_experiment(
                session,
                settings,
                dataset_name=dataset,
                experiment_name=experiment,
                ablation_name=ablation,
                backend=backend,
                buckets=bucket,
                case_ids=parsed_ids,
                limit=limit,
                concurrency=concurrency,
                resume=resume,
                include_stacked=include_stacked,
                skip_judge=skip_judge,
                local_repos_root=local_repos_root,
                kb_dir=kb_dir,
                max_budget_usd=max_budget_usd,
                monthly_prs=monthly_prs,
                team_size=team_size,
                reviews_per_pr=reviews_per_pr,
                incumbent_pricing_model=incumbent_pricing_model,
                incumbent_cost_per_review_usd=incumbent_cost_per_review,
                incumbent_seat_usd_monthly=incumbent_seat_usd,
                include_bisect_platform_fee=include_bisect_platform_fee,
            )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    summary_md: str | None = None
    if report.summary_report is not None and (report_md or print_report):
        summary_md = render_backtest_report_markdown(
            BacktestSummaryReport(**report.summary_report)
        )
        if report_md:
            report_md.parent.mkdir(parents=True, exist_ok=True)
            report_md.write_text(summary_md, encoding="utf-8")
    if report_json:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    if print_report and summary_md is not None:
        typer.echo(summary_md)
    else:
        typer.echo(json.dumps(asdict(report), indent=2))


@app.command("eval-report")
def cmd_eval_report(
    experiment: str = typer.Argument(..., help="Experiment name recorded in eval_runs."),
    monthly_prs: int = typer.Option(100, min=1, help="Monthly PR volume for ROI projection."),
    team_size: int = typer.Option(10, min=1, help="Developer team size for seat-based ROI."),
    reviews_per_pr: float | None = typer.Option(
        None, min=0.1, help="Override average review rounds per PR."
    ),
    incumbent_pricing_model: RoiPricingMode = typer.Option(
        "auto", help="Incumbent pricing model: auto, per_review, per_seat, or custom."
    ),
    incumbent_cost_per_review: float | None = typer.Option(
        None, min=0.0, help="Custom incumbent USD cost per review."
    ),
    incumbent_seat_usd: float | None = typer.Option(
        None, min=0.0, help="Custom incumbent USD/dev/month seat cost."
    ),
    include_bisect_platform_fee: bool = typer.Option(
        True,
        "--include-bisect-platform-fee/--no-bisect-platform-fee",
        help="Include Bisect Cloud platform fee ($0.10/PR, $20/mo min).",
    ),
    output_format: Literal["markdown", "json"] = typer.Option(
        "markdown", "--format", help="Report output format."
    ),
    output: Path | None = typer.Option(None, help="Optional file path to save the report."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Generate a Bisect vs. incumbent quality & ROI savings report for an existing experiment."""
    from roe_bisect.models import EvalCase, EvalRun, EvalVote

    _configure_logging(verbose)
    settings = get_settings()
    with session_scope() as session:
        rows = list(
            session.execute(
                select(EvalRun, EvalCase)
                .join(EvalCase, EvalCase.id == EvalRun.case_id)
                .where(EvalRun.experiment_name == experiment)
                .order_by(EvalRun.id)
            ).all()
        )
        if not rows:
            typer.echo(f"No eval runs found for experiment {experiment!r}.", err=True)
            raise typer.Exit(code=1)
        votes = list(
            session.scalars(
                select(EvalVote)
                .join(EvalRun, EvalRun.id == EvalVote.eval_run_id)
                .where(EvalRun.experiment_name == experiment)
            ).all()
        )
        summary = build_experiment_summary_report(
            experiment_name=experiment,
            runs_with_cases=[(r, c) for r, c in rows],
            votes=votes,
            assumptions=RoiAssumptions(
                monthly_prs=monthly_prs,
                team_size=team_size,
                reviews_per_pr=reviews_per_pr,
                pricing_model=incumbent_pricing_model,
                incumbent_cost_per_review_usd=incumbent_cost_per_review,
                incumbent_seat_usd_monthly=incumbent_seat_usd,
                include_bisect_platform_fee=include_bisect_platform_fee,
            ),
            backend=settings.backend,
            default_greptile_cost=float(settings.greptile_credit_usd),
        )

    rendered = (
        render_backtest_report_markdown(summary)
        if output_format == "markdown"
        else json.dumps(summary.to_dict(), indent=2)
    )
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    typer.echo(rendered)


@app.command("kb-bootstrap")
def cmd_kb_bootstrap(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name, e.g. roe-ai/roe-main."),
    ref: str | None = typer.Option(None, help="Commit SHA to index (defaults to repo default branch HEAD)."),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None),
    local_repo: Path | None = typer.Option(None, help="Existing local git clone to inspect."),
    kb_dir: Path | None = typer.Option(None, help="Destination roe-kb root directory."),
    max_domains: int | None = typer.Option(None, help="Optional cap on subsystem docs for smoke tests."),
    concurrency: int = typer.Option(4, min=1, max=8, help="Concurrent domain doc workers."),
    resume: bool = typer.Option(True, help="Reuse cached partition plan and already-generated docs for the same SHA."),
    sync_db: bool = typer.Option(True, help="Also persist the generated snapshot into Postgres."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Bootstrap a tiered `roe-kb` Markdown Knowledge Base (`manifest.json`, `docs/*.md`, `index.md`)."""
    _configure_logging(verbose)
    settings = get_settings()
    run_settings = _resolve_cli_kb_settings(
        settings, repo_full_name=repo_full_name, backend=backend
    )
    owner, name = repo_full_name.split("/", 1)
    token = resolve_runtime_github_token(settings, repositories=[name])
    if not ref:
        with GitHubClient(token) as gh:
            meta = gh.rest_get(f"repos/{owner}/{name}")
            branch = meta.get("default_branch", "main")
            ref_info = gh.rest_get(f"repos/{owner}/{name}/commits/{branch}")
            ref = ref_info["sha"]
    assert ref is not None
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    with mirrors.checkout_worktree(
        repo_full_name, base_sha=ref, head_sha=ref, local_source_repo=local_repo
    ) as sandbox:
        res = bootstrap_kb(
            run_settings,
            repo_full_name=repo_full_name,
            commit_sha=ref,
            worktree_root=sandbox.root,
            kb_root=kb_dir or settings.kb_dir,
            backend=backend,
            max_domains=max_domains,
            concurrency=concurrency,
            resume=resume,
        )
    if sync_db:
        with session_scope() as session:
            repo = session.scalar(select(Repo).where(Repo.full_name == repo_full_name))
            if repo is None:
                repo = Repo(full_name=repo_full_name, name=name)
                session.add(repo)
                session.flush()
            repo.kb_tier = res.tier
            sync_kb_dir_to_db(session, repo, Path(res.output_dir), cost_usd=res.cost_usd)
    typer.echo(json.dumps(asdict(res), indent=2))


@app.command("kb-refresh")
def cmd_kb_refresh(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name."),
    head_sha: str | None = typer.Option(None, help="Target SHA (defaults to default branch HEAD)."),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None),
    local_repo: Path | None = typer.Option(None),
    kb_dir: Path | None = typer.Option(None),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Incrementally update only KB domain docs touched since `last_indexed_sha`."""
    _configure_logging(verbose)
    settings = get_settings()
    owner, name = repo_full_name.split("/", 1)
    token = resolve_runtime_github_token(settings, repositories=[name])
    if not head_sha:
        with GitHubClient(token) as gh:
            branch = gh.rest_get(f"repos/{owner}/{name}").get("default_branch", "main")
            head_sha = gh.rest_get(f"repos/{owner}/{name}/commits/{branch}")["sha"]
    assert head_sha is not None
    out_dir = (kb_dir or settings.kb_dir) / name
    prev_sha = head_sha
    if (out_dir / "manifest.json").is_file():
        prev_sha = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8")).get(
            "last_indexed_sha", head_sha
        )
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    with mirrors.checkout_worktree(
        repo_full_name, base_sha=prev_sha, head_sha=head_sha, local_source_repo=local_repo
    ) as sandbox, session_scope() as session:
        run_settings = _resolve_cli_kb_settings(
            settings, repo_full_name=repo_full_name, backend=backend, session=session
        )
        res = refresh_dirty_kb_docs(
            run_settings,
            repo_full_name=repo_full_name,
            head_sha=head_sha,
            worktree_root=sandbox.root,
            kb_root=kb_dir or settings.kb_dir,
            backend=backend,
            session=session,
        )
    typer.echo(json.dumps(asdict(res), indent=2))


@app.command("kb-reverts")
def cmd_kb_reverts(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name."),
    days: int = typer.Option(90, min=1, max=365),
    limit: int = typer.Option(15, min=1, max=100),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None),
    local_repo: Path | None = typer.Option(None),
    kb_dir: Path | None = typer.Option(None),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Generate `reverts/incident-mitigation_*.md` dossiers from merged revert/hotfix PRs."""
    _configure_logging(verbose)
    settings = get_settings()
    owner, name = repo_full_name.split("/", 1)
    token = resolve_runtime_github_token(settings, repositories=[name])
    with GitHubClient(token) as gh:
        branch = gh.rest_get(f"repos/{owner}/{name}").get("default_branch", "main")
        head_sha = gh.rest_get(f"repos/{owner}/{name}/commits/{branch}")["sha"]
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    with mirrors.checkout_worktree(
        repo_full_name, base_sha=head_sha, head_sha=head_sha, local_source_repo=local_repo
    ) as sandbox, session_scope() as session:
        run_settings = _resolve_cli_kb_settings(
            settings, repo_full_name=repo_full_name, backend=backend, session=session
        )
        res = generate_revert_dossiers(
            session,
            run_settings,
            repo_full_name=repo_full_name,
            worktree_root=sandbox.root,
            kb_root=kb_dir or settings.kb_dir,
            days=days,
            limit=limit,
            backend=backend,
        )
    typer.echo(json.dumps(res, indent=2))


@app.command("kb-organize")
def cmd_kb_organize(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name (or short repo slug)."),
    mode: Literal["llm", "heuristic"] = typer.Option(
        "llm",
        help="Classification strategy when --taxonomy-file is omitted.",
    ),
    taxonomy_file: Path | None = typer.Option(
        None,
        help="Optional JSON file matching TaxonomyPlan (`categories` and `assignments`).",
    ),
    backend: Literal["agy", "gemini-api"] | None = typer.Option(None),
    kb_dir: Path | None = typer.Option(None),
    sync_db: bool = typer.Option(True, "--sync-db/--no-sync-db"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview taxonomy moves without writing files or DB."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Reorganize an existing KB's docs into `docs/<category>/<slug>.md` without rewriting doc prose."""
    _configure_logging(verbose)
    settings = get_settings()
    explicit_plan = (
        TaxonomyPlan.model_validate_json(taxonomy_file.read_text(encoding="utf-8"))
        if taxonomy_file is not None
        else None
    )
    target_kb_root = kb_dir or settings.kb_dir
    if sync_db and not dry_run:
        with session_scope() as session:
            run_settings = _resolve_cli_kb_settings(
                settings, repo_full_name=repo_full_name, backend=backend, session=session
            )
            res = organize_kb_taxonomy(
                run_settings,
                repo_full_name=repo_full_name,
                kb_root=target_kb_root,
                mode=mode,
                plan=explicit_plan,
                backend=backend,
                dry_run=False,
                session=session,
            )
    else:
        run_settings = _resolve_cli_kb_settings(
            settings, repo_full_name=repo_full_name, backend=backend
        )
        res = organize_kb_taxonomy(
            run_settings,
            repo_full_name=repo_full_name,
            kb_root=target_kb_root,
            mode=mode,
            plan=explicit_plan,
            backend=backend,
            dry_run=dry_run,
            session=None,
        )
    typer.echo(json.dumps(res, indent=2))


@app.command("kb-validate")
def cmd_kb_validate(
    repo: str | None = typer.Argument(
        None,
        help="Optional repo short name or owner/name (validates all repos under kb_dir when omitted).",
    ),
    kb_dir: Path | None = typer.Option(None, help="Root roe-kb directory."),
    fix: bool = typer.Option(
        False,
        "--fix",
        help="Deterministically sanitize fixable Mermaid v11 syntax slips in place.",
    ),
    sync_db: bool = typer.Option(
        False,
        "--sync-db/--no-sync-db",
        help="Re-sync any fixed repo KBs into Postgres.",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Validate Markdown structure and Mermaid v11 syntax across generated KB documents."""
    from sqlalchemy import select

    _configure_logging(verbose)
    settings = get_settings()
    root = (kb_dir or settings.kb_dir).resolve()
    targets: list[Path] = []
    if repo:
        short = repo.strip().split("/")[-1]
        candidate = (root / short).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            typer.echo(f"Invalid repository name: {repo!r}", err=True)
            raise typer.Exit(code=1) from exc
        if not short or short in (".", "..") or "\\" in short or candidate.parent != root or not candidate.is_dir():
            typer.echo(f"Knowledge base directory not found: {candidate}", err=True)
            raise typer.Exit(code=1)
        targets.append(candidate)
    elif root.is_dir():
        for child in sorted(root.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                targets.append(child)

    reports: list[dict[str, object]] = []
    any_failed = False
    fixed_dirs: list[Path] = []
    for repo_dir in targets:
        rep = validate_kb_repo_dir(repo_dir, fix=fix)
        rep["repo"] = repo_dir.name
        reports.append(rep)
        if not rep["ok"]:
            any_failed = True
        if int(rep.get("docs_fixed") or 0) > 0:
            fixed_dirs.append(repo_dir)

    synced: list[dict[str, str]] = []
    if sync_db and fixed_dirs:
        with session_scope() as session:
            for repo_dir in fixed_dirs:
                full_name = f"{settings.github_org}/{repo_dir.name}"
                repo_row = session.scalar(
                    select(Repo).where((Repo.full_name == full_name) | (Repo.name == repo_dir.name))
                )
                if repo_row is None:
                    repo_row = Repo(full_name=full_name, name=repo_dir.name)
                    session.add(repo_row)
                    session.flush()
                snap = sync_kb_dir_to_db(session, repo_row, repo_dir)
                if snap is not None:
                    synced.append({"repo": repo_row.full_name, "version_id": snap.version_id})

    payload: dict[str, object] = {
        "ok": not any_failed,
        "repos_checked": len(reports),
        "reports": reports,
    }
    if synced:
        payload["synced"] = synced
    typer.echo(json.dumps(payload, indent=2))
    if any_failed:
        raise typer.Exit(code=1)


@app.command("kb-sync-db")
def cmd_kb_sync_db(kb_dir: Path | None = typer.Option(None)) -> None:
    """Sync all local `roe-kb/<repo>` folders into Postgres for the `/kb` dashboard browser."""
    from sqlalchemy import select

    settings = get_settings()
    root = (kb_dir or settings.kb_dir).resolve()
    synced = []
    with session_scope() as session:
        if root.is_dir():
            for child in sorted(root.iterdir()):
                if not child.is_dir() or child.name.startswith("."):
                    continue
                full_name = f"{settings.github_org}/{child.name}"
                repo = session.scalar(
                    select(Repo).where((Repo.full_name == full_name) | (Repo.name == child.name))
                )
                if repo is None:
                    repo = Repo(full_name=full_name, name=child.name)
                    session.add(repo)
                    session.flush()
                snap = sync_kb_dir_to_db(session, repo, child)
                if snap:
                    synced.append({"repo": repo.full_name, "version_id": snap.version_id})
    typer.echo(json.dumps({"synced": synced}, indent=2))


@app.command("kb-mcp")
def cmd_kb_mcp(kb_dir: Path | None = typer.Option(None)) -> None:
    """Run the drop-in stdio MCP server for `roe-kb` (serves docs, reverts, and learnings)."""
    settings = get_settings()
    serve_kb_mcp_stdio(kb_dir or settings.kb_dir, org=settings.github_org)


@app.command("mcp-login")
def cmd_mcp_login(
    server: str = typer.Option(
        DEFAULT_SERVER_URL,
        envvar="BISECT_SERVER_URL",
        help="Base URL of the Bisect server.",
    ),
    code: str | None = typer.Option(
        None,
        "--code",
        "-c",
        help="Single-use setup code copied from your Bisect dashboard's /mcp page.",
    ),
    github_token: str | None = typer.Option(
        None,
        help="Optional GitHub token (defaults to GITHUB_TOKEN, GH_TOKEN, or `gh auth token`).",
    ),
) -> None:
    """Authenticate local Bisect MCP via a one-time `/mcp` setup code or GitHub org membership."""
    try:
        info = (
            login_with_setup_code(code, server_url=server)
            if code
            else login_with_github(server, github_token=github_token)
        )
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(info, indent=2))


@app.command("mcp")
def cmd_mcp(
    server: str = typer.Option(
        DEFAULT_SERVER_URL,
        envvar="BISECT_SERVER_URL",
        help="Base URL of the Bisect server.",
    ),
    token: str | None = typer.Option(
        None,
        envvar="BISECT_TOKEN",
        help="Optional signed Bisect bearer token (auto-exchanges `gh auth token` when omitted).",
    ),
) -> None:
    """Run the full Bisect stdio MCP server (KB, 4-step local pre-review, receipts, and PR stats)."""
    serve_bisect_mcp_stdio(server_url=server, token=token)


@app.command("agy-quota")
def cmd_agy_quota() -> None:
    """Display active Antigravity CLI plan quota via `agy usage --json`."""
    settings = get_settings()
    typer.echo(json.dumps(get_agy_usage(settings.agy_bin), indent=2))


@app.command("seed-agy-credentials")
def cmd_seed_agy_credentials(
    home_dir: Path | None = typer.Option(
        None,
        help="Home directory containing .gemini/antigravity-cli/ (defaults to $HOME).",
    ),
) -> None:
    """Encrypt and store local Antigravity CLI auth files into `app_settings` for stateless containers."""
    try:
        from roe_bisect.agy_credential_store import (
            collect_local_agy_bundle,
            persist_agy_bundle_to_db,
        )
    except ModuleNotFoundError:
        typer.echo(
            "Antigravity CLI credential store is not included in this open-source build.",
            err=True,
        )
        raise typer.Exit(code=1) from None

    settings = get_settings()
    bundle = collect_local_agy_bundle(home_dir)
    meta = persist_agy_bundle_to_db(bundle, settings=settings, merge_existing_aux=False)
    typer.echo(
        json.dumps(
            {
                "status": "seeded",
                "version": meta["version"],
                "size": meta["size"],
                "files": meta["files"],
                "updated_at": meta["updated_at"],
            },
            indent=2,
        )
    )


@app.command("worker")
def cmd_worker(
    once: bool = typer.Option(False, help="Process at most one queued review job and exit."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run the Postgres `SKIP LOCKED` PR review worker daemon."""
    _configure_logging(verbose)
    run_worker_loop(get_settings(), once=once)


@app.command("audit-repo")
def cmd_audit_repo(
    repo_full_name: str = typer.Argument(..., help="Repository as owner/name, e.g. acme/api."),
    kind: Literal["security", "ci_tests"] = typer.Option("security", help="Audit type: security or ci_tests."),
    local_repo: Path | None = typer.Option(None, help="Optional existing local git clone to inspect."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Skip LLM triage/audit and run deterministic scans only."),
    offline: bool = typer.Option(False, "--offline", help="Skip external OSV/registry API lookups."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run one repository Security or CI/CD Test Hygiene audit and store findings in Postgres."""
    from sqlalchemy import select

    _configure_logging(verbose)
    settings = get_settings()
    short_name = repo_full_name.rsplit("/", 1)[-1]
    gh_ctx = None if offline else create_github_client(settings, repositories=[short_name])
    try:
        with session_scope() as session:
            repo = session.scalar(
                select(Repo).where((Repo.full_name == repo_full_name) | (Repo.name == short_name))
            )
            if repo is None:
                repo = Repo(full_name=repo_full_name, name=short_name)
                session.add(repo)
                session.flush()
            run = run_repo_audit(
                session,
                settings,
                gh_ctx,
                repo,
                kind,
                trigger_type="manual",
                requested_by="cli",
                local_repo=local_repo,
                enable_llm=not no_llm,
                query_external_apis=not offline,
                force_llm=not no_llm,
            )
            typer.echo(
                json.dumps(
                    {
                        "run_id": run.id,
                        "repo": repo.full_name,
                        "audit_kind": run.audit_kind,
                        "status": run.status,
                        "commit_sha": run.commit_sha,
                        "cost_usd": round(float(run.cost_usd or 0.0), 4),
                        "summary": run.summary_markdown,
                        "metrics": run.metrics_json,
                        "error": run.error_message,
                    },
                    indent=2,
                )
            )
    finally:
        if gh_ctx is not None:
            gh_ctx.close()


@app.command("reconcile-findings")
def cmd_reconcile_findings(
    repo: list[str] | None = typer.Option(
        None, help="Optional repo short name or owner/name filter (repeatable)."
    ),
    days: int = typer.Option(90, min=1, max=365, help="Lookback window in days."),
    limit: int = typer.Option(
        25, min=1, max=200, help="Maximum candidate findings to verify in this sweep."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Verify candidates without updating Postgres or GitHub threads."
    ),
    resolve_threads: bool = typer.Option(
        True,
        "--resolve-threads/--no-resolve-threads",
        help="Reply and resolve unresolved GitHub threads for follow-up PR fixes.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Re-check candidates even if already reconciled against the current default branch HEAD.",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Verify open Bisect findings on merged PRs against default branch and mark fixed ones addressed."""
    _configure_logging(verbose)
    settings = get_settings()
    factory = get_session_factory()
    with create_github_client(settings, repositories=repo or None) as gh:
        report = sweep_stale_open_findings(
            factory,
            settings,
            gh,
            only_repos=repo,
            days=days,
            limit=limit,
            dry_run=dry_run,
            resolve_threads=resolve_threads,
            force=force,
        )
    typer.echo(json.dumps(report, indent=2))


@app.command("scheduler")
def cmd_scheduler(
    once: bool = typer.Option(False, help="Run a single scheduler tick and exit."),
    with_kb: bool = typer.Option(False, help="Force daily KB + revert maintenance on this run."),
    with_learnings: bool = typer.Option(False, help="Force weekly reply-learnings compilation."),
    with_security_audit: bool = typer.Option(False, help="Force scheduled Security audits on this run."),
    with_test_audit: bool = typer.Option(False, help="Force scheduled CI/Test audits on this run."),
    with_finding_reconcile: bool = typer.Option(
        False, help="Force stale open finding reconciliation sweep on this run."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run periodic webhook reconciliation, daily KB & security audits, and weekly learnings & CI/test audits."""
    _configure_logging(verbose)
    run_scheduler_loop(
        get_settings(),
        once=once,
        with_kb=with_kb,
        with_learnings=with_learnings,
        with_security_audit=with_security_audit,
        with_test_audit=with_test_audit,
        with_finding_reconcile=with_finding_reconcile,
    )


@app.command("eval-gate")
def cmd_eval_gate() -> None:
    """Run deterministic offline reviewer, safety, SSRF, and Mermaid regression checks."""
    from roe_bisect.evals.gate import run_eval_regression_gate

    result = run_eval_regression_gate()
    typer.echo(json.dumps(result, indent=2))
    if not result["passed"]:
        raise typer.Exit(code=1)




@app.command("export-d1-schema")
def cmd_export_d1_schema(
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional output path for the generated Cloudflare D1 SQL schema (prints to stdout when omitted).",
    ),
) -> None:
    """Export deterministic, idempotent Cloudflare D1 (SQLite) DDL compiled from Base.metadata."""
    sql = generate_d1_schema_sql()
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(sql, encoding="utf-8")
        typer.echo(f"Wrote Cloudflare D1 schema ({len(sql)} bytes) to {output}")
    else:
        typer.echo(sql, nl=False)


@app.command("serve")
def cmd_serve(
    host: str | None = typer.Option(None),
    port: int | None = typer.Option(None),
    reload: bool = typer.Option(False),
) -> None:
    """Run the FastAPI analytics, eval, and settings server."""
    settings = get_settings()
    uvicorn.run(
        "roe_bisect.server.app:app",
        host=host or settings.api_host,
        port=port or settings.api_port,
        reload=reload,
        proxy_headers=False,
    )


@app.command("serve-all")
def cmd_serve_all(
    host: str = typer.Option("0.0.0.0", help="HTTP bind address."),
    port: int = typer.Option(8000, min=1, max=65535, help="HTTP bind port."),
    worker_concurrency: int | None = typer.Option(
        None,
        min=1,
        help="Concurrent async review jobs (defaults to BISECT_WORKER_CONCURRENCY).",
    ),
    enable_scheduler: bool = typer.Option(
        True,
        "--scheduler/--no-scheduler",
        help="Run the periodic KB/audit/reconciliation scheduler thread alongside the API.",
    ),
    stop_grace_seconds: float = typer.Option(
        30.0,
        min=1.0,
        help="Maximum seconds to wait for background worker/scheduler threads to drain on exit.",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run FastAPI, async review worker, and periodic scheduler inside one container."""
    _configure_logging(verbose)
    run_serve_all(
        host=host,
        port=port,
        worker_concurrency=worker_concurrency,
        enable_scheduler=enable_scheduler,
        settings=get_settings(),
        stop_grace_seconds=stop_grace_seconds,
    )
