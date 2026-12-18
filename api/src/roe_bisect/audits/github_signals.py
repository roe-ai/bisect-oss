"""Optional GitHub API signal collectors (Dependabot, Secret/Code Scanning, Actions CI telemetry).

Every endpoint degrades gracefully on 403/404 so audits work even before optional GitHub App
permissions (`vulnerability_alerts`, `secret_scanning_alerts`, `actions`) are enabled.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from roe_bisect.github_client import GitHubClient, parse_gh_datetime

logger = logging.getLogger(__name__)


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 1)


def _safe_paginate(
    gh: GitHubClient,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    max_pages: int = 3,
) -> tuple[list[dict[str, Any]], str]:
    try:
        items = gh.rest_paginate(path, params=params, max_pages=max_pages)
        return items, "ok"
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code in (403, 404, 422):
            return [], f"unavailable_{code}"
        logger.warning("GitHub API %s on %s: %s", code, path, exc)
        return [], f"error_{code}"
    except Exception as exc:
        logger.warning("GitHub API error on %s: %s", path, exc)
        return [], "error"


def fetch_dependabot_alerts(
    gh: GitHubClient, owner: str, repo: str, *, max_pages: int = 3
) -> tuple[list[dict[str, Any]], str]:
    """Fetch open Dependabot security alerts for `owner/repo`."""
    return _safe_paginate(
        gh,
        f"repos/{owner}/{repo}/dependabot/alerts",
        params={"state": "open", "per_page": 100},
        max_pages=max_pages,
    )


def fetch_secret_scanning_alerts(
    gh: GitHubClient, owner: str, repo: str, *, max_pages: int = 2
) -> tuple[list[dict[str, Any]], str]:
    """Fetch open GitHub secret scanning alerts for `owner/repo`."""
    return _safe_paginate(
        gh,
        f"repos/{owner}/{repo}/secret-scanning/alerts",
        params={"state": "open", "per_page": 100},
        max_pages=max_pages,
    )


def fetch_code_scanning_alerts(
    gh: GitHubClient, owner: str, repo: str, *, max_pages: int = 2
) -> tuple[list[dict[str, Any]], str]:
    """Fetch open GitHub code scanning alerts for `owner/repo`."""
    return _safe_paginate(
        gh,
        f"repos/{owner}/{repo}/code-scanning/alerts",
        params={"state": "open", "per_page": 100},
        max_pages=max_pages,
    )


def fetch_actions_ci_metrics(
    gh: GitHubClient,
    owner: str,
    repo: str,
    *,
    max_runs: int = 25,
    max_job_fetches: int = 12,
    lookback_days: int = 14,
) -> dict[str, Any]:
    """Fetch recent GitHub Actions workflow runs and job timings to detect bottlenecks & flakiness."""
    try:
        payload = gh.rest_get(
            f"repos/{owner}/{repo}/actions/runs",
            params={"per_page": min(max_runs, 50)},
        )
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        return {"status": f"unavailable_{code}", "workflows": [], "flaky_jobs": []}
    except Exception as exc:
        logger.warning("GitHub Actions fetch failed for %s/%s: %s", owner, repo, exc)
        return {"status": "error", "workflows": [], "flaky_jobs": []}

    raw_runs = list((payload or {}).get("workflow_runs") or [])
    cutoff = datetime.now(UTC) - timedelta(days=lookback_days)
    recent_runs: list[dict[str, Any]] = []
    for run in raw_runs:
        if not isinstance(run, dict):
            continue
        if str(run.get("status") or "").lower() != "completed":
            continue
        created = parse_gh_datetime(run.get("created_at"))
        if created is not None and created < cutoff:
            continue
        recent_runs.append(run)

    wf_durations: dict[str, list[float]] = defaultdict(list)
    wf_outcomes: dict[str, list[str]] = defaultdict(list)
    wf_path: dict[str, str] = {}
    wf_sha_conclusions: dict[tuple[str, str], set[str]] = defaultdict(set)
    total_run_seconds_7d = 0.0
    cutoff_7d = datetime.now(UTC) - timedelta(days=7)

    for run in recent_runs:
        wf_name = str(run.get("name") or run.get("path") or "workflow")
        if run.get("path"):
            wf_path[wf_name] = str(run["path"])
        conclusion = str(run.get("conclusion") or "unknown").lower()
        wf_outcomes[wf_name].append(conclusion)
        head_sha = str(run.get("head_sha") or "")
        if head_sha and conclusion in ("success", "failure"):
            wf_sha_conclusions[(wf_name, head_sha)].add(conclusion)

        started = parse_gh_datetime(run.get("run_started_at") or run.get("created_at"))
        updated = parse_gh_datetime(run.get("updated_at"))
        if started and updated and updated >= started:
            dur = max(0.0, (updated - started).total_seconds())
            # Ignore multi-hour paused/manual approval waits that distort CI runtime metrics.
            if dur <= 14_400:
                wf_durations[wf_name].append(dur)
                if started >= cutoff_7d:
                    total_run_seconds_7d += dur

    # Sample job-level timings & same-SHA job flakiness across recent runs.
    job_durations: dict[tuple[str, str], list[float]] = defaultdict(list)
    job_sha_outcomes: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    job_failures: dict[tuple[str, str], int] = defaultdict(int)
    job_totals: dict[tuple[str, str], int] = defaultdict(int)

    for run in recent_runs[:max_job_fetches]:
        run_id = run.get("id")
        if not run_id:
            continue
        wf_name = str(run.get("name") or run.get("path") or "workflow")
        head_sha = str(run.get("head_sha") or "")
        try:
            jobs_payload = gh.rest_get(
                f"repos/{owner}/{repo}/actions/runs/{run_id}/jobs",
                params={"per_page": 50},
            )
        except Exception:
            break
        for job in (jobs_payload or {}).get("jobs") or []:
            if not isinstance(job, dict):
                continue
            jname = str(job.get("name") or "job")
            concl = str(job.get("conclusion") or "").lower()
            key = (wf_name, jname)
            job_totals[key] += 1
            if concl == "failure":
                job_failures[key] += 1
            if head_sha and concl in ("success", "failure"):
                job_sha_outcomes[(wf_name, jname, head_sha)].add(concl)
            js = parse_gh_datetime(job.get("started_at"))
            je = parse_gh_datetime(job.get("completed_at"))
            if js and je and je >= js:
                jdur = (je - js).total_seconds()
                if jdur <= 14_400:
                    job_durations[key].append(jdur)

    flaky_jobs: list[dict[str, Any]] = []
    flaky_by_job: dict[tuple[str, str], int] = defaultdict(int)
    for (wf_name, jname, _sha), outcomes in job_sha_outcomes.items():
        if "success" in outcomes and "failure" in outcomes:
            flaky_by_job[(wf_name, jname)] += 1
    for (wf_name, jname), flake_shas in sorted(flaky_by_job.items(), key=lambda kv: -kv[1]):
        durs = job_durations.get((wf_name, jname), [])
        flaky_jobs.append(
            {
                "workflow": wf_name,
                "workflow_path": wf_path.get(wf_name, ""),
                "job": jname,
                "flaky_shas": flake_shas,
                "runs": job_totals.get((wf_name, jname), 0),
                "failures": job_failures.get((wf_name, jname), 0),
                "p50_seconds": _percentile(durs, 50),
                "p95_seconds": _percentile(durs, 95),
            }
        )

    workflows: list[dict[str, Any]] = []
    all_durs: list[float] = []
    for wf_name, outcomes in sorted(wf_outcomes.items()):
        durs = wf_durations.get(wf_name, [])
        all_durs.extend(durs)
        failures = sum(1 for o in outcomes if o == "failure")
        flaky_wf_shas = sum(
            1
            for (wn, _sha), outs in wf_sha_conclusions.items()
            if wn == wf_name and "success" in outs and "failure" in outs
        )
        slowest_jobs = []
        for (wn, jname), jdurs in job_durations.items():
            if wn != wf_name:
                continue
            slowest_jobs.append(
                {
                    "name": jname,
                    "p50_seconds": _percentile(jdurs, 50),
                    "p95_seconds": _percentile(jdurs, 95),
                    "runs": job_totals.get((wn, jname), 0),
                    "failures": job_failures.get((wn, jname), 0),
                }
            )
        slowest_jobs.sort(key=lambda j: float(j["p95_seconds"] or 0.0), reverse=True)
        workflows.append(
            {
                "name": wf_name,
                "path": wf_path.get(wf_name, ""),
                "runs": len(outcomes),
                "failures": failures,
                "failure_rate_pct": round((failures / len(outcomes)) * 100.0, 1) if outcomes else 0.0,
                "flaky_shas": flaky_wf_shas,
                "p50_seconds": _percentile(durs, 50),
                "p95_seconds": _percentile(durs, 95),
                "weekly_minutes": round(sum(durs) / 60.0, 1),
                "slowest_jobs": slowest_jobs[:5],
            }
        )
    workflows.sort(key=lambda w: float(w["p95_seconds"] or 0.0), reverse=True)

    return {
        "status": "ok",
        "runs_analyzed": len(recent_runs),
        "ci_p50_seconds": _percentile(all_durs, 50),
        "ci_p95_seconds": _percentile(all_durs, 95),
        "ci_weekly_minutes": round(total_run_seconds_7d / 60.0, 1),
        "flaky_jobs_count": len(flaky_jobs),
        "flaky_jobs": flaky_jobs[:15],
        "workflows": workflows[:20],
    }
