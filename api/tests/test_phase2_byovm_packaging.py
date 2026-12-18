from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import yaml
from typer.testing import CliRunner

from roe_bisect import serve_all
from roe_bisect.cli import app as cli_app
from roe_bisect.config import Settings
from roe_bisect.kb import quality

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. serve-all single-container runtime coordination
# ---------------------------------------------------------------------------


def test_run_serve_all_starts_threads_and_drains_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    worker_started = threading.Event()
    scheduler_started = threading.Event()
    worker_stopped = threading.Event()
    scheduler_stopped = threading.Event()
    captured: dict[str, Any] = {}

    def fake_worker_loop(
        cfg: Settings,
        *,
        max_concurrency: int | None = None,
        stop_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> None:
        assert threading.current_thread() is not threading.main_thread()
        captured["worker_concurrency"] = max_concurrency
        captured["worker_stop_event"] = stop_event
        worker_started.set()
        assert stop_event is not None
        stop_event.wait(timeout=5.0)
        worker_stopped.set()
        events.append("worker_stopped")

    def fake_scheduler_loop(
        cfg: Settings,
        *,
        stop_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> None:
        assert threading.current_thread() is not threading.main_thread()
        captured["scheduler_stop_event"] = stop_event
        scheduler_started.set()
        assert stop_event is not None
        stop_event.wait(timeout=5.0)
        scheduler_stopped.set()
        events.append("scheduler_stopped")

    def fake_uvicorn_server(
        *,
        host: str,
        port: int,
        stop_event: threading.Event,
        stop_grace_seconds: float,
        proxy_headers: bool,
        forwarded_allow_ips: str,
    ) -> None:
        assert threading.current_thread() is threading.main_thread()
        captured["uvicorn"] = {
            "host": host,
            "port": port,
            "stop_grace_seconds": stop_grace_seconds,
            "proxy_headers": proxy_headers,
            "forwarded_allow_ips": forwarded_allow_ips,
        }
        assert worker_started.wait(timeout=3.0)
        assert scheduler_started.wait(timeout=3.0)
        assert not stop_event.is_set()
        events.append("uvicorn_exited")

    monkeypatch.setattr(serve_all, "run_worker_loop", fake_worker_loop)
    monkeypatch.setattr(serve_all, "run_scheduler_loop", fake_scheduler_loop)
    monkeypatch.setattr(serve_all, "_run_uvicorn_server", fake_uvicorn_server)

    serve_all.run_serve_all(
        host="0.0.0.0",
        port=8123,
        worker_concurrency=3,
        enable_scheduler=True,
        settings=Settings(),
        stop_grace_seconds=5.0,
    )

    assert worker_stopped.is_set()
    assert scheduler_stopped.is_set()
    assert captured["worker_concurrency"] == 3
    assert captured["worker_stop_event"] is captured["scheduler_stop_event"]
    assert captured["worker_stop_event"].is_set()
    assert captured["uvicorn"]["host"] == "0.0.0.0"
    assert captured["uvicorn"]["port"] == 8123
    assert "uvicorn_exited" in events


def test_run_serve_all_disables_scheduler_and_drains_on_uvicorn_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker_started = threading.Event()
    worker_stopped = threading.Event()
    scheduler_called = False

    def fake_worker_loop(
        cfg: Settings,
        *,
        max_concurrency: int | None = None,
        stop_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> None:
        worker_started.set()
        assert stop_event is not None
        stop_event.wait(timeout=5.0)
        worker_stopped.set()

    def fake_scheduler_loop(*_args: Any, **_kwargs: Any) -> None:
        nonlocal scheduler_called
        scheduler_called = True

    def failing_uvicorn(**_kwargs: Any) -> None:
        assert worker_started.wait(timeout=3.0)
        raise RuntimeError("bind failed")

    monkeypatch.setattr(serve_all, "run_worker_loop", fake_worker_loop)
    monkeypatch.setattr(serve_all, "run_scheduler_loop", fake_scheduler_loop)
    monkeypatch.setattr(serve_all, "_run_uvicorn_server", failing_uvicorn)

    with pytest.raises(RuntimeError, match="bind failed"):
        serve_all.run_serve_all(
            host="127.0.0.1",
            port=8000,
            worker_concurrency=2,
            enable_scheduler=False,
            settings=Settings(),
            stop_grace_seconds=5.0,
        )

    assert not scheduler_called
    assert worker_stopped.is_set()


def test_coordinated_uvicorn_server_sets_stop_event_on_signal() -> None:
    stop_event = threading.Event()
    cfg = uvicorn.Config("roe_bisect.server.app:app", host="127.0.0.1", port=8000)
    server = serve_all._CoordinatedUvicornServer(cfg, stop_event)

    assert not stop_event.is_set()
    assert not server.should_exit
    server.handle_exit(signal.SIGTERM, None)
    assert stop_event.is_set()
    assert server.should_exit


def test_run_serve_all_rejects_non_positive_concurrency() -> None:
    with pytest.raises(ValueError, match="worker_concurrency must be >= 1"):
        serve_all.run_serve_all(
            host="127.0.0.1",
            port=8000,
            worker_concurrency=0,
            enable_scheduler=False,
            settings=Settings(),
        )


def test_cli_serve_all_command_forwards_options(monkeypatch: pytest.MonkeyPatch) -> None:
    import roe_bisect.cli as cli_mod

    recorded: dict[str, Any] = {}

    def fake_run_serve_all(**kwargs: Any) -> None:
        recorded.update(kwargs)

    monkeypatch.setattr(cli_mod, "run_serve_all", fake_run_serve_all)
    runner = CliRunner()
    result = runner.invoke(
        cli_app,
        [
            "serve-all",
            "--host",
            "0.0.0.0",
            "--port",
            "8080",
            "--worker-concurrency",
            "6",
            "--no-scheduler",
            "--stop-grace-seconds",
            "12",
        ],
    )
    assert result.exit_code == 0, result.output
    assert recorded["host"] == "0.0.0.0"
    assert recorded["port"] == 8080
    assert recorded["worker_concurrency"] == 6
    assert recorded["enable_scheduler"] is False
    assert recorded["stop_grace_seconds"] == 12.0


# ---------------------------------------------------------------------------
# 2. Mermaid HTTP validation delegation & fallback
# ---------------------------------------------------------------------------


def test_mermaid_http_delegation_when_local_node_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")

    captured_call: dict[str, Any] = {}

    class FakeResponse:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {
                "results": [
                    {"ok": True},
                    {"ok": False, "error": "Parse error on line 2"},
                ]
            }

    def fake_post(url: str, *, json: dict[str, Any], timeout: float, follow_redirects: bool) -> FakeResponse:
        captured_call["url"] = url
        captured_call["json"] = json
        captured_call["timeout"] = timeout
        captured_call["follow_redirects"] = follow_redirects
        return FakeResponse()

    monkeypatch.setattr(quality.httpx, "post", fake_post)

    diagrams = ["flowchart LR\n  A --> B", "flowchart LR\n  A --> [broken"]
    results, parser = quality.validate_mermaid_code_batch(diagrams)

    assert parser == "mermaid-http"
    assert results == [(True, None), (False, "Parse error on line 2")]
    assert captured_call["url"] == "http://web:3000/internal/validate-mermaid"
    assert captured_call["json"] == {"diagrams": diagrams}
    assert captured_call["timeout"] == 5.0
    assert captured_call["follow_redirects"] is False


def test_mermaid_http_delegation_falls_back_to_static_when_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(quality.httpx, "post", boom)

    results, parser = quality.validate_mermaid_code_batch(
        ["flowchart LR\n  A --> B", "notADiagramType\n  A --> B"]
    )
    assert parser == "static"
    assert results[0] == (True, None)
    assert results[1][0] is False
    assert results[1][1] is not None


def test_mermaid_http_delegation_falls_back_on_bad_status_or_malformed_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")

    class BadStatusResponse:
        status_code = 503

        def json(self) -> dict[str, Any]:
            return {}

    monkeypatch.setattr(quality.httpx, "post", lambda *_a, **_kw: BadStatusResponse())
    results, parser = quality.validate_mermaid_code_batch(["flowchart LR\n  A --> B"])
    assert parser == "static"
    assert results == [(True, None)]

    class ShortResultsResponse:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {"results": []}

    monkeypatch.setattr(quality.httpx, "post", lambda *_a, **_kw: ShortResultsResponse())
    results2, parser2 = quality.validate_mermaid_code_batch(["flowchart LR\n  A --> B"])
    assert parser2 == "static"
    assert results2 == [(True, None)]


def test_mermaid_local_node_takes_precedence_over_http(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/node" if name == "node" else None)
    monkeypatch.setattr(quality, "_resolve_mermaid_node_modules", lambda: tmp_path)

    http_called = False

    def fail_if_http_called(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal http_called
        http_called = True
        raise AssertionError("HTTP validator should not be called when local Node is available")

    monkeypatch.setattr(quality.httpx, "post", fail_if_http_called)

    class FakeProc:
        returncode = 0
        stdout = '{"results": [{"index": 0, "ok": true}]}'
        stderr = ""

    monkeypatch.setattr(quality.subprocess, "run", lambda *_a, **_kw: FakeProc())

    results, parser = quality.validate_mermaid_code_batch(["flowchart LR\n  A --> B"])
    assert parser == "mermaid-node"
    assert results == [(True, None)]
    assert not http_called


def test_mermaid_http_skipped_when_use_node_parser_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")

    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("HTTP validator must not run when use_node_parser=False")

    monkeypatch.setattr(quality.httpx, "post", fail_if_called)

    results, parser = quality.validate_mermaid_code_batch(
        ["flowchart LR\n  A --> B"], use_node_parser=False
    )
    assert parser == "static"
    assert results == [(True, None)]


# ---------------------------------------------------------------------------
# 3. BYOVM Compose, Caddyfile, Dockerfiles, GHCR Workflow, Scripts & OSS Docs
# ---------------------------------------------------------------------------


def test_byovm_docker_compose_valid_and_4_services() -> None:
    compose_path = REPO_ROOT / "docker-compose.byovm.yml"
    assert compose_path.is_file()
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    services = data["services"]
    assert set(services.keys()) == {"postgres", "api", "web", "caddy"}

    pg = services["postgres"]
    assert pg["image"] == "postgres:16-alpine"
    assert "shared_buffers=128MB" in pg["command"]
    assert "max_connections=100" in pg["command"]
    assert "healthcheck" in pg

    api = services["api"]
    assert api["build"]["target"] == "oss"
    assert str(api["build"]["args"]["INCLUDE_NODE_MERMAID"]).lower() == "false"
    api_cmd = " ".join(api["command"]) if isinstance(api["command"], list) else str(api["command"])
    assert "alembic upgrade head" in api_cmd
    assert "bisect serve-all" in api_cmd
    assert str(api["environment"]["BISECT_ENABLE_AGY"]).lower() == "false"
    assert "http://web:3000/internal/validate-mermaid" in str(
        api["environment"]["BISECT_MERMAID_VALIDATOR_URL"]
    )

    web = services["web"]
    assert "ghcr.io/roe-ai/bisect-oss-web:latest" in str(web["image"])
    assert web["environment"]["BISECT_API_INTERNAL_URL"] == "http://api:8000"

    caddy = services["caddy"]
    assert caddy["image"] == "caddy:2-alpine"
    assert any("Caddyfile.byovm:/etc/caddy/Caddyfile:ro" in str(v) for v in caddy["volumes"])


def test_byovm_caddyfile_routing_and_hygiene() -> None:
    caddy_path = REPO_ROOT / "deploy" / "Caddyfile.byovm"
    assert caddy_path.is_file()
    text = caddy_path.read_text(encoding="utf-8")
    assert "{$BISECT_DOMAIN}" in text
    assert "/webhooks/*" in text
    assert "/api/*" in text
    assert "/healthz" in text
    assert "handle /api/mcp*" in text
    # `/mcp` is a Next.js dashboard route and must NEVER be proxied to api:8000.
    assert "handle /mcp*" not in text
    assert " /mcp*" not in text
    assert "api:8000" in text
    assert "web:3000" in text
    assert "/internal/*" in text
    assert "example.com" not in text.lower()

    readme_oss = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "/api/mcp*" in readme_oss
    assert " /mcp*" not in readme_oss


def test_dockerfiles_next_config_and_dockerignores() -> None:
    api_df = (REPO_ROOT / "api" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG INCLUDE_NODE_MERMAID=true" in api_df
    assert "AS oss" in api_df
    assert "USER bisect" in api_df
    assert "AS prod" in api_df
    # Ensure default final stage remains `prod` so docker-compose.prod.yml stays unaffected.
    assert api_df.rfind("AS prod") > api_df.rfind("AS oss")

    web_df = (REPO_ROOT / "web" / "Dockerfile").read_text(encoding="utf-8")
    assert "AS deps" in web_df
    assert "AS builder" in web_df
    assert "AS runner" in web_df
    assert ".next/standalone" in web_df
    assert ".next/static" in web_df
    assert "USER nextjs" in web_df
    assert "HOSTNAME=0.0.0.0" in web_df
    assert 'CMD ["node", "server.js"]' in web_df

    next_cfg = (REPO_ROOT / "web" / "next.config.ts").read_text(encoding="utf-8")
    assert 'output: "standalone"' in next_cfg

    for rel, required in (
        (".dockerignore", (".env", "*.pem", "node_modules")),
        ("api/.dockerignore", (".venv", "__pycache__", ".pytest_cache", ".data", "tests", "*.pem")),
        ("web/.dockerignore", ("node_modules", ".next", "tsconfig.tsbuildinfo")),
    ):
        p = REPO_ROOT / rel
        assert p.is_file(), f"Missing {rel}"
        content = p.read_text(encoding="utf-8")
        for token in required:
            assert token in content, f"{rel} missing {token}"


def test_release_images_workflow_valid_yaml() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "release-images.yml"
    assert wf_path.is_file()
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    # PyYAML parses unquoted `on:` as boolean True in YAML 1.1.
    triggers = data.get("on") or data.get(True)
    assert "v*" in triggers["push"]["tags"]
    assert "workflow_dispatch" in triggers

    jobs = data["jobs"]
    assert "build-api" in jobs
    assert "build-web" in jobs

    api_build = next(
        s for s in jobs["build-api"]["steps"] if str(s.get("uses", "")).startswith("docker/build-push-action")
    )
    assert api_build["with"]["target"] == "oss"
    assert "linux/amd64,linux/arm64" in api_build["with"]["platforms"]
    assert "INCLUDE_NODE_MERMAID=false" in api_build["with"]["build-args"]

    web_build = next(
        s for s in jobs["build-web"]["steps"] if str(s.get("uses", "")).startswith("docker/build-push-action")
    )
    assert "linux/amd64,linux/arm64" in web_build["with"]["platforms"]

    # Image names derive from the repository name so the public OSS mirror publishes
    # `ghcr.io/<owner>/bisect-oss-{api,web}` without overwriting private `bisect-{api,web}` images.
    meta_steps = {
        job: next(s for s in jobs[job]["steps"] if str(s.get("uses", "")).startswith("docker/metadata-action"))
        for job in ("build-api", "build-web")
    }
    assert meta_steps["build-api"]["with"]["images"].endswith("${{ github.repository }}-api")
    assert meta_steps["build-web"]["with"]["images"].endswith("${{ github.repository }}-web")


def test_shell_scripts_executable_and_valid_bash_syntax() -> None:
    for rel in ("install.sh", "cloud/deploy-selfhost.sh"):
        script = REPO_ROOT / rel
        assert script.is_file(), f"Missing {rel}"
        assert os.access(script, os.X_OK), f"{rel} must be executable"
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"bash -n failed for {rel}: {proc.stderr}"


def test_one_click_platform_templates_and_sync_workflow_valid() -> None:
    import json

    do_path = REPO_ROOT / ".do" / "deploy.template.yaml"
    assert do_path.is_file()
    do_data = yaml.safe_load(do_path.read_text(encoding="utf-8"))
    spec = do_data["spec"]
    service_names = {s["name"] for s in spec["services"]}
    assert service_names == {"api", "web"}
    assert any(db["engine"] == "PG" for db in spec["databases"])
    api_envs = {e["key"]: e.get("value") for e in spec["services"][0]["envs"]}
    assert str(api_envs["BISECT_BILLING_ENABLED"]).lower() == "false"
    assert str(api_envs["BISECT_ENABLE_AGY"]).lower() == "false"
    # Secret fields must never carry hardcoded non-empty placeholder values (CWE-798).
    for secret_key in ("BISECT_SESSION_SECRET", "BISECT_ENCRYPTION_KEYS", "BISECT_SETUP_TOKEN"):
        assert not (api_envs.get(secret_key) or "").strip(), f"{secret_key} must not ship a hardcoded value"

    rail_path = REPO_ROOT / "railway.json"
    assert rail_path.is_file()
    rail_data = json.loads(rail_path.read_text(encoding="utf-8"))
    assert rail_data["deploy"]["healthcheckPath"] == "/healthz"



def test_oss_community_files_and_license() -> None:
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    assert "http://www.apache.org/licenses/" in license_text

    for rel in ("LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "README.md"):
        p = REPO_ROOT / rel
        assert p.is_file(), f"Missing {rel}"
        text = p.read_text(encoding="utf-8")
        assert len(text.strip()) > 100
        # The free hosted cloud (`bisect.example.com`) is the only internal host allowed in public docs.
        public_text = re.sub(
            r"(?<![A-Za-z0-9.@/-])(?:https://)?bisect\.roe-ai\.com(?![A-Za-z0-9.-])",
            "",
            text,
            flags=re.IGNORECASE,
        )
        # Literals are split so the export scrubber cannot rewrite these guards.
        internal_domain = "roe-ai" + ".com"
        internal_handle = "jordan" + "roe"
        assert internal_domain not in public_text.lower(), f"{rel} leaked {internal_domain}"
        assert internal_handle not in text.lower(), f"{rel} leaked {internal_handle}"

    readme_oss = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "install.sh" in readme_oss
    assert "/setup" in readme_oss
    assert "$0/mo" in readme_oss
    assert "$5/seat" not in readme_oss
    assert "deploy-selfhost.sh" in readme_oss
    assert ".do/deploy.template.yaml" in readme_oss
    assert "railway.json" in readme_oss


