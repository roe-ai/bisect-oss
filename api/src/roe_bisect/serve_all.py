"""All-in-one single-container runtime (`bisect serve-all`) coordinating API, worker, and scheduler."""
from __future__ import annotations

import logging
import threading
import time
from types import FrameType

import uvicorn

from roe_bisect.config import Settings, get_settings
from roe_bisect.scheduler import run_scheduler_loop
from roe_bisect.worker import run_worker_loop

logger = logging.getLogger(__name__)


class _CoordinatedUvicornServer(uvicorn.Server):
    """Uvicorn server subclass that signals background threads as soon as SIGTERM/SIGINT arrives."""

    def __init__(self, config: uvicorn.Config, stop_event: threading.Event) -> None:
        super().__init__(config)
        self._stop_event = stop_event

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        if not self._stop_event.is_set():
            logger.info("serve-all received signal %d; signaling worker/scheduler to drain.", sig)
            self._stop_event.set()
        super().handle_exit(sig, frame)


def _run_uvicorn_server(
    *,
    host: str,
    port: int,
    stop_event: threading.Event,
    stop_grace_seconds: float,
    proxy_headers: bool,
    forwarded_allow_ips: str,
) -> None:
    config = uvicorn.Config(
        "roe_bisect.server.app:app",
        host=host,
        port=port,
        proxy_headers=proxy_headers,
        forwarded_allow_ips=forwarded_allow_ips,
        timeout_graceful_shutdown=max(1, int(min(stop_grace_seconds, 20.0))),
    )
    server = _CoordinatedUvicornServer(config, stop_event)
    server.run()


def run_serve_all(
    host: str | None = None,
    port: int | None = None,
    worker_concurrency: int | None = None,
    enable_scheduler: bool = True,
    *,
    settings: Settings | None = None,
    stop_grace_seconds: float = 30.0,
    enable_worker: bool = True,
    proxy_headers: bool = False,
    forwarded_allow_ips: str = "127.0.0.1,::1",
) -> None:
    """Run FastAPI on the main thread alongside background worker and scheduler threads.

    Uvicorn owns SIGTERM/SIGINT on the main thread. When a shutdown signal arrives (or Uvicorn
    exits for any reason), `stop_event` is set immediately and all background threads are given
    up to `stop_grace_seconds` total to drain cleanly.
    """
    cfg = settings if settings is not None else get_settings()
    bind_host = host or cfg.api_host
    bind_port = int(port if port is not None else cfg.api_port)
    effective_concurrency = (
        int(worker_concurrency) if worker_concurrency is not None else cfg.worker_concurrency
    )
    if effective_concurrency < 1:
        raise ValueError("worker_concurrency must be >= 1")
    grace_seconds = max(0.0, float(stop_grace_seconds))

    stop_event = threading.Event()
    threads: list[threading.Thread] = []

    def _worker_target() -> None:
        try:
            run_worker_loop(
                cfg,
                max_concurrency=effective_concurrency,
                stop_event=stop_event,
            )
        except Exception:
            logger.exception("serve-all background worker thread exited with an unhandled error.")

    def _scheduler_target() -> None:
        try:
            run_scheduler_loop(
                cfg,
                stop_event=stop_event,
            )
        except Exception:
            logger.exception("serve-all background scheduler thread exited with an unhandled error.")

    if enable_worker:
        worker_thread = threading.Thread(
            target=_worker_target,
            name="bisect-serve-all-worker",
            daemon=True,
        )
        worker_thread.start()
        threads.append(worker_thread)

    if enable_scheduler:
        scheduler_thread = threading.Thread(
            target=_scheduler_target,
            name="bisect-serve-all-scheduler",
            daemon=True,
        )
        scheduler_thread.start()
        threads.append(scheduler_thread)

    logger.info(
        "Starting bisect serve-all (host=%s, port=%d, worker=%s[concurrency=%d], scheduler=%s)",
        bind_host,
        bind_port,
        enable_worker,
        effective_concurrency,
        enable_scheduler,
    )

    try:
        _run_uvicorn_server(
            host=bind_host,
            port=bind_port,
            stop_event=stop_event,
            stop_grace_seconds=grace_seconds,
            proxy_headers=proxy_headers,
            forwarded_allow_ips=forwarded_allow_ips,
        )
    finally:
        stop_event.set()
        deadline = time.monotonic() + grace_seconds
        for thread in threads:
            remaining = max(0.0, deadline - time.monotonic())
            thread.join(timeout=remaining)
            if thread.is_alive():
                logger.warning(
                    "Background thread %s did not exit within %.1fs grace period.",
                    thread.name,
                    grace_seconds,
                )
