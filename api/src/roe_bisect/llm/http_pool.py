"""Shared HTTP/2 async connection pools and persistent sync-to-async loop runner."""
from __future__ import annotations

import asyncio
import atexit
import contextvars
import importlib.util
import threading
from collections.abc import Coroutine
from typing import Any
from weakref import WeakKeyDictionary

import httpx

try:
    import httpx2  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback for older anthropic/openai SDKs
    httpx2 = None

_HTTP2_AVAILABLE = importlib.util.find_spec("h2") is not None
_DEFAULT_MAX_CONNECTIONS = 256
_DEFAULT_MAX_KEEPALIVE = 64
_DEFAULT_TIMEOUT_S = 180.0

_pool_lock = threading.Lock()
_httpx_pools: WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = WeakKeyDictionary()
_httpx2_pools: WeakKeyDictionary[asyncio.AbstractEventLoop, Any] = WeakKeyDictionary()

_sync_loop_lock = threading.Lock()
_sync_loop: asyncio.AbstractEventLoop | None = None
_sync_thread: threading.Thread | None = None


def get_shared_httpx_client() -> httpx.AsyncClient:
    """Return the shared HTTP/2 `httpx.AsyncClient` bound to the running event loop."""
    loop = asyncio.get_running_loop()
    with _pool_lock:
        client = _httpx_pools.get(loop)
        if client is None or client.is_closed:
            client = httpx.AsyncClient(
                http2=_HTTP2_AVAILABLE,
                limits=httpx.Limits(
                    max_connections=_DEFAULT_MAX_CONNECTIONS,
                    max_keepalive_connections=_DEFAULT_MAX_KEEPALIVE,
                ),
                timeout=httpx.Timeout(_DEFAULT_TIMEOUT_S, connect=30.0),
            )
            _httpx_pools[loop] = client
        return client


def get_shared_httpx2_client() -> Any:
    """Return the shared HTTP/2 `httpx2.AsyncClient` (or `httpx.AsyncClient` if httpx2 absent)."""
    if httpx2 is None:
        return get_shared_httpx_client()
    loop = asyncio.get_running_loop()
    with _pool_lock:
        client = _httpx2_pools.get(loop)
        if client is None or client.is_closed:
            client = httpx2.AsyncClient(
                http2=_HTTP2_AVAILABLE,
                limits=httpx2.Limits(
                    max_connections=_DEFAULT_MAX_CONNECTIONS,
                    max_keepalive_connections=_DEFAULT_MAX_KEEPALIVE,
                ),
                timeout=httpx2.Timeout(_DEFAULT_TIMEOUT_S, connect=30.0),
            )
            _httpx2_pools[loop] = client
        return client


def get_shared_sdk_http_client(sdk_module: Any) -> Any:
    """Return the HTTP/2 async client matching whether `sdk_module` uses `httpx2` or `httpx`."""
    base_client = getattr(sdk_module, "_base_client", None)
    if base_client is not None and hasattr(base_client, "httpx2"):
        return get_shared_httpx2_client()
    return get_shared_httpx_client()


def _ensure_sync_loop() -> asyncio.AbstractEventLoop:
    global _sync_loop, _sync_thread
    with _sync_loop_lock:
        if _sync_loop is not None and not _sync_loop.is_closed() and _sync_thread is not None and _sync_thread.is_alive():
            return _sync_loop

        ready = threading.Event()
        holder: dict[str, asyncio.AbstractEventLoop] = {}

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            holder["loop"] = loop
            ready.set()
            try:
                loop.run_forever()
            finally:
                try:
                    pending = asyncio.all_tasks(loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                finally:
                    loop.close()

        thread = threading.Thread(target=_runner, name="bisect-llm-async-loop", daemon=True)
        thread.start()
        ready.wait()
        _sync_loop = holder["loop"]
        _sync_thread = thread
        return _sync_loop


def run_coro_sync[T](coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine synchronously on a shared persistent event loop.

    Using a persistent daemon event loop ensures sync callers reuse the exact same
    HTTP/2 connection pools and cached SDK clients across calls without hitting
    `asyncio.run()` event-loop-closed errors or nested-loop conflicts, while
    propagating `contextvars` (such as `metering_session_scope`).
    """
    loop = _ensure_sync_loop()
    ctx = contextvars.copy_context()

    if threading.current_thread() is _sync_thread:
        # Guard against deadlocking if a callback running on the sync loop invokes a sync wrapper.
        result_box: dict[str, Any] = {}
        err_box: dict[str, BaseException] = {}

        def _reentrant_worker() -> None:
            try:
                result_box["value"] = ctx.run(asyncio.run, coro)
            except BaseException as exc:
                err_box["exc"] = exc

        helper = threading.Thread(target=_reentrant_worker, daemon=True)
        helper.start()
        helper.join()
        if "exc" in err_box:
            raise err_box["exc"]
        return result_box["value"]

    async def _run_in_ctx() -> T:
        task = asyncio.create_task(coro, context=ctx)
        return await task

    future = asyncio.run_coroutine_threadsafe(_run_in_ctx(), loop)
    return future.result()


def _shutdown_sync_loop() -> None:
    global _sync_loop, _sync_thread
    with _sync_loop_lock:
        loop = _sync_loop
        thread = _sync_thread
        _sync_loop = None
        _sync_thread = None
    if loop is None or loop.is_closed():
        return

    async def _close_pools() -> None:
        with _pool_lock:
            c1 = _httpx_pools.pop(loop, None)
            c2 = _httpx2_pools.pop(loop, None)
        if c1 is not None and not c1.is_closed:
            await c1.aclose()
        if c2 is not None and not c2.is_closed:
            await c2.aclose()

    try:
        fut = asyncio.run_coroutine_threadsafe(_close_pools(), loop)
        fut.result(timeout=3.0)
    except Exception:
        pass
    try:
        loop.call_soon_threadsafe(loop.stop)
    except Exception:
        pass
    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)


atexit.register(_shutdown_sync_loop)
