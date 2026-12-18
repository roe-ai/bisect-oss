"""Factory resolving the configured reviewer execution backend (`agy` or multi-provider API)."""
from __future__ import annotations

from roe_bisect.config import BackendKind, LlmProviderKind, Settings
from roe_bisect.reviewer.agent import NeonReviewer

try:
    from roe_bisect.reviewer.agy_cli import AgyCliReviewer
except ImportError:

    class AgyCliReviewer:  # type: ignore[no-redef]
        def __init__(self, settings: Settings) -> None:
            raise RuntimeError(
                "CLI backend ('agy') is not available in this open-source distribution."
            )

_API_BACKENDS = frozenset({"gemini-api", "gemini", "anthropic", "openai", "api"})


def create_reviewer(
    settings: Settings,
    *,
    backend: BackendKind | LlmProviderKind | str | None = None,
) -> AgyCliReviewer | NeonReviewer:
    chosen = (backend or settings.backend or "gemini-api").strip().lower()
    if chosen == "agy":
        if settings.agy_runtime_enabled or (backend == "agy" and settings.deployment_mode != "saas"):
            return AgyCliReviewer(settings)
        return NeonReviewer(settings)
    if chosen in _API_BACKENDS:
        return NeonReviewer(settings)
    raise ValueError(f"Unsupported review backend: {chosen!r}")
