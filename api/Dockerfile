# syntax=docker/dockerfile:1.7

# Set INCLUDE_NODE_MERMAID=false for lean OSS/BYOVM/GHCR builds (~220 MB smaller; delegates
# Mermaid syntax parsing to `web`'s /internal/validate-mermaid with Python static fallback).
# Kept `true` by default so existing production deployments (`docker-compose.prod.yml`)
# remain 100% unchanged.
ARG INCLUDE_NODE_MERMAID=true

FROM python:3.12-slim-bookworm AS base-deps

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ripgrep ca-certificates curl libstdc++6 libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Install Semgrep CLI in an isolated tool environment so its pinned Python dependencies
# do not conflict with or pollute the API runtime environment.
ENV UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin
RUN uv tool install --python python3 'semgrep>=1.100.0' && semgrep --version

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-install-project --no-dev


# Lean branch: omits Node.js & local mermaid (~220 MB savings).
FROM base-deps AS runtime-false

# Full branch: bundles Node 22 + pinned Mermaid runtime matching web/package.json.
FROM base-deps AS runtime-true
COPY --from=node:22-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=node:22-bookworm-slim /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version \
    && mkdir -p /opt/mermaid-validator \
    && npm install --prefix /opt/mermaid-validator --no-audit --no-fund --no-save mermaid@13.0.0 \
    && rm -rf /root/.npm
ENV BISECT_MERMAID_DIR=/opt/mermaid-validator

FROM runtime-${INCLUDE_NODE_MERMAID} AS app-base

COPY alembic.ini ./
COPY alembic ./alembic
COPY src ./src
RUN uv sync --frozen --no-dev

# Lean non-root OSS / BYOVM / GHCR target:
#   docker build --target oss --build-arg INCLUDE_NODE_MERMAID=false ./api
FROM app-base AS oss

RUN groupadd --system --gid 10001 bisect \
    && useradd --system --uid 10001 --gid bisect --create-home --home-dir /home/bisect --shell /usr/sbin/nologin bisect \
    && mkdir -p /data/bisect /data/kb /home/bisect \
    && chown -R bisect:bisect /data /home/bisect

ENV HOME=/home/bisect \
    BISECT_ENABLE_AGY=false
USER bisect

EXPOSE 8000
CMD ["bisect", "serve-all", "--host", "0.0.0.0", "--port", "8000"]

# Default final stage (used when no --target is given, e.g. `docker-compose.prod.yml`):
# preserves existing production volume permissions.
FROM app-base AS prod

EXPOSE 8000
CMD ["uvicorn", "roe_bisect.server.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
