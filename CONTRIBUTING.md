# Contributing to Bisect

Thank you for your interest in contributing to Bisect! We welcome bug reports, documentation improvements, and pull requests.

- **Repository:** [github.com/roe-ai/bisect-oss](https://github.com/roe-ai/bisect-oss)
- **Issues & feature requests:** [github.com/roe-ai/bisect-oss/issues](https://github.com/roe-ai/bisect-oss/issues)
- **Security vulnerabilities:** please follow [SECURITY.md](./SECURITY.md) instead of opening a public issue.

## Development Setup

### Prerequisites

- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Node.js 22+ and `npm`
- Docker & Docker Compose (for local PostgreSQL 16)

### Running Locally

1. **Fork and clone the repository, then start PostgreSQL:**
   ```bash
   git clone https://github.com/<your-username>/bisect-oss.git
   cd bisect-oss
   cp .env.example .env
   docker compose up -d postgres
   ```
2. **Install backend dependencies and run migrations:**
   ```bash
   cd api
   uv sync --extra dev
   uv run alembic upgrade head
   ```
3. **Install frontend dependencies:**
   ```bash
   cd web
   npm ci
   ```
4. **Run the API (or all-in-one server) and Web dashboard:**
   ```bash
   # Terminal 1 (API + worker + scheduler in one process)
   cd api && uv run bisect serve-all --host 127.0.0.1 --port 8000

   # Terminal 2 (Next.js dashboard)
   cd web && npm run dev
   ```

## Verification Before Opening a PR

Please run the relevant checks locally before submitting a pull request:

- **Backend (`api/`):**
  ```bash
  cd api
  uv run pytest
  uv run ruff check src/ tests/
  uv run alembic heads   # must report a single head
  ```
- **Frontend (`web/`):**
  ```bash
  cd web
  npx tsc --noEmit
  npm run build
  ```
  UI changes should follow [`web/STYLE_GUIDE.md`](./web/STYLE_GUIDE.md) and reuse the shared primitives in `web/src/components/ui.tsx`.
- **Cloudflare edge layer (`cloud/`):**
  ```bash
  cd cloud
  npm ci
  npm test
  npx tsc --noEmit
  ```

## Pull Request Guidelines

- Branch from `main` using a descriptive name (`feat/...`, `fix/...`, `docs/...`, `chore/...`).
- Keep pull requests focused and include unit tests for new behavior or bug fixes.
- When adding database migrations under `api/alembic/versions/`, chain cleanly off the current single Alembic head and make data backfills idempotent.
- Never commit secrets, `.env` files, private keys, or real API tokens.
- Follow the [Code of Conduct](./CODE_OF_CONDUCT.md) in all interactions.

## Licensing

By contributing to Bisect, you agree that your contributions will be licensed under the [Apache License 2.0](./LICENSE).
