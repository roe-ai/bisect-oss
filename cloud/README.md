# `bisect-cloud` — 100% Cloudflare Edge & Orchestration Layer

Thin TypeScript Cloudflare Workers + D1 + Durable Objects + Containers + Queues + Sandbox (+ optional R2) layer that hosts the unmodified Python `bisect-api` (`../api/Dockerfile`) and standalone Next.js `web` (`../web/Dockerfile`) containers with **zero external VM, zero Vercel, and zero external database required** — **100% free & BYOK** by default.

## Quick Self-Host on Your Own Cloudflare Account

```bash
./deploy-selfhost.sh
```

`deploy-selfhost.sh` uses [`wrangler.selfhost.jsonc`](./wrangler.selfhost.jsonc) (`BISECT_DEPLOYMENT_MODE=self_hosted`, `BISECT_BILLING_ENABLED=false`, `BISECT_ENABLE_AGY=false`), automatically creates a D1 database + applies all `migrations/`, creates Queues, generates & uploads cryptographic secrets (`BISECT_INTERNAL_DISPATCH_SECRET`, `BISECT_SESSION_SECRET`, `BISECT_ENCRYPTION_KEYS`, `BISECT_SETUP_TOKEN`), deploys the Worker + Containers, and prints your `https://<worker>.workers.dev/setup` URL to finish GitHub App creation & BYOK API key setup in 1 click.

## Architecture

- **Edge Router (`src/index.ts`)**:
  - Exports `ContainerProxy` (`@cloudflare/containers`), `BisectApiContainer`, `BisectWebContainer`, `OrgCoordinator`, and `Sandbox`.
  - `POST /webhooks/github`: constant-time WebCrypto HMAC-SHA256 verification in `<2ms` -> enqueues onto `JOB_QUEUE` (`bisect-jobs`) -> returns `202 Accepted` immediately. In self-hosted `/setup` Manifest mode (when `GITHUB_WEBHOOK_SECRET` is stored encrypted in D1 rather than a Worker secret), forwards directly to `BisectApiContainer` for DB-secret HMAC verification and dispatches returned jobs onto `JOB_QUEUE`.
  - `GET /api/pulls/stream` & `GET /api/events/ws`: verifies caller auth & workspace membership via `/api/auth/me`, then upgrades/streams directly from `OrgCoordinator` (`org:<orgId>`) with **0 DB QPS while idle**.
  - `POST /internal/d1/{query,batch}`, `POST /internal/events/publish`, `POST /internal/sandbox/verify`, `GET|POST /internal/org/:orgId/{schedule,quota}`: strictly authenticated by constant-time `X-Bisect-Internal-Secret`.
  - `/api/*`, `/webhooks/incidents/*`, `/webhooks/slack/*`, `/webhooks/stripe`: streamed to `BisectApiContainer`.
  - All other routes: routed by default to `BisectWebContainer` (`web-primary`), or proxied to `WEB_ORIGIN` when explicitly configured.
- **D1 HTTP Bridge (`src/d1-bridge.ts`)**:
  - Executes parameterized SQLite queries (`POST /query`) and atomic multi-statement batches (`POST /batch`) directly against `env.DB` (Cloudflare D1).
- **In-Process Outbound Interception (`src/container.ts`)**:
  - `BisectApiContainer.outboundByHost` intercepts virtual hostnames directly inside the Worker isolate with zero public internet hop and zero Cloudflare API tokens in the container:
    - `d1.bisect.internal` -> `env.DB` via `handleD1BridgeRequest`
    - `coordinator.bisect.internal` -> `env.ORG_COORDINATOR`
    - `sandbox.bisect.internal` -> `@cloudflare/sandbox` verification runner
    - `web.bisect.internal` -> `env.BISECT_WEB_CONTAINER` (`/internal/validate-mermaid`)
- **`BisectApiContainer` (`src/container.ts`)**: `@cloudflare/containers` `Container` running `bisect-api` on `standard-2` (`1 vCPU / 6 GiB RAM`), `defaultPort = 8000`, `sleepAfter = "5m"`, `BISECT_ENABLE_AGY = "false"`, `BISECT_BILLING_ENABLED = "false"`, defaulting `DATABASE_URL` to `d1+http://d1.bisect.internal/query`.
- **`BisectWebContainer` (`src/container.ts`)**: `@cloudflare/containers` `Container` running standalone Next.js (`../web/Dockerfile`) on `basic` (`1/4 vCPU / 1 GiB RAM`), `defaultPort = 3000`, `sleepAfter = "5m"`, `enableInternet = false`, `pingEndpoint = "localhost/login"`.
- **`OrgCoordinator` (`src/org-coordinator.ts`)**: SQLite-backed Durable Object per workspace managing hibernatable WebSocket/SSE fan-out, fair-use daily PR guardrails, in-flight concurrency guard, and staggered maintenance Alarms (`orgId % 45` jitter).

## Commands

```bash
npm install
npm run typecheck
npm test
npm run deploy:dry-run
npm run deploy
```
