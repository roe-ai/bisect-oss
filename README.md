# Bisect

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Website](https://img.shields.io/badge/Website-bisect.cloud-black)](https://bisect.cloud)

**Open-source AI code reviewer, codebase Knowledge Base, Security & CI/CD auditor, and MCP pre-review server. Bring Your Own Key (BYOK), with zero token markup.**

Bisect runs multi-turn, tool-augmented pull request reviews with **Google Gemini**, **Anthropic Claude**, or **OpenAI**. The reviews draw on a codebase Knowledge Base, deterministic Semgrep SAST pre-checks, a 5/5 GitHub Check Run gate, and an IDE MCP server for pre-push reviews. It works for **personal GitHub accounts** and **multi-engineer GitHub Organizations**.

- **Source:** [github.com/roe-ai/bisect-oss](https://github.com/roe-ai/bisect-oss)
- **Website:** [https://bisect.cloud](https://bisect.cloud)
- **Hosted Cloud:** Invite-only — see [bisect.cloud](https://bisect.cloud) for access details

---

## Choose How to Run Bisect

Both paths run the same open-source engine. Either way you bring your own LLM API key, and you pay your provider directly at their list price.

| Option | Best For | Infra Cost | Setup Time |
| --- | --- | --- | --- |
| **Docker VM** (`install.sh`) | Any Linux VM (DigitalOcean Droplet, Hetzner, AWS EC2, home server) | ~$5–$12/mo VM | ~5 minutes |
| **Cloudflare Workers + Containers** (`cloud/deploy-selfhost.sh`) | Serverless scale-to-zero on your own Cloudflare account (D1 + Queues + Containers, no external DB) | Workers Paid plan + usage | ~5 minutes |
| **DigitalOcean App Platform** (`.do/deploy.template.yaml`) | Managed PaaS with Managed Postgres + automatic HTTPS, no SSH | ~$12–$25/mo | 1 click |
| **Railway** (`railway.json`) | Managed containers + Postgres with instant HTTPS | ~$5–$10/mo | ~3 minutes |
| **[Hosted Cloud (invite-only)](https://bisect.cloud)** | Managed hosting (BYOK, currently invite-only) | $20/mo + BYOK | On invite |

---

## Option 1: Hosted Cloud (Invite-Only · BYOK)

Public self-serve sign-ups for hosted Bisect Cloud are currently paused. If you don't want to run your own servers, databases, TLS, or upgrades, visit [bisect.cloud](https://bisect.cloud) to request invite-only hosted access — or self-host the full Apache 2.0 edition today using any option below.

Once invited, setup takes ~2 minutes:

1. **Sign in with GitHub.** Works for solo developers (personal repos) and teams (GitHub Organizations).
2. **Install the Bisect GitHub App** on your personal account or organization, for all repositories or selected ones. By default it gets read-only source permissions (`Contents: Read`).
3. **Add your API key (BYOK).** Connect **OpenAI**, **Anthropic Claude**, or **Google Gemini**, optionally set a monthly USD spend cap, then enable repositories.

There are no seat fees, no per-review fees, and no markup on LLM tokens. Your API key is encrypted at rest and only used to review your repositories.

---

## Option 2: Self-Host on a Docker VM (`install.sh`)

You can run Bisect on any Linux VM with Docker. 2 vCPU and 2–4 GB RAM is plenty (about $5–$12/month on DigitalOcean, Hetzner, or AWS `t4g`).

### Prerequisites

1. A Linux VM with ports **80** and **443** open, and Docker + Docker Compose v2 installed.
2. A DNS **`A` record** pointing your domain (e.g. `bisect.example.com`) at the VM's public IPv4 address.
3. An API key from **OpenAI**, **Anthropic Claude**, or **Google Gemini**.

### 1. Run the installer

```bash
git clone https://github.com/roe-ai/bisect-oss.git
cd bisect-oss
./install.sh
```

Or, without cloning:

```bash
curl -fsSL https://raw.githubusercontent.com/roe-ai/bisect-oss/main/install.sh | bash
```

The installer:
- checks Docker and prompts for `BISECT_DOMAIN`
- generates strong secrets (`POSTGRES_PASSWORD`, `BISECT_SESSION_SECRET`, `BISECT_ENCRYPTION_KEYS`, and a one-time `BISECT_SETUP_TOKEN`) into a `chmod 600` `.env`
- starts the 4-container stack (`postgres`, `api`, `web`, `caddy`), with automatic Let's Encrypt HTTPS via Caddy

It pulls the prebuilt multi-arch images (`ghcr.io/roe-ai/bisect-oss-api` and `ghcr.io/roe-ai/bisect-oss-web`). If those can't be pulled and you're running from a clone, it builds them locally from source.

### 2. Finish setup in the browser (`/setup`)

Open `https://<your-domain>/setup` and paste the one-time setup token that `install.sh` printed:

1. **Connect GitHub (1-click App Manifest).** Choose your Organization or personal account and a **Permission Level**: *Read-Only Reviews*, *Reviews + Auto-PRs*, or *Full Governance with 5/5 Branch Rulesets*. GitHub creates the App automatically, and the credentials are stored encrypted in Postgres, so there are no `.pem` files to upload.
2. **Connect an LLM API key (BYOK).** Pick **OpenAI**, **Anthropic Claude**, or **Google Gemini**, then paste your key (encrypted at rest with per-workspace HKDF + MultiFernet keys). Test it, and choose your review/fast models and a monthly USD spend cap.
3. **Enable repositories.** For each repository, toggle **PR Reviews**, **Knowledge Base**, **Security Audits**, and **CI/CD & Tests**, then click **Finish setup**.

### Updating

```bash
docker compose -f docker-compose.byovm.yml pull
docker compose -f docker-compose.byovm.yml up -d
```

---

## Option 3: Self-Host on Cloudflare (Scale-to-Zero)

This runs the same API-key-only stack on your own Cloudflare account using **Workers + D1 + Durable Objects + Queues + Containers + `@cloudflare/sandbox`**. You don't need a VM or an external database. You need Node.js 22+, Docker (so Wrangler can build the containers), and a Cloudflare account on the Workers Paid plan.

```bash
git clone https://github.com/roe-ai/bisect-oss.git
cd bisect-oss/cloud
./deploy-selfhost.sh
```

`deploy-selfhost.sh`:
- logs you in to Wrangler if needed
- provisions a D1 database and applies the schema migrations
- creates the Queues
- generates and uploads all secrets, including your one-time `BISECT_SETUP_TOKEN`
- builds and deploys the Worker and Containers
- prints your `https://<your-worker>.workers.dev/setup` URL, where you finish the GitHub App and API key wizard

See [`cloud/README.md`](./cloud/README.md) for custom domains and Wrangler details.

---

## Option 4: One-Click DigitalOcean App Platform & Railway

### DigitalOcean App Platform

[![Deploy to DO](https://www.deploytodo.com/do-btn-blue.svg)](https://cloud.digitalocean.com/apps/new?repo=https://github.com/roe-ai/bisect-oss/tree/main)

This deploys [`.do/deploy.template.yaml`](./.do/deploy.template.yaml): the prebuilt `ghcr.io/roe-ai/bisect-oss-api` and `ghcr.io/roe-ai/bisect-oss-web` images, Managed PostgreSQL 16, and automatic HTTPS. During creation, enter random values of 32+ characters for the three required secrets (`BISECT_SESSION_SECRET`, `BISECT_ENCRYPTION_KEYS`, `BISECT_SETUP_TOKEN`), for example `openssl rand -hex 32`. Then open `https://<your-app>.ondigitalocean.app/setup`.

### Railway

1. Create a new Railway project and add **PostgreSQL**.
2. Add two services, either from your fork of this repository or from the images `ghcr.io/roe-ai/bisect-oss-api:latest` and `ghcr.io/roe-ai/bisect-oss-web:latest`:
   - **`api`** (uses [`railway.json`](./railway.json)). Set:
     - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
     - `BISECT_DEPLOYMENT_MODE=self_hosted`, `BISECT_REQUIRE_AUTH=true`, `BISECT_COOKIE_SECURE=true`
     - `BISECT_PUBLIC_URL=https://<your-domain>`, `CORS_ORIGINS=https://<your-domain>`
     - random values for `BISECT_SESSION_SECRET`, `BISECT_ENCRYPTION_KEYS`, and `BISECT_SETUP_TOKEN`
   - **`web`** (`web/Dockerfile`). Set `BISECT_API_INTERNAL_URL=http://${{api.RAILWAY_PRIVATE_DOMAIN}}:8000` and expose it publicly.
3. Visit `https://<your-domain>/setup` to finish the GitHub App and BYOK API key wizard.

---

## Architecture Overview (Self-Hosted Docker Stack)

```text
Internet (HTTPS / Let's Encrypt)
        │
        ▼
┌───────────────────┐
│      caddy        │  Auto-TLS reverse proxy (/webhooks/*, /api/*, /api/mcp*, /healthz -> api)
└────┬─────────┬────┘
     │         │
     ▼         ▼
┌─────────┐ ┌─────────────────────────────────────────────────────┐
│   web   │ │                        api                          │
│ Next.js │ │  `bisect serve-all` (single non-root Python image)  │
│  (3000) │ │   • FastAPI HTTP API, Webhooks, OAuth & MCP (8000)  │
│ Mermaid │◄┼─  • Async concurrent PR & autofix worker pool       │
│  valid. │ │   • Periodic KB, Security & CI/Test scheduler       │
└─────────┘ └──────────────────────────┬──────────────────────────┘
                                       │
                                       ▼
                            ┌─────────────────────┐
                            │      postgres       │
                            │  PostgreSQL 16      │
                            │  (KB, PRs, Secrets) │
                            └─────────────────────┘
```

### Key Design Highlights

- **Permission-aware capabilities.** Bisect reads each GitHub App installation's granted permissions and adapts. By default it runs read-only (`Contents: Read`). It unlocks Auto-PRs only when `Contents: Write` is granted, and automatic 5/5 branch rulesets only when `Administration: Write` is granted.
- **Single-container `bisect serve-all`.** Uvicorn runs alongside an async worker pool and a periodic scheduler, all sharing one connection pool.
- **BYOK multi-provider engine.** Native structured output and read-only tool-calling loops across Google Gemini (`google-genai`), Anthropic Claude (`anthropic`), and OpenAI (`openai`), with per-call USD metering and daily/monthly spend caps.
- **Database-native Knowledge Base.** Architecture maps, invariants, and revert dossiers are generated and refreshed directly in PostgreSQL or Cloudflare D1.
- **Bisect MCP server.** Connect Cursor, Claude Code, Codex, or any MCP client over stdio (`bisect mcp`) or Streamable HTTP (`/api/mcp`).

---

## Local Development

```bash
git clone https://github.com/roe-ai/bisect-oss.git
cd bisect-oss
cp .env.example .env
docker compose up -d postgres

# Backend
cd api && uv sync --extra dev && uv run alembic upgrade head
uv run bisect serve-all --host 127.0.0.1 --port 8000

# Frontend (in another terminal)
cd web && npm ci && npm run dev
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for testing, linting, and migration guidelines. See [SECURITY.md](./SECURITY.md) to report a vulnerability privately.

## Community

- **Bugs & feature requests:** [GitHub Issues](https://github.com/roe-ai/bisect-oss/issues)
- **Security reports:** [private advisory](https://github.com/roe-ai/bisect-oss/security/advisories/new) (please don't open public issues for vulnerabilities)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

## License

Bisect is licensed under the [Apache License 2.0](./LICENSE).
