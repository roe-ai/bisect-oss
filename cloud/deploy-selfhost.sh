#!/usr/bin/env bash
set -euo pipefail

# Bisect 1-Command Self-Hosted Cloudflare Deployer
# Provisions D1 + Queues + cryptographic secrets, builds & deploys the Worker + Containers
# (API-key BYOK mode, scales to zero when idle), and opens the /setup 1-click GitHub App wizard.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

WORKER_NAME="${BISECT_CF_WORKER_NAME:-bisect-selfhost}"
D1_NAME="${BISECT_CF_D1_NAME:-bisect-db}"
QUEUE_NAME="${BISECT_CF_QUEUE_NAME:-bisect-jobs}"
DLQ_NAME="${BISECT_CF_DLQ_NAME:-bisect-jobs-dlq}"
LOCAL_CONFIG=".wrangler/selfhost.deploy.jsonc"

log() { printf '[bisect-cf] %s\n' "$*"; }
die() { printf '[bisect-cf] ERROR: %s\n' "$*" >&2; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed."
}

gen_hex() {
  local nbytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$nbytes"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex($nbytes))"
  else
    die "Need openssl or python3 to generate secrets."
  fi
}

gen_fernet_key() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand 32 | base64 | tr '+/' '-_' | tr -d '\r\n '
    printf '\n'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
  else
    die "Need openssl or python3 to generate encryption key."
  fi
}

require_cmd node
require_cmd npm
require_cmd docker

docker info >/dev/null 2>&1 || die "Docker daemon must be running so Wrangler can build & push containers."

if [[ ! -d node_modules ]]; then
  log "Installing Cloudflare Worker dependencies..."
  npm ci
fi

log "Verifying Cloudflare Wrangler login..."
if ! npx wrangler whoami >/dev/null 2>&1; then
  log "Not logged in yet — launching 'wrangler login'..."
  npx wrangler login
fi

mkdir -p .wrangler

# 1. Create or reuse D1 database
log "Ensuring D1 database '${D1_NAME}' exists..."
D1_LIST_JSON="$(npx wrangler d1 list --json 2>/dev/null || echo '[]')"
D1_ID="$(python3 - "$D1_NAME" "$D1_LIST_JSON" <<'PY'
import json, sys
target = sys.argv[1]
try:
    rows = json.loads(sys.argv[2])
except Exception:
    rows = []
for row in rows if isinstance(rows, list) else []:
    if isinstance(row, dict) and row.get("name") == target and row.get("uuid"):
        print(row["uuid"])
        break
PY
)"

if [[ -z "$D1_ID" ]]; then
  log "Creating Cloudflare D1 database '${D1_NAME}'..."
  CREATE_OUT="$(npx wrangler d1 create "$D1_NAME" 2>&1)"
  D1_ID="$(printf '%s\n' "$CREATE_OUT" | sed -n 's/.*"database_id"[[:space:]]*:[[:space:]]*"\([0-9a-f-]*\)".*/\1/p' | head -n 1)"
  if [[ -z "$D1_ID" ]]; then
    D1_ID="$(printf '%s\n' "$CREATE_OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)"
  fi
  [[ -n "$D1_ID" ]] || die "Could not extract D1 database_id from wrangler output:\n$CREATE_OUT"
fi
log "Using D1 database_id: ${D1_ID}"

# 2. Generate gitignored deploy config from wrangler.selfhost.jsonc
python3 - "$SCRIPT_DIR/wrangler.selfhost.jsonc" "$LOCAL_CONFIG" "$WORKER_NAME" "$D1_NAME" "$D1_ID" "$QUEUE_NAME" "$DLQ_NAME" <<'PY'
import sys
from pathlib import Path

src, dst, worker_name, d1_name, d1_id, q_name, dlq_name = sys.argv[1:8]
text = Path(src).read_text(encoding="utf-8")
text = text.replace('"name": "bisect-selfhost"', f'"name": "{worker_name}"', 1)
text = text.replace('"database_name": "bisect-db"', f'"database_name": "{d1_name}"', 1)
text = text.replace("00000000-0000-0000-0000-000000000000", d1_id, 1)
text = text.replace('"bisect-jobs-dlq"', f'"{dlq_name}"')
text = text.replace('"bisect-jobs"', f'"{q_name}"')
Path(dst).write_text(text, encoding="utf-8")
PY

# 3. Apply D1 SQL migrations
log "Applying D1 schema migrations..."
npx wrangler d1 migrations apply "$D1_NAME" --remote -c "$LOCAL_CONFIG"

# 4. Ensure Cloudflare Queues exist (idempotent)
log "Ensuring Queues '${QUEUE_NAME}' and '${DLQ_NAME}' exist..."
npx wrangler queues create "$QUEUE_NAME" >/dev/null 2>&1 || true
npx wrangler queues create "$DLQ_NAME" >/dev/null 2>&1 || true

# 5. Deploy Worker + Containers first so secrets can be attached if Worker is new
log "Building & deploying Bisect Worker + Containers to Cloudflare..."
DEPLOY_OUT="$(npx wrangler deploy -c "$LOCAL_CONFIG" 2>&1)"
printf '%s\n' "$DEPLOY_OUT"

WORKER_URL="$(printf '%s\n' "$DEPLOY_OUT" | grep -Eo 'https://[A-Za-z0-9._-]+\.workers\.dev' | head -n 1 || true)"

# 6. Auto-generate & upload missing cryptographic secrets (NEVER overwrite existing keys on re-deploy!)
# Fail closed if `wrangler secret list` fails or returns non-JSON so transient Cloudflare API
# errors can NEVER rotate BISECT_ENCRYPTION_KEYS or corrupt encrypted D1 credentials.
if ! EXISTING_SECRETS_JSON="$(npx wrangler secret list --format json -c "$LOCAL_CONFIG")"; then
  die "Failed listing existing Worker secrets via 'wrangler secret list'. Aborting to avoid rotating encryption keys."
fi

EXISTING_SECRET_NAMES="$(python3 - "$EXISTING_SECRETS_JSON" <<'PY'
import json, sys
try:
    rows = json.loads(sys.argv[1])
except Exception as exc:
    sys.stderr.write(f"Invalid JSON from wrangler secret list: {exc}\n")
    sys.exit(2)
if not isinstance(rows, list):
    sys.stderr.write("Expected JSON array from wrangler secret list\n")
    sys.exit(2)
for row in rows:
    if isinstance(row, dict) and isinstance(row.get("name"), str):
        print(row["name"])
PY
)" || die "Could not parse 'wrangler secret list --format json' output. Aborting to protect existing Worker secrets."

has_secret() {
  printf '%s\n' "$EXISTING_SECRET_NAMES" | grep -Fxq "$1"
}

CREATED_SETUP_TOKEN=""
if ! has_secret "BISECT_INTERNAL_DISPATCH_SECRET"; then
  log "Generating BISECT_INTERNAL_DISPATCH_SECRET..."
  printf '%s' "$(gen_hex 32)" | npx wrangler secret put BISECT_INTERNAL_DISPATCH_SECRET -c "$LOCAL_CONFIG" >/dev/null
fi
if ! has_secret "BISECT_SESSION_SECRET"; then
  log "Generating BISECT_SESSION_SECRET..."
  printf '%s' "$(gen_hex 32)" | npx wrangler secret put BISECT_SESSION_SECRET -c "$LOCAL_CONFIG" >/dev/null
fi
if ! has_secret "BISECT_ENCRYPTION_KEYS"; then
  log "Generating BISECT_ENCRYPTION_KEYS..."
  printf '%s' "$(gen_fernet_key)" | npx wrangler secret put BISECT_ENCRYPTION_KEYS -c "$LOCAL_CONFIG" >/dev/null
else
  log "Preserving existing BISECT_ENCRYPTION_KEYS (never rotated automatically so D1 secrets stay readable)."
fi
if ! has_secret "BISECT_SETUP_TOKEN"; then
  log "Generating one-time BISECT_SETUP_TOKEN..."
  CREATED_SETUP_TOKEN="$(gen_hex 32)"
  printf '%s' "$CREATED_SETUP_TOKEN" | npx wrangler secret put BISECT_SETUP_TOKEN -c "$LOCAL_CONFIG" >/dev/null
fi

if [[ -n "$WORKER_URL" ]]; then
  if ! has_secret "BISECT_PUBLIC_URL"; then
    printf '%s' "$WORKER_URL" | npx wrangler secret put BISECT_PUBLIC_URL -c "$LOCAL_CONFIG" >/dev/null
  fi
  if ! has_secret "CORS_ORIGINS"; then
    printf '%s' "$WORKER_URL" | npx wrangler secret put CORS_ORIGINS -c "$LOCAL_CONFIG" >/dev/null
  fi
fi

cat <<EOF

========================================================================
 Bisect is deployed on Cloudflare!
========================================================================

  Setup URL:    ${WORKER_URL:-https://<your-worker>.workers.dev}/setup
  Setup Token:  ${CREATED_SETUP_TOKEN:-(already configured — preserved existing Worker secret)}

Next steps:
  1. Open ${WORKER_URL:-https://<your-worker>.workers.dev}/setup
     (or attach your custom domain in Cloudflare Dashboard -> Workers -> Settings -> Domains).
  2. Paste the Setup Token above to:
       • Create & install your GitHub App in 1 click (choose Read-Only, Auto-PR, or Full Governance)
       • Connect your Google Gemini, Anthropic Claude, or OpenAI API key (BYOK)
       • Enable repositories for PR Reviews, Knowledge Base, Security & CI Audits
========================================================================
EOF
