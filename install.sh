#!/usr/bin/env bash
set -euo pipefail

# Bisect 5-Minute BYOVM Installer (4 containers: postgres, api [serve-all], web, caddy)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/roe-ai/bisect-oss/main/install.sh | bash
#   # or from a cloned repository:
#   ./install.sh

RAW_BASE_URL="${BISECT_RAW_BASE_URL:-https://raw.githubusercontent.com/roe-ai/bisect-oss/main}"
COMPOSE_FILE="docker-compose.byovm.yml"
CADDYFILE_REL="deploy/Caddyfile.byovm"

log() {
  printf '[bisect] %s\n' "$*"
}

die() {
  printf '[bisect] ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed."
}

read_prompt() {
  local prompt="$1"
  local var_name="$2"
  local silent="${3:-false}"
  local value=""

  if [[ -r /dev/tty ]]; then
    if [[ "$silent" == "true" ]]; then
      printf '%s' "$prompt" >/dev/tty
      IFS= read -r -s value </dev/tty || true
      printf '\n' >/dev/tty
    else
      printf '%s' "$prompt" >/dev/tty
      IFS= read -r value </dev/tty || true
    fi
  elif [[ -t 0 ]]; then
    if [[ "$silent" == "true" ]]; then
      IFS= read -r -s -p "$prompt" value || true
      printf '\n'
    else
      IFS= read -r -p "$prompt" value || true
    fi
  else
    die "Non-interactive shell detected; set BISECT_DOMAIN in the environment before running."
  fi

  printf -v "$var_name" '%s' "$value"
}

gen_hex() {
  local nbytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$nbytes"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex($nbytes))"
  elif [[ -r /dev/urandom ]]; then
    od -An -tx1 -N "$nbytes" /dev/urandom | tr -d ' \n'
    printf '\n'
  else
    die "Unable to generate random secrets (need openssl, python3, or /dev/urandom)."
  fi
}

gen_fernet_key() {
  # 32 random bytes encoded as URL-safe base64 (valid Fernet / MultiFernet + HKDF IKM).
  if command -v openssl >/dev/null 2>&1; then
    openssl rand 32 | base64 | tr '+/' '-_' | tr -d '\r\n '
    printf '\n'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
  elif [[ -r /dev/urandom ]]; then
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\r\n '
    printf '\n'
  else
    die "Unable to generate encryption key (need openssl, python3, or /dev/urandom)."
  fi
}

normalize_domain() {
  local raw="$1"
  raw="${raw#https://}"
  raw="${raw#http://}"
  raw="${raw%%/*}"
  raw="${raw//[[:space:]]/}"
  printf '%s' "$raw"
}

check_docker() {
  require_cmd docker
  docker info >/dev/null 2>&1 || die "Docker daemon is not reachable. Start Docker (or run with sudo / docker group)."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 ('docker compose') is required. Install the docker-compose-plugin."
}

ensure_stack_files() {
  if [[ -f "$COMPOSE_FILE" && -f "$CADDYFILE_REL" ]]; then
    log "Using existing $COMPOSE_FILE and $CADDYFILE_REL in $PWD."
    return
  fi

  local target_dir="${BISECT_INSTALL_DIR:-$PWD/bisect}"
  mkdir -p "$target_dir/deploy"
  cd "$target_dir"

  if [[ ! -f "$COMPOSE_FILE" ]]; then
    require_cmd curl
    log "Downloading $COMPOSE_FILE to $PWD..."
    curl -fsSL "$RAW_BASE_URL/$COMPOSE_FILE" -o "$COMPOSE_FILE"
  fi
  if [[ ! -f "$CADDYFILE_REL" ]]; then
    require_cmd curl
    log "Downloading $CADDYFILE_REL to $PWD..."
    curl -fsSL "$RAW_BASE_URL/$CADDYFILE_REL" -o "$CADDYFILE_REL"
  fi
}

main() {
  log "Checking Docker and Docker Compose v2..."
  check_docker
  ensure_stack_files

  # 1. Domain prompt
  local domain="${BISECT_DOMAIN:-}"
  if [[ -z "$domain" ]]; then
    read_prompt "Public domain for Bisect (e.g. bisect.example.com): " domain false
  fi
  domain="$(normalize_domain "$domain")"
  [[ -n "$domain" ]] || die "BISECT_DOMAIN cannot be empty."
  if [[ ! "$domain" =~ ^[A-Za-z0-9._:-]+$ ]]; then
    die "BISECT_DOMAIN contains invalid characters: '$domain'"
  fi

  # 2. Optional initial LLM provider API key (can also be added later in /setup)
  local llm_provider="${BISECT_LLM_PROVIDER:-}"
  local gemini_key="${GEMINI_API_KEY:-}"
  local anthropic_key="${ANTHROPIC_API_KEY:-}"
  local openai_key="${OPENAI_API_KEY:-}"

  if [[ -z "$gemini_key" && -z "$anthropic_key" && -z "$openai_key" && ( -r /dev/tty || -t 0 ) ]]; then
    printf '\nOptional initial LLM API key (you can also configure/rotate keys in https://%s/setup):\n' "$domain"
    printf '  [1] Google Gemini (GEMINI_API_KEY)\n'
    printf '  [2] Anthropic Claude (ANTHROPIC_API_KEY)\n'
    printf '  [3] OpenAI (OPENAI_API_KEY)\n'
    printf '  [4] Skip for now (configure in /setup)\n'
    local choice=""
    read_prompt "Choose provider [1-4, default 4]: " choice false
    case "${choice:-4}" in
      1)
        llm_provider="gemini"
        read_prompt "Paste GEMINI_API_KEY (hidden): " gemini_key true
        ;;
      2)
        llm_provider="anthropic"
        read_prompt "Paste ANTHROPIC_API_KEY (hidden): " anthropic_key true
        ;;
      3)
        llm_provider="openai"
        read_prompt "Paste OPENAI_API_KEY (hidden): " openai_key true
        ;;
      *)
        log "Skipping initial API key; you can enter it in the /setup wizard."
        ;;
    esac
  fi

  gemini_key="${gemini_key//$'\r'/}"
  gemini_key="${gemini_key//$'\n'/}"
  anthropic_key="${anthropic_key//$'\r'/}"
  anthropic_key="${anthropic_key//$'\n'/}"
  openai_key="${openai_key//$'\r'/}"
  openai_key="${openai_key//$'\n'/}"

  if [[ -z "$llm_provider" ]]; then
    if [[ -n "$gemini_key" ]]; then
      llm_provider="gemini"
    elif [[ -n "$anthropic_key" ]]; then
      llm_provider="anthropic"
    elif [[ -n "$openai_key" ]]; then
      llm_provider="openai"
    else
      llm_provider="gemini"
    fi
  fi

  # 3. Handle existing .env safely
  if [[ -f ".env" && "${BISECT_FORCE_OVERWRITE:-0}" != "1" ]]; then
    local backup=".env.bak.$(date +%Y%m%d%H%M%S)"
    log "Existing .env detected; backing up to $backup."
    cp -p .env "$backup"
    chmod 600 "$backup"
  fi

  # 4. Auto-generate strong secrets
  local pg_password session_secret encryption_key setup_token
  pg_password="$(gen_hex 24)"
  session_secret="$(gen_hex 32)"
  encryption_key="$(gen_fernet_key)"
  setup_token="$(gen_hex 32)"

  # 5. Write .env with strict 0600 permissions from creation
  (
    umask 077
    cat > .env <<EOF
# Generated by Bisect BYOVM install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
BISECT_DOMAIN=${domain}
BISECT_PUBLIC_URL=https://${domain}
CORS_ORIGINS=https://${domain}
BISECT_DEPLOYMENT_MODE=self_hosted
BISECT_BILLING_ENABLED=false
BISECT_REQUIRE_AUTH=true
BISECT_COOKIE_SECURE=true
BISECT_ENABLE_AGY=false
BISECT_BACKEND=gemini-api
BISECT_LLM_PROVIDER=${llm_provider}

# PostgreSQL credentials
POSTGRES_USER=bisect
POSTGRES_PASSWORD=${pg_password}
POSTGRES_DB=bisect

# Cryptographic secrets (keep private; never commit .env)
BISECT_SESSION_SECRET=${session_secret}
BISECT_ENCRYPTION_KEYS=${encryption_key}
BISECT_SETUP_TOKEN=${setup_token}

# Optional initial LLM provider API keys (additional or rotated keys can be set in /setup or /settings)
GEMINI_API_KEY=${gemini_key}
ANTHROPIC_API_KEY=${anthropic_key}
OPENAI_API_KEY=${openai_key}
EOF
  )
  chmod 600 .env
  log "Wrote .env with permissions 600."

  # 6. Pull prebuilt GHCR images (or build locally if running from a source checkout without published tags)
  log "Pulling Bisect container images..."
  if docker compose -f "$COMPOSE_FILE" pull; then
    log "Starting 4-container Bisect stack..."
    docker compose -f "$COMPOSE_FILE" up -d
  elif [[ -f "./api/Dockerfile" && -f "./web/Dockerfile" ]]; then
    log "Prebuilt images unavailable; building locally from source checkout..."
    docker compose -f "$COMPOSE_FILE" up -d --build
  else
    die "Failed to pull container images from GHCR. Check network/GHCR access and re-run."
  fi

  docker compose -f "$COMPOSE_FILE" ps

  cat <<EOF

========================================================================
 Bisect BYOVM is starting!
========================================================================

  Setup URL:    https://${domain}/setup
  Setup Token:  ${setup_token}

Next steps:
  1. Ensure your DNS A record for '${domain}' points to this VM's IP
     and ports 80 & 443 are open for Caddy automatic HTTPS.
  2. Open https://${domain}/setup and paste the Setup Token above to:
       • Create & install your GitHub App in 1 click (GitHub App Manifest)
       • Connect your Gemini, Anthropic Claude, or OpenAI API key (BYOK)
       • Enable repositories for PR Reviews, KB, Security & CI Audits
  3. View live logs:
       docker compose -f ${COMPOSE_FILE} logs -f api

  (After completing /setup, you may remove BISECT_SETUP_TOKEN from .env.)
========================================================================
EOF
}

main "$@"
