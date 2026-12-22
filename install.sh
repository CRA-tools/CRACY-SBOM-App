#!/usr/bin/env bash
# Install or upgrade the OtDots platform that the CRACY SBOM App runs on.
#
#   curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash
#
# Options (after "bash -s --" when piped):
#   --host <name>   the name people open the console at (default: this machine's name)
#   --dir <folder>  where the compose file and .env live (default: ~/otdots-deploy)
#   --tag <tag>     image tag to run (default: the one in otdots-deploy.yml)
#   --file <path>   use this otdots-deploy.yml instead of downloading it
#
# Running it again upgrades: it takes the newer otdots-deploy.yml and images and
# keeps the data, the licence, the keys and the passwords in .env.
set -euo pipefail

# Everything runs inside main, so bash has read the whole script before any of it runs:
# piped from curl, a command reading stdin would otherwise swallow the rest of it.
main() {

local REPO_RAW="${OTDOTS_DEPLOY_RAW:-https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main}"
DIR="$HOME/otdots-deploy"
HOST_NAME=""
TAG=""
LOCAL_FILE=""
DATA="$HOME/otdots"

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST_NAME="${2:?--host needs a name}"; shift 2 ;;
    --dir)  DIR="${2:?--dir needs a folder}"; shift 2 ;;
    --tag)  TAG="${2:?--tag needs a tag}"; shift 2 ;;
    --file) LOCAL_FILE="${2:?--file needs a path}"; shift 2 ;;
    -h|--help) echo "Options: --host <name>  --dir <folder>  --tag <tag>  --file <otdots-deploy.yml>"; exit 0 ;;
    *) fail "unknown option: $1 (see --help)" ;;
  esac
done

# --- 1. Checks --------------------------------------------------------------
say "Checking this machine"
[ "$(uname -s)" = "Linux" ] || fail "this installer is for Linux."
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) fail "the OtDots images are published for amd64 (x86_64) only; this machine is $(uname -m)." ;;
esac
command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install Docker Engine: https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || fail "this user cannot use Docker. Add it to the docker group (sudo usermod -aG docker \$USER), log in again, and rerun."
docker compose version >/dev/null 2>&1 || fail "the Docker Compose plugin is missing. Install it: https://docs.docker.com/compose/install/linux/"
command -v curl >/dev/null 2>&1 || [ -n "$LOCAL_FILE" ] || fail "curl is not installed."

mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
[ "$mem_gb" -ge 7 ] || fail "OtDots needs at least 8 GB of memory; this machine has ${mem_gb} GB."
mkdir -p "$DATA"
disk_gb=$(df -Pk "$DATA" | awk 'NR==2 {printf "%d", $4/1024/1024}')
[ "$disk_gb" -ge 20 ] || fail "OtDots needs at least 20 GB free under $DATA; there are ${disk_gb} GB."

UPGRADE=0
case " $(docker ps --format '{{.Names}}' | tr '\n' ' ') " in *" datumcore "*) UPGRADE=1 ;; esac
if [ "$UPGRADE" = 0 ] && command -v ss >/dev/null 2>&1; then
  for p in 80 443 4222 18883; do
    if [ -n "$(ss -Hltn "sport = :$p")" ]; then
      fail "port $p is already in use on this machine; OtDots needs it (80, 443, 4222, 18883)."
    fi
  done
fi
echo "Linux amd64, Docker $(docker version --format '{{.Server.Version}}'), ${mem_gb} GB memory, ${disk_gb} GB free."

# --- 2. The compose file ----------------------------------------------------
mkdir -p "$DIR"
cd "$DIR"
if [ -n "$LOCAL_FILE" ]; then
  say "Using $LOCAL_FILE"
  cp "$LOCAL_FILE" otdots-deploy.yml.new
else
  say "Downloading otdots-deploy.yml"
  curl -fsSL "$REPO_RAW/otdots-deploy.yml" -o otdots-deploy.yml.new || fail "could not download $REPO_RAW/otdots-deploy.yml"
fi
grep -q 'datumcore' otdots-deploy.yml.new || fail "the downloaded otdots-deploy.yml is not the OtDots compose file."
mv otdots-deploy.yml.new otdots-deploy.yml

# --- 3. .env, once ------------------------------------------------------------
random() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ -f .env ]; then
  for k in OTDOTS_CLICKHOUSE_PASSWORD OTDOTS_POSTGRES_PASSWORD OTDOTS_POSTGRES_APP_PASSWORD; do
    grep -q "^$k=." .env || fail "$DIR/.env has no $k. It was not written by this installer; add the database passwords this install was started with, then rerun."
  done
  say "Keeping $DIR/.env (console address and database passwords unchanged)"
else
  if [ -d "$DATA/datumcore/postgres/data" ] || [ -d "$DATA/datumcore/clickhouse/data" ]; then
    fail "$DATA already holds OtDots data from an install this installer did not make, and its database passwords are unknown. Write them into $DIR/.env yourself, or move $DATA away to start fresh."
  fi
  [ -n "$HOST_NAME" ] || HOST_NAME="$(hostname -f 2>/dev/null || hostname)"
  say "Writing $DIR/.env (console at https://$HOST_NAME, new random database passwords)"
  umask 077
  cat > .env <<EOF
# Written by install.sh. Keep this file private: it holds this install's database passwords.
COMPOSE_FILE=otdots-deploy.yml
OTDOTS_CONSOLE_ORIGIN=https://$HOST_NAME
OTDOTS_CLICKHOUSE_PASSWORD=$(random)
OTDOTS_POSTGRES_PASSWORD=$(random)
OTDOTS_POSTGRES_APP_PASSWORD=$(random)
EOF
  umask 022
fi
chmod 600 .env
if [ -n "$TAG" ]; then
  if grep -q '^OTDOTS_IMAGE_TAG=' .env; then
    sed -i "s|^OTDOTS_IMAGE_TAG=.*|OTDOTS_IMAGE_TAG=$TAG|" .env
  else
    echo "OTDOTS_IMAGE_TAG=$TAG" >> .env
  fi
fi

# --- 4. Start -----------------------------------------------------------------
say "Downloading the images (the first time takes a few minutes)"
docker compose pull --quiet
say "Starting OtDots"
docker compose up -d --remove-orphans

say "Waiting for OtDots core"
origin=$(sed -n 's/^OTDOTS_CONSOLE_ORIGIN=//p' .env)
code=""
for _ in $(seq 1 120); do
  logs=$(docker compose logs datumcore 2>/dev/null || true)
  if [[ "$logs" == *"first installation"* ]]; then
    code=$(docker compose exec -T datumcore ./datumcore setup-code 2>/dev/null | grep -Eo '[0-9]{4}-[0-9]{4}' | head -1 || true)
    [ -n "$code" ] && break
  fi
  if [ "$UPGRADE" = 1 ] && [[ "$logs" != *"first installation"* ]] && curl -ksf -o /dev/null "https://127.0.0.1/"; then
    break
  fi
  sleep 5
done

not_running=$(docker compose ps --format '{{.Service}} {{.State}}' | awk '$2 != "running" && $1 !~ /-init$|-image$/ {print $1}' | tr '\n' ' ')
[ -z "$not_running" ] || echo "Not running yet: $not_running(check with: cd $DIR && docker compose ps)"

echo
echo "OtDots is up."
echo "  Console:  $origin"
if [ -n "$code" ]; then
  echo "  Set-up code: $code"
  echo "  Open the console, enter the code, then name your organisation and its first Super admin."
elif [ "$UPGRADE" = 1 ]; then
  echo "  Upgraded; your data and sign-ins are unchanged."
else
  echo "  The set-up code is not ready yet. In a minute, run:"
  echo "    cd $DIR && docker compose exec datumcore ./datumcore setup-code"
fi
echo "  Files:    $DIR (keep .env private)   Data: $DATA"
}

main "$@" </dev/null
