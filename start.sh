#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT_DIR/.run"
SUPERVISOR_PID_FILE="$RUN_DIR/supervisor.pid"
BACKEND_PID_FILE="$RUN_DIR/backend.pid"
WEB_PID_FILE="$RUN_DIR/web.pid"

BACKEND_PID=""
WEB_PID=""

is_nexus_pid() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [[ -e "/proc/$pid/cwd" ]] || return 1
  local process_cwd
  process_cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
  [[ "$process_cwd" == "$ROOT_DIR" || "$process_cwd" == "$ROOT_DIR/"* ]]
}

terminate_recorded_service() {
  local name="$1"
  local pid_file="$RUN_DIR/$name.pid"
  [[ -f "$pid_file" ]] || return 0
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  if ! is_nexus_pid "$pid"; then
    rm -f "$pid_file"
    return 0
  fi

  echo "[Nexus] Recovering leftover $name process (PID $pid)..."
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 5); do
    is_nexus_pid "$pid" || break
    sleep 1
  done
  if is_nexus_pid "$pid"; then
    echo "[Nexus] $name did not stop; forcing its recorded process group to exit."
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
  fi
  rm -f "$pid_file"
}


read_config_value() {
  local key="$1"
  local value="${!key:-}"

  if [[ -z "$value" && -f "$ROOT_DIR/.env" ]]; then
    value="$(awk -v key="$key" '
      index($0, "=") > 0 {
        name = substr($0, 1, index($0, "=") - 1)
        if (name == key) {
          value = substr($0, index($0, "=") + 1)
          sub(/^[[:space:]]+/, "", value)
          sub(/[[:space:]]+$/, "", value)
          print value
          exit
        }
      }
    ' "$ROOT_DIR/.env")"
  fi

  value="${value%$'\r'}"
  if [[ "$value" == \"*\" || "$value" == \'*\' ]]; then
    value="${value:1:${#value}-2}"
  fi
  printf '%s' "$value"
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM

  echo
  echo "[Nexus] Shutting down services..."

  if [[ -n "$WEB_PID" ]]; then
    kill -TERM -- "-$WEB_PID" 2>/dev/null || kill -TERM "$WEB_PID" 2>/dev/null || true
  fi
  if [[ -n "$BACKEND_PID" ]]; then
    kill -TERM -- "-$BACKEND_PID" 2>/dev/null || kill -TERM "$BACKEND_PID" 2>/dev/null || true
  fi

  for _ in $(seq 1 5); do
    web_alive=0
    backend_alive=0
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then web_alive=1; fi
    if [[ -n "$BACKEND_PID" ]] && kill -0 "$BACKEND_PID" 2>/dev/null; then backend_alive=1; fi
    (( web_alive == 0 && backend_alive == 0 )) && break
    sleep 1
  done

  if [[ -n "$WEB_PID" ]]; then
    kill -KILL -- "-$WEB_PID" 2>/dev/null || kill -KILL "$WEB_PID" 2>/dev/null || true
    wait "$WEB_PID" 2>/dev/null || true
  fi
  if [[ -n "$BACKEND_PID" ]]; then
    kill -KILL -- "-$BACKEND_PID" 2>/dev/null || kill -KILL "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi

  rm -f "$SUPERVISOR_PID_FILE" "$BACKEND_PID_FILE" "$WEB_PID_FILE"
  rmdir "$RUN_DIR" 2>/dev/null || true
  echo "[Nexus] All services stopped."
  exit "$status"
}

if [[ -f "$SUPERVISOR_PID_FILE" ]]; then
  old_pid="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null || true)"
  if is_nexus_pid "$old_pid"; then
    echo "[Nexus] MSF Nexus is already running (PID $old_pid)." >&2
    exit 1
  fi
fi

# A supervisor can disappear while one of its child services survives.
# Recover only PIDs recorded by this checkout and whose working directory
# still belongs to this repository; never kill an unrelated port owner.
terminate_recorded_service web
terminate_recorded_service backend
rm -f "$SUPERVISOR_PID_FILE"

command -v cargo >/dev/null 2>&1 || { echo "[Nexus] Rust/Cargo is required. Install Rust from https://rustup.rs/." >&2; exit 1; }

# Bun may be installed correctly but missing from PATH when this script is
# launched from a desktop terminal, file manager, or non-login shell.
BUN_BIN="$(command -v bun || true)"
if [[ -z "$BUN_BIN" ]]; then
  for candidate in "$HOME/.bun/bin/bun" /usr/local/bin/bun /usr/bin/bun; do
    if [[ -x "$candidate" ]]; then
      BUN_BIN="$candidate"
      break
    fi
  done
fi
if [[ -z "$BUN_BIN" ]]; then
  echo "[Nexus] Bun is not installed or could not be found." >&2
  echo "[Nexus] Install it with: curl -fsSL https://bun.sh/install | bash" >&2
  echo "[Nexus] Then open a new terminal and run ./start.sh again." >&2
  exit 1
fi

NODE_BIN="$(command -v node || true)"
if [[ -z "$NODE_BIN" ]]; then
  echo "[Nexus] Node.js is required to run the standalone Next.js production server." >&2
  exit 1
fi

command -v curl >/dev/null 2>&1 || { echo "[Nexus] curl is required for startup health checks." >&2; exit 1; }
command -v setsid >/dev/null 2>&1 || { echo "[Nexus] setsid is required for coordinated process shutdown." >&2; exit 1; }

MSF_RPC_URL="$(read_config_value MSF_RPC_URL)"
MSF_RPC_PROTOCOL="$(read_config_value MSF_RPC_PROTOCOL)"
MSF_RPC_PROTOCOL="${MSF_RPC_PROTOCOL:-msgpack}"

if [[ -z "$MSF_RPC_URL" ]]; then
  echo "[Nexus] MSF_RPC_URL is missing. Configure it in the root .env file first." >&2
  exit 1
fi

if [[ "$MSF_RPC_PROTOCOL" != "msgpack" ]]; then
  echo "[Nexus] This startup flow currently requires MSF_RPC_PROTOCOL=msgpack." >&2
  exit 1
fi

NEXUS_BACKEND_BIND="$(read_config_value NEXUS_BACKEND_BIND)"
NEXUS_BACKEND_BIND="${NEXUS_BACKEND_BIND:-127.0.0.1:8081}"
NEXUS_BACKEND_URL="$(read_config_value NEXUS_BACKEND_URL)"
NEXUS_BACKEND_URL="${NEXUS_BACKEND_URL:-http://$NEXUS_BACKEND_BIND}"

export MSF_RPC_URL MSF_RPC_PROTOCOL NEXUS_BACKEND_BIND NEXUS_BACKEND_URL
cd "$ROOT_DIR"

echo
echo "  MSF NEXUS — STARTUP"
echo "  -------------------"
echo "[1/3] Framework RPC configuration loaded from .env"
echo "[2/3] Starting backend and initializing its Framework RPC session..."

RPC_USERNAME="$(read_config_value MSF_RPC_USERNAME)"
RPC_PASSWORD="$(read_config_value MSF_RPC_PASSWORD)"
MSF_RPC_TOKEN="$(read_config_value MSF_RPC_TOKEN)"
if [[ -z "$MSF_RPC_TOKEN" && ( -z "$RPC_USERNAME" || -z "$RPC_PASSWORD" ) ]]; then
  echo "[Nexus] Framework RPC credentials are not configured." >&2
  echo "[Nexus] Set MSF_RPC_USERNAME and MSF_RPC_PASSWORD in the root .env file." >&2
  echo "[Nexus] Alternatively, configure MSF_RPC_TOKEN for an existing authenticated session." >&2
  exit 1
fi
unset RPC_USERNAME RPC_PASSWORD MSF_RPC_TOKEN

mkdir -p "$RUN_DIR"
printf '%s\n' "$$" > "$SUPERVISOR_PID_FILE"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

setsid cargo run --manifest-path "$ROOT_DIR/backend/Cargo.toml" &
BACKEND_PID=$!
printf '%s\n' "$BACKEND_PID" > "$BACKEND_PID_FILE"

BACKEND_URL="http://$NEXUS_BACKEND_BIND"
READY=0
for _ in $(seq 1 300); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "[Nexus] Backend exited before becoming ready. Check the RPC credentials, endpoint and backend output." >&2
    exit 1
  fi
  if curl --silent --fail "$BACKEND_URL/healthz" >/dev/null; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "$READY" -ne 1 ]]; then
  echo "[Nexus] Backend did not become ready within 300 seconds." >&2
  exit 1
fi

echo "[Nexus] Backend health check passed. Framework connectivity is verified separately by the authenticated engine status endpoint."
echo
echo "[3/3] Starting web application..."

WEB_DIR="$ROOT_DIR/web"
WEB_STANDALONE_DIR="$WEB_DIR/.next/standalone"
if [[ ! -d "$WEB_DIR/node_modules" ]]; then
  echo "[Nexus] Installing web dependencies from bun.lock..."
  (cd "$WEB_DIR" && "$BUN_BIN" install --frozen-lockfile)
fi

WEB_BUILD_STALE=0
if [[ ! -s "$WEB_DIR/.next/BUILD_ID" || ! -f "$WEB_STANDALONE_DIR/server.js" ]]; then
  WEB_BUILD_STALE=1
else
  BUILD_TIME="$(stat -c %Y "$WEB_DIR/.next/BUILD_ID" 2>/dev/null || printf '0')"
  LATEST_WEB_COMMIT_TIME="$(git -C "$ROOT_DIR" log -1 --format=%ct -- web 2>/dev/null || printf '0')"
  if [[ "$LATEST_WEB_COMMIT_TIME" =~ ^[0-9]+$ && "$BUILD_TIME" =~ ^[0-9]+$ ]] &&
     (( LATEST_WEB_COMMIT_TIME > BUILD_TIME )); then
    WEB_BUILD_STALE=1
  fi
fi

if [[ "$WEB_BUILD_STALE" -eq 1 ]]; then
  echo "[Nexus] Production web build is missing or older than the latest web changes; rebuilding..."
  (cd "$WEB_DIR" && "$BUN_BIN" run build)
fi

if [[ ! -f "$WEB_STANDALONE_DIR/server.js" || ! -d "$WEB_DIR/.next/static" ]]; then
  echo "[Nexus] Production build is missing its standalone server or static assets." >&2
  exit 1
fi

mkdir -p "$WEB_STANDALONE_DIR/.next"
cp -a "$WEB_DIR/.next/static" "$WEB_STANDALONE_DIR/.next/"
if [[ -d "$WEB_DIR/public" ]]; then
  cp -a "$WEB_DIR/public" "$WEB_STANDALONE_DIR/"
fi

(
  cd "$WEB_STANDALONE_DIR"
  export HOSTNAME=127.0.0.1 PORT=3000
  exec setsid "$NODE_BIN" server.js
) &
WEB_PID=$!
printf '%s\n' "$WEB_PID" > "$WEB_PID_FILE"

echo
echo "[Nexus] MSF Nexus is running."
echo "        Web:     http://127.0.0.1:3000"
echo "        Backend: $BACKEND_URL"
echo "        Stop:    bash ./stop.sh"
echo "        Press Ctrl+C here to stop all services."
echo

set +e
wait -n "$BACKEND_PID" "$WEB_PID"
SERVICE_STATUS=$?
set -e
echo "[Nexus] A service exited (status $SERVICE_STATUS); stopping the remaining services."
exit "$SERVICE_STATUS"
