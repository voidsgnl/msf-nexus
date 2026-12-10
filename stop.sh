#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT_DIR/.run"
SUPERVISOR_PID_FILE="$RUN_DIR/supervisor.pid"

is_nexus_pid() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [[ -e "/proc/$pid/cwd" ]] || return 1
  local process_cwd
  process_cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
  [[ "$process_cwd" == "$ROOT_DIR" || "$process_cwd" == "$ROOT_DIR/"* ]]
}

stop_recorded_service() {
  local name="$1"
  local pid_file="$RUN_DIR/$name.pid"
  [[ -f "$pid_file" ]] || return 0
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"

  # PID files can outlive a crashed supervisor. Validate the process cwd
  # before signalling it so a reused PID cannot target an unrelated process.
  if ! is_nexus_pid "$pid"; then
    rm -f "$pid_file"
    return 0
  fi

  echo "[Nexus] Stopping $name (PID $pid)..."
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 5); do
    is_nexus_pid "$pid" || break
    sleep 1
  done
  if is_nexus_pid "$pid"; then
    echo "[Nexus] $name did not exit; forcing its process group to stop."
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
  fi
  rm -f "$pid_file"
}

if [[ ! -f "$SUPERVISOR_PID_FILE" ]]; then
  echo "[Nexus] No supervisor record found; checking for leftover Nexus services."
  stop_recorded_service web
  stop_recorded_service backend
  rmdir "$RUN_DIR" 2>/dev/null || true
  echo "[Nexus] Leftover service check complete."
  exit 0
fi

SUPERVISOR_PID="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null || true)"
if [[ -n "$SUPERVISOR_PID" ]] && kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
  echo "[Nexus] Requesting coordinated shutdown (PID $SUPERVISOR_PID)..."
  kill -TERM "$SUPERVISOR_PID" 2>/dev/null || true
  for _ in $(seq 1 10); do
    kill -0 "$SUPERVISOR_PID" 2>/dev/null || break
    sleep 1
  done
fi

# Also handle orphaned children if the supervisor failed to complete cleanup.
stop_recorded_service web
stop_recorded_service backend

if [[ -n "$SUPERVISOR_PID" ]] && kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
  echo "[Nexus] Supervisor is still present; sending final termination signal."
  kill -KILL "$SUPERVISOR_PID" 2>/dev/null || true
fi

rm -f "$SUPERVISOR_PID_FILE" "$RUN_DIR/backend.pid" "$RUN_DIR/web.pid"
rmdir "$RUN_DIR" 2>/dev/null || true
echo "[Nexus] Shutdown complete."
