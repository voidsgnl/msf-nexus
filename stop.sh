#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT_DIR/.run"
SUPERVISOR_PID_FILE="$RUN_DIR/supervisor.pid"

if [[ ! -f "$SUPERVISOR_PID_FILE" ]]; then
  echo "[Nexus] No running supervisor was found."
  exit 0
fi

SUPERVISOR_PID="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null || true)"
if [[ -z "$SUPERVISOR_PID" ]] || ! kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
  echo "[Nexus] Removing stale process records."
  rm -f "$RUN_DIR"/*.pid
  rmdir "$RUN_DIR" 2>/dev/null || true
  exit 0
fi

echo "[Nexus] Requesting coordinated shutdown (PID $SUPERVISOR_PID)..."
kill -TERM "$SUPERVISOR_PID"

for _ in $(seq 1 15); do
  if ! kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
    echo "[Nexus] Shutdown complete."
    exit 0
  fi
  sleep 1
done

echo "[Nexus] Supervisor did not exit cleanly; sending termination to recorded services."
for name in backend web; do
  pid_file="$RUN_DIR/$name.pid"
  if [[ -f "$pid_file" ]]; then
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    fi
  fi
done
