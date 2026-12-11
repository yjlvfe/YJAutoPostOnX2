#!/bin/sh
set -eu

# X Engine service launcher (YJ_PROCESS_ROLE=engine).
# Never installs or modifies host systemd units; resolves immutable release
# symlink via realpath so the running engine stays pinned to its release SHA
# even if a subsequent deploy stages or swaps pointers.

RELEASE_BASE=${BOT_RELEASE_BASE:-/opt/yj-autopost-on-x2/runtime}
RAW_APP_DIR=${BOT_APP_DIR:-$RELEASE_BASE/engine/current/Bot}
SHARED_DIR=${BOT_SHARED_DIR:-$RELEASE_BASE/shared}
DATA_DIR=${BOT_DATA_DIR:-$SHARED_DIR/data}
LOG_DIR=${BOT_LOG_DIR:-$SHARED_DIR/logs}
NODE=${NODE_BIN:-/usr/local/bin/node}
PYTHON_BIN=${DIRECT_X_PYTHON:-$SHARED_DIR/.venv-direct-x/bin/python}

case "$RAW_APP_DIR" in /*) ;; *) printf '%s\n' 'BOT_APP_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$SHARED_DIR" in /*) ;; *) printf '%s\n' 'BOT_SHARED_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$DATA_DIR" in /*) ;; *) printf '%s\n' 'BOT_DATA_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$LOG_DIR" in /*) ;; *) printf '%s\n' 'BOT_LOG_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$NODE" in /*) ;; *) printf '%s\n' 'NODE_BIN must be an absolute path' >&2; exit 64 ;; esac
case "$PYTHON_BIN" in /*) ;; *) printf '%s\n' 'DIRECT_X_PYTHON must be an absolute path' >&2; exit 64 ;; esac

APP_DIR=$(realpath -- "$RAW_APP_DIR" 2>/dev/null || true)
[ -n "$APP_DIR" ] && [ -d "$APP_DIR" ] || { printf '%s\n' 'resolved engine release Bot directory missing' >&2; exit 66; }

[ -f "$APP_DIR/src/index.js" ] || { printf '%s\n' 'index entrypoint contract missing' >&2; exit 66; }
[ -f "$APP_DIR/src/engineMain.js" ] || { printf '%s\n' 'engineMain entrypoint missing' >&2; exit 66; }
[ -f "$APP_DIR/src/shutdownStateMachine.js" ] || { printf '%s\n' 'shutdownStateMachine missing' >&2; exit 66; }
[ -f "$APP_DIR/package.json" ] || { printf '%s\n' 'package manifest missing' >&2; exit 66; }
[ -x "$NODE" ] || { printf '%s\n' 'node is not executable' >&2; exit 69; }
[ -x "$PYTHON_BIN" ] || { printf '%s\n' 'pinned Direct X python is not executable' >&2; exit 69; }

run_bounded_py() {
  if command -v timeout >/dev/null 2>&1; then
    timeout --signal=TERM --kill-after=2s 5s "$PYTHON_BIN" "$@"
  else
    "$PYTHON_BIN" "$@"
  fi
}

PY_PROBE_OUT="$(run_bounded_py -I -B -c 'import sys, json, re; print("Python " + ".".join(map(str, sys.version_info[:3])))' 2>&1)" || {
  printf '%s: %s\n' 'pinned Direct X python failed runnable check' "$PY_PROBE_OUT" >&2
  exit 69
}
case "$PY_PROBE_OUT" in
  "Python 3."*) ;;
  *)
    printf '%s: %s\n' 'pinned Direct X python returned unexpected version output' "$PY_PROBE_OUT" >&2
    exit 69
    ;;
esac

PY_BIN_DIR="${PYTHON_BIN%/*}"
PY_VENV_CFG="${PY_BIN_DIR%/*}/pyvenv.cfg"
if [ -f "$PY_VENV_CFG" ] || [ "${YJ_REQUIRE_DIRECT_X_IMPORTS:-0}" = "1" ]; then
  PY_IMPORT_OUT="$(run_bounded_py -I -B -c 'import twikit, httpx, curl_cffi, anyio, lxml, pyotp' 2>&1)" || {
    printf '%s: %s\n' 'pinned Direct X python missing required Direct X packages' "$PY_IMPORT_OUT" >&2
    exit 69
  }
fi

# Validate private config metadata only; never source, print, or reformat secrets.
if [ -n "${BOT_ENV_FILE:-}" ]; then
  CONFIG=$BOT_ENV_FILE
elif [ -e "$SHARED_DIR/.env.local" ]; then
  CONFIG=$SHARED_DIR/.env.local
else
  CONFIG=$APP_DIR/.env.local
fi
case "$CONFIG" in /*) ;; *) printf '%s\n' 'BOT_ENV_FILE must be an absolute path' >&2; exit 64 ;; esac
if [ ! -f "$CONFIG" ] || [ -L "$CONFIG" ]; then
  printf '%s\n' 'private config must be a regular non-symlink .env.local' >&2; exit 78
fi
CONFIG_MODE=$(stat -c '%a' -- "$CONFIG")
CONFIG_OWNER=$(stat -c '%u' -- "$CONFIG")
case "$CONFIG_MODE" in 400|600) ;; *) printf '%s\n' 'private config must be mode 0400 or 0600' >&2; exit 78 ;; esac
[ "$CONFIG_OWNER" = "$(id -u)" ] || { printf '%s\n' 'private config must be owned by the service identity' >&2; exit 78; }

BACKEND=${STORAGE_BACKEND:-postgres}
[ "$BACKEND" = postgres ] || { printf '%s\n' 'this service requires the PostgreSQL backend' >&2; exit 78; }

umask 077
mkdir -p "$DATA_DIR" "$LOG_DIR"

export YJ_PROCESS_ROLE=engine
export BOT_RELEASE_BASE="$RELEASE_BASE"
export BOT_SHARED_DIR="$SHARED_DIR"
export BOT_APP_DIR="$APP_DIR"
export BOT_DATA_DIR="$DATA_DIR"
export BOT_LOG_DIR="$LOG_DIR"
export BOT_ENV_FILE="$CONFIG"
export DIRECT_X_PYTHON="$PYTHON_BIN"
export STORAGE_BACKEND=postgres

cd "$APP_DIR"
exec "$NODE" src/index.js
