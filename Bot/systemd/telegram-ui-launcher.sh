#!/bin/sh
set -eu

# Telegram UI service launcher (YJ_PROCESS_ROLE=ui).
# Never spawns Direct X Python children or touches Docker VPN containers.
# Resolves immutable release symlink via realpath so the running UI remains
# pinned to its exact release SHA until intentionally restarted or rolled back.

RELEASE_BASE=${BOT_RELEASE_BASE:-/opt/yj-autopost-on-x2/runtime}
RAW_APP_DIR=${BOT_APP_DIR:-$RELEASE_BASE/ui/current/Bot}
SHARED_DIR=${BOT_SHARED_DIR:-$RELEASE_BASE/shared}
DATA_DIR=${BOT_DATA_DIR:-$SHARED_DIR/data}
LOG_DIR=${BOT_LOG_DIR:-$SHARED_DIR/logs}
NODE=${NODE_BIN:-/usr/local/bin/node}

case "$RAW_APP_DIR" in /*) ;; *) printf '%s\n' 'BOT_APP_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$SHARED_DIR" in /*) ;; *) printf '%s\n' 'BOT_SHARED_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$DATA_DIR" in /*) ;; *) printf '%s\n' 'BOT_DATA_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$LOG_DIR" in /*) ;; *) printf '%s\n' 'BOT_LOG_DIR must be an absolute path' >&2; exit 64 ;; esac
case "$NODE" in /*) ;; *) printf '%s\n' 'NODE_BIN must be an absolute path' >&2; exit 64 ;; esac

APP_DIR=$(realpath -- "$RAW_APP_DIR" 2>/dev/null || true)
[ -n "$APP_DIR" ] && [ -d "$APP_DIR" ] || { printf '%s\n' 'resolved UI release Bot directory missing' >&2; exit 66; }

[ -f "$APP_DIR/src/index.js" ] || { printf '%s\n' 'index entrypoint contract missing' >&2; exit 66; }
[ -f "$APP_DIR/src/uiMain.js" ] || { printf '%s\n' 'uiMain entrypoint missing' >&2; exit 66; }
[ -f "$APP_DIR/templates/ar.json" ] || { printf '%s\n' 'UI template registry file missing' >&2; exit 66; }
[ -f "$APP_DIR/package.json" ] || { printf '%s\n' 'package manifest missing' >&2; exit 66; }
[ -x "$NODE" ] || { printf '%s\n' 'node is not executable' >&2; exit 69; }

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

# UI service must never inherit Direct X Python execution paths.
unset DIRECT_X_PYTHON || true

umask 077
mkdir -p "$DATA_DIR" "$LOG_DIR"

export YJ_PROCESS_ROLE=ui
export BOT_RELEASE_BASE="$RELEASE_BASE"
export BOT_SHARED_DIR="$SHARED_DIR"
export BOT_APP_DIR="$APP_DIR"
export BOT_DATA_DIR="$DATA_DIR"
export BOT_LOG_DIR="$LOG_DIR"
export BOT_ENV_FILE="$CONFIG"
export STORAGE_BACKEND=postgres

# Keep logical symlink path so SIGHUP hot-reload re-reads updated templates/current without restarting UI,
# unless a newer UI deploy/rollback superseded an older templates/current hot-reload.
TEMPLATE_OVERRIDE="1"
if [ -f "$RELEASE_BASE/state/templates.override_active" ]; then
  RAW_TEMPLATE_OVERRIDE=$(cat "$RELEASE_BASE/state/templates.override_active" 2>/dev/null || printf '1')
  case "$RAW_TEMPLATE_OVERRIDE" in
    0*) TEMPLATE_OVERRIDE="0" ;;
  esac
fi
if [ -z "${BOT_TEMPLATE_PATH:-}" ] && [ "$TEMPLATE_OVERRIDE" != "0" ]; then
  if [ -f "$RELEASE_BASE/templates/current/Bot/templates/ar.json" ]; then
    BOT_TEMPLATE_PATH="$RELEASE_BASE/templates/current/Bot/templates/ar.json"
    export BOT_TEMPLATE_PATH
  elif [ -f "$RELEASE_BASE/templates/current/ar.json" ]; then
    BOT_TEMPLATE_PATH="$RELEASE_BASE/templates/current/ar.json"
    export BOT_TEMPLATE_PATH
  fi
fi

cd "$APP_DIR"
exec "$NODE" src/index.js
