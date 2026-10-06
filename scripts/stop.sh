#!/usr/bin/env bash
# Stops nginx and kills any running target server / attacker processes.
set -euo pipefail

NGINX_BIN="/opt/homebrew/opt/nginx/bin/nginx"
if pgrep -x nginx >/dev/null 2>&1; then
  "$NGINX_BIN" -s stop || true
  echo "nginx stopped."
fi

pkill -f "server/src/index.js" 2>/dev/null && echo "target server stopped." || echo "target server was not running."
pkill -f "attacker/attack.js" 2>/dev/null && echo "attacker processes stopped." || true
