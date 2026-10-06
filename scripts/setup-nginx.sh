#!/usr/bin/env bash
# Links nginx/ddos-lab.conf into Homebrew nginx's servers/ directory and
# reloads (or starts) nginx. Idempotent - safe to re-run after editing the
# conf file.
set -euo pipefail
cd "$(dirname "$0")/.."

NGINX_PREFIX="$(brew --prefix nginx 2>/dev/null || echo /opt/homebrew/opt/nginx)"
SERVERS_DIR="$(dirname "$(brew --prefix nginx)")/../etc/nginx/servers"
SERVERS_DIR="/opt/homebrew/etc/nginx/servers"
NGINX_BIN="$NGINX_PREFIX/bin/nginx"

mkdir -p "$SERVERS_DIR"
ln -sf "$(pwd)/nginx/ddos-lab.conf" "$SERVERS_DIR/ddos-lab.conf"
echo "Linked nginx/ddos-lab.conf -> $SERVERS_DIR/ddos-lab.conf"

if [ ! -f certs/server.crt ]; then
  echo "No TLS cert found - generating one..."
  ./scripts/gen-certs.sh
fi

echo "Testing nginx config..."
"$NGINX_BIN" -t

if pgrep -x nginx >/dev/null 2>&1; then
  echo "nginx already running - reloading..."
  "$NGINX_BIN" -s reload
else
  echo "Starting nginx..."
  "$NGINX_BIN"
fi

echo "nginx is up: http://localhost:8080  https://localhost:8443"
