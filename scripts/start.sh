#!/usr/bin/env bash
# Brings up the whole lab: nginx front door + Node target server.
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/setup-nginx.sh

echo ""
echo "Starting target server (Ctrl+C to stop)..."
cd server
if [ ! -d node_modules ]; then
  npm install
fi
exec npm start
