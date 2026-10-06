#!/usr/bin/env bash
# Generates a self-signed TLS 1.3-capable certificate for localhost, used by
# both the Node HTTPS listener (server/src/index.js) and nginx's :8443
# server block. Not for anything but local lab use.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p certs
openssl req -x509 -nodes -newkey rsa:2048 \
  -keyout certs/server.key \
  -out certs/server.crt \
  -days 825 \
  -subj "/C=US/ST=Lab/L=Localhost/O=DDoS Lab/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

chmod 600 certs/server.key
echo "Wrote certs/server.key and certs/server.crt (valid 825 days, CN=localhost)."
