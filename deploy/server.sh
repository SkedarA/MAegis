#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ "${1:-}" = init ]; then
  umask 077
  set -C
  python3 -c 'import secrets
print("MAEGIS_API_KEY=" + secrets.token_hex(32))
print("MAEGIS_OWNER_EMAIL=owner@desktop.local")
print("MAEGIS_OWNER_PASSWORD=" + secrets.token_hex(24))' > .env.server
  echo 'Store the generated owner password in your password manager.'
  exit 0
fi
exec docker compose -p maegis-server --env-file .env.server -f desktop/compose.yaml -f deploy/compose.server.yaml "$@"
