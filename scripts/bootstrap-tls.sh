#!/usr/bin/env bash
# One-off: obtain the TLS certificate for acme2certifier itself and install it
# where the acme2certifier image picks it up. Renewal is then done by the
# "tls" service, which reloads nginx through the shared PID namespace.
set -euo pipefail
cd "$(dirname "$0")/.."

docker compose up -d acme2certifier tls

docker compose exec tls sh -euc '
  [ -n "${ACCOUNT_EMAIL:-}" ] && acme.sh --register-account --server "$UPSTREAM_CA" -m "$ACCOUNT_EMAIL"
  acme.sh --issue --server "$UPSTREAM_CA" \
    -d "$ACME_SERVER_NAME" \
    --dns "$ALIAS_DNS_PLUGIN" \
    --domain-alias "$ACME_SERVER_NAME.$ALIAS_ZONE" || [ $? -eq 2 ]  # 2 = not due for renewal
  acme.sh --install-cert --ecc -d "$ACME_SERVER_NAME" \
    --fullchain-file /a2c/acme2certifier_cert.pem \
    --key-file /a2c/acme2certifier_key.pem \
    --reloadcmd "pkill -HUP -o -x nginx"
'

# The image enables its HTTPS server only at startup, when both files exist.
docker compose restart acme2certifier
echo "Done: the ACME directory is https://<ACME_SERVER_NAME>/directory"
