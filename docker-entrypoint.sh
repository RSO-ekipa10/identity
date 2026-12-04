#!/bin/bash
# Refuses to start Keycloak unless every setting of the server and the realm file is there: an unset variable would
# otherwise be imported as the literal text "${NAME}", e.g. as a client secret or a password.
set -euo pipefail

required=(
  KC_DB_URL
  KC_DB_USERNAME
  KC_DB_PASSWORD
  KC_HOSTNAME
  KC_BOOTSTRAP_ADMIN_USERNAME
  KC_BOOTSTRAP_ADMIN_PASSWORD
  CHANCE_WEB_URL
  TENANTS_CLIENT_SECRET
  PAYMENTS_CLIENT_SECRET
  MARKET_MAKER_CLIENT_SECRET
  MARKETS_CLIENT_SECRET
  TENANTS_MARKETS_CLIENT_SECRET
  PLATFORM_ADMIN_USERNAME
  PLATFORM_ADMIN_PASSWORD
)

missing=()
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then missing+=("$name"); fi
done
if (( ${#missing[@]} > 0 )); then
  echo "identity: missing settings: ${missing[*]}" >&2
  exit 64
fi

# The realm is imported on the first start only; an existing realm is left as it is.
exec /opt/keycloak/bin/kc.sh "$@"
