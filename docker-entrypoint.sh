#!/bin/bash
# Refuses to start Keycloak unless every setting of the server and the realm file is there: an unset variable would
# otherwise be imported as the literal text "${NAME}", e.g. as a client secret or a password.
set -euo pipefail

# The mail login is required like the rest, also where the server takes none (SMTP_AUTH=false ignores it): left empty
# against a real relay, Keycloak would start, look healthy and fail at the first verification mail.
# The Google client exists only once somebody made it for a deploy; a machine without one sets two stand-ins, and
# Google then turns its button away while every other login works.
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
  PLATFORM_ADMIN_EMAIL
  SMTP_HOST
  SMTP_PORT
  SMTP_FROM
  SMTP_SSL
  SMTP_STARTTLS
  SMTP_AUTH
  SMTP_USER
  SMTP_PASSWORD
  GOOGLE_CLIENT_ID
  GOOGLE_CLIENT_SECRET
)

refuse() {
  echo "identity: $1" >&2
  exit 64
}

missing=()
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then missing+=("$name"); fi
done
if (( ${#missing[@]} > 0 )); then refuse "missing settings: ${missing[*]}"; fi

# Keycloak takes all of these at start and fails only when it sends the first mail, so they are checked here.
# Only the exact string "true" switches something on: "yes" or "TRUE" would turn TLS or the login off without a word.
for name in SMTP_SSL SMTP_STARTTLS SMTP_AUTH; do
  if [[ "${!name}" != "true" && "${!name}" != "false" ]]; then refuse "$name must be true or false"; fi
done
if [[ ! "$SMTP_PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$SMTP_PORT < 1 || 10#$SMTP_PORT > 65535 )); then
  refuse "SMTP_PORT must be a port from 1 to 65535"
fi
address='^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
# The address alone: the display name is fixed in the realm (fromDisplayName).
if [[ ! "$SMTP_FROM" =~ $address ]]; then
  refuse "SMTP_FROM must be an address alone, such as no-reply@example.com"
fi
# Imported as verified, so no mail ever tests it: a typo here shows only when the admin needs a mail.
if [[ ! "$PLATFORM_ADMIN_EMAIL" =~ $address ]]; then
  refuse "PLATFORM_ADMIN_EMAIL must be an address alone, such as platform-admin@example.com"
fi
# The user profile's pattern for user names; the import does not apply the profile. Addresses sign in too, so an
# address as the admin's name would be taken: its owner's sign-up is refused as an existing account.
user_name='^[^@]+$'
if [[ ! "$PLATFORM_ADMIN_USERNAME" =~ $user_name ]]; then
  refuse "PLATFORM_ADMIN_USERNAME must be a name without @, such as platform-admin"
fi
# The relay's password never goes over a plain connection: TLS from the start (usually 465) or STARTTLS (587).
if [[ "$SMTP_AUTH" == "true" && "$SMTP_SSL" != "true" && "$SMTP_STARTTLS" != "true" ]]; then
  refuse "SMTP_AUTH=true needs SMTP_SSL=true or SMTP_STARTTLS=true"
fi
if [[ "$SMTP_SSL" == "true" && "$SMTP_STARTTLS" == "true" ]]; then
  refuse "SMTP_SSL and SMTP_STARTTLS are both true: choose one"
fi

# The realm is imported on the first start only; an existing realm is left as it is.
exec /opt/keycloak/bin/kc.sh "$@"
