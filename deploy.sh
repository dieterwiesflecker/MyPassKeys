#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# MyPassKeys single-server deploy helper.
#
# Server-specific settings are read from a gitignored `deploy.env` next to this
# script (copy deploy.env.example → deploy.env). Nothing here is committed with
# your real host or domain in it.
#
# Usage:
#   ./deploy.sh              Build the image locally and deploy everything.
#   ./deploy.sh restart      Recreate the app container so it re-reads .env (no rebuild).
#   ./deploy.sh rotate-kek   Start a key-encryption-key rotation (see DEPLOYMENT.md).
#   ./deploy.sh retire-kek   Finish a rotation by dropping the previous KEK.
#   ./deploy.sh sync-db-pw   Reset the Postgres role password to match .env.
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Load server config ---
if [ -f "$SCRIPT_DIR/deploy.env" ]; then
  # shellcheck disable=SC1091
  source "$SCRIPT_DIR/deploy.env"
fi

: "${SERVER:?Set SERVER (e.g. root@your.server.ip) in deploy.env}"
: "${REMOTE_DIR:=/opt/mypasskeys}"
: "${AUTH_DOMAIN:?Set AUTH_DOMAIN (e.g. auth.example.com) in deploy.env}"

COMPOSE="docker compose -f compose.yaml -f compose.prod.yaml"

usage() {
  sed -n '3,16p' "$SCRIPT_DIR/deploy.sh" | sed 's/^# \{0,1\}//'
}

# --- Restart just the app container so it re-reads the .env (KEK changes need no rebuild) ---
restart_app() {
  echo "=== Restarting mypasskeys to apply .env ==="
  ssh "$SERVER" "cd $REMOTE_DIR && $COMPOSE up -d --force-recreate --no-deps mypasskeys"
}

rotate_kek() {
  echo "=== Rotating KEK on $SERVER ==="
  ssh "$SERVER" "cd $REMOTE_DIR && umask 077 && \
    OLD=\$(grep '^KEY_ENCRYPTION_KEY=' .env | head -1 | cut -d= -f2-) && \
    if [ -z \"\$OLD\" ]; then echo 'ERROR: no KEY_ENCRYPTION_KEY in .env yet — run a normal deploy first.'; exit 1; fi && \
    NEW=\$(openssl rand -base64 32) && \
    { grep -v -e '^KEY_ENCRYPTION_KEY=' -e '^PREVIOUS_KEY_ENCRYPTION_KEY=' .env; \
      echo \"PREVIOUS_KEY_ENCRYPTION_KEY=\$OLD\"; \
      echo \"KEY_ENCRYPTION_KEY=\$NEW\"; } > .env.tmp && mv .env.tmp .env && \
    echo 'Updated .env: previous <- old current, current <- freshly generated key.'"

  restart_app

  cat <<NEXT

=== KEK rotation applied ===
The app restarted and its startup migration is re-encrypting signing keys and re-sealing documents
under the NEW key (old blobs are read via the previous key, still present).

Next steps:
  1. As a management-tenant tenantadmin, call:  POST https://$AUTH_DOMAIN/admin/rekey
     Confirm the response shows  "fullyOnCurrentKey": true  with every count 0.
  2. Then retire the old key:  ./deploy.sh retire-kek
NEXT
}

retire_kek() {
  HAS_PREV=$(ssh "$SERVER" "grep -c '^PREVIOUS_KEY_ENCRYPTION_KEY=..*' $REMOTE_DIR/.env || true")
  if [ "${HAS_PREV:-0}" = "0" ]; then
    echo "Nothing to retire: PREVIOUS_KEY_ENCRYPTION_KEY is not set in the server's .env."
    exit 0
  fi

  if [ "${FORCE:-0}" != "1" ]; then
    echo "This removes the PREVIOUS key-encryption key. Any data still encrypted under it becomes"
    echo "UNRECOVERABLE. Only proceed if POST /admin/rekey reported \"fullyOnCurrentKey\": true."
    read -r -p "Retire the previous KEK now? [y/N] " reply
    case "$reply" in
      y|Y) ;;
      *) echo "Aborted."; exit 1 ;;
    esac
  fi

  echo "=== Retiring previous KEK on $SERVER ==="
  ssh "$SERVER" "cd $REMOTE_DIR && umask 077 && \
    grep -v '^PREVIOUS_KEY_ENCRYPTION_KEY=' .env > .env.tmp && mv .env.tmp .env && \
    echo 'Removed PREVIOUS_KEY_ENCRYPTION_KEY from .env.'"

  restart_app
  echo ""
  echo "=== Previous KEK retired. Rotation complete. ==="
}

# --- Re-sync the DB role password to whatever POSTGRES_PASSWORD is now in the server .env ---
# Postgres only honours POSTGRES_PASSWORD when it initialises an EMPTY data volume; on an
# existing volume the stored password wins and env changes are ignored. So rotating
# POSTGRES_PASSWORD in .env alone would leave the app authenticating with the new password
# against a DB that still expects the old one → "password authentication failed", and the
# db healthcheck (pg_isready, which doesn't authenticate) would still report healthy, hiding it.
# This resets the role password to match .env. It connects over the container's LOCAL UNIX
# SOCKET, which the official postgres image trusts without a password, so it works even when
# the currently-stored password no longer matches .env. The password is passed via the
# container's own env (never on a command line) and quoted by psql's :'pw', so any characters
# are safe. Idempotent: on a fresh volume it just sets the password to the value it already has.
sync_db_password() {
  echo "=== Syncing Postgres role password to .env value ==="
  ssh "$SERVER" bash -s -- "$REMOTE_DIR" <<'REMOTE'
set -euo pipefail
cd "$1"
COMPOSE="docker compose -f compose.yaml -f compose.prod.yaml"

# Every `exec` below needs </dev/null: this script itself arrives on stdin, and `exec -T` would
# otherwise swallow the remaining lines, silently skipping the password reset.

# Wait for Postgres to accept connections (pg_isready needs no password).
for i in $(seq 1 30); do
  if $COMPOSE exec -T db sh -c 'pg_isready -q -U "$POSTGRES_USER"' </dev/null 2>/dev/null; then
    break
  fi
  if [ "$i" = 30 ]; then echo "ERROR: Postgres did not become ready in time." >&2; exit 1; fi
  sleep 2
done

# Feed the ALTER via stdin (NOT -c): psql only performs :'pw' variable interpolation on
# stdin/-f input, not on -c strings. Interpolation quotes the password safely for any characters.
$COMPOSE exec -T db sh -c '
  printf "%s\n" "ALTER USER \"$POSTGRES_USER\" WITH PASSWORD :'"'"'pw'"'"';" \
    | psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v pw="$POSTGRES_PASSWORD"
' </dev/null >/dev/null
echo "Postgres role password now matches .env."
REMOTE
}

full_deploy() {
  echo "=== Building mypasskeys image locally ==="
  docker compose build --pull mypasskeys

  echo "=== Saving mypasskeys image to tarball ==="
  docker save mypasskeys | gzip > /tmp/mypasskeys.tar.gz

  echo "=== Uploading to server ==="
  ssh "$SERVER" "mkdir -p $REMOTE_DIR"
  scp /tmp/mypasskeys.tar.gz "$SERVER:$REMOTE_DIR/"
  scp compose.yaml compose.prod.yaml "$SERVER:$REMOTE_DIR/"

  echo "=== Ensuring .env exists on the server ==="
  ssh "$SERVER" "test -f $REMOTE_DIR/.env || { echo 'ERROR: $REMOTE_DIR/.env not found. Copy .env.example to the server as .env and fill it in.'; exit 1; }"

  # The app refuses to start without a KEK; generate one on the server if the operator forgot.
  echo "=== Ensuring KEY_ENCRYPTION_KEY is set ==="
  ssh "$SERVER" "grep -q '^KEY_ENCRYPTION_KEY=..*' $REMOTE_DIR/.env || { umask 077; echo \"KEY_ENCRYPTION_KEY=\$(openssl rand -base64 32)\" >> $REMOTE_DIR/.env; echo 'Generated new KEY_ENCRYPTION_KEY in .env'; }"

  # Pre-flight the server .env so a missing value can't silently break the deploy. The infra/identity
  # keys hard-fail (compose can't run without them); Resend is a warning (email is optional, but a
  # missing/placeholder from-address means Resend rejects every send). Sent over stdin so nothing
  # expands locally; $1 is the remote dir.
  echo "=== Validating server .env ==="
  ssh "$SERVER" bash -s -- "$REMOTE_DIR" <<'PREFLIGHT'
    set -euo pipefail
    ENV="$1/.env"
    val() { grep -m1 "^$1=" "$ENV" | cut -d= -f2- || true; }
    missing=0
    for k in POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD REDIS_PASSWORD \
             DEPLOYMENT_HOST ISSUER_BASE_URL BOOTSTRAP_OWNER_EMAIL KEY_ENCRYPTION_KEY; do
      if [ -z "$(val "$k")" ]; then echo "ERROR: $k is missing or empty in .env"; missing=1; fi
    done
    [ "$missing" -eq 0 ] || { echo "Aborting: fill the missing values in $ENV and re-run."; exit 1; }

    # Email (Resend) — warn, don't block. A missing key means codes are logged not sent; a missing or
    # placeholder from-address means Resend rejects the send (unverified domain).
    [ -n "$(val RESEND_API_KEY)" ] || echo "WARNING: RESEND_API_KEY is empty — verification emails will NOT be sent (codes are logged only)."
    from="$(val RESEND_FROM_EMAIL)"
    if [ -z "$from" ] || [ "$from" = "noreply@example.com" ]; then
      echo "WARNING: RESEND_FROM_EMAIL is missing or still the noreply@example.com placeholder — Resend will REJECT sends from an unverified domain. Set it to an address on a domain you verified in Resend."
    fi
PREFLIGHT

  echo "=== Loading image on server ==="
  ssh "$SERVER" "cd $REMOTE_DIR && docker load < mypasskeys.tar.gz && rm mypasskeys.tar.gz"

  echo "=== Pulling db + redis images on server ==="
  ssh "$SERVER" "cd $REMOTE_DIR && $COMPOSE pull db redis"

  echo "=== Starting database + redis ==="
  ssh "$SERVER" "cd $REMOTE_DIR && $COMPOSE up -d --force-recreate db redis"

  # Make the running DB's role password match .env BEFORE the app starts, so a rotated
  # POSTGRES_PASSWORD can't lock the app out. (Redis needs no equivalent: it re-reads
  # --requirepass from .env on every restart, so server and client can't drift apart.)
  sync_db_password

  echo "=== Starting application ==="
  ssh "$SERVER" "cd $REMOTE_DIR && $COMPOSE up -d --force-recreate mypasskeys"

  # Reclaim disk: each deploy loads a fresh image and rebuilds, leaving the previous images
  # dangling plus build cache behind — left unpruned this eventually fills the disk and Postgres
  # fails with "No space left on device". The running stack's images are in use, so -a is safe;
  # volumes are never touched.
  echo "=== Reclaiming Docker disk on server ==="
  ssh "$SERVER" "docker image prune -af >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1; echo -n 'Free space: '; df -h / | awk 'NR==2{print \$4\" (\"\$5\" used)\"}'"

  rm -f /tmp/mypasskeys.tar.gz

  echo "=== Verifying ==="
  ssh "$SERVER" "cd $REMOTE_DIR && $COMPOSE ps"
  sleep 5
  curl -sf -o /dev/null -w "$AUTH_DOMAIN: HTTP %{http_code}\n" \
    "https://$AUTH_DOMAIN/.well-known/jwks.json" || echo "$AUTH_DOMAIN: (jwks needs a tenant/Origin — non-fatal)"
  echo "=== Deploy complete ==="
}

case "${1:-deploy}" in
  deploy)     full_deploy ;;
  restart)    restart_app ;;
  rotate-kek) rotate_kek ;;
  retire-kek) retire_kek ;;
  sync-db-pw) sync_db_password ;;
  -h|--help|help) usage ;;
  *) echo "Unknown command: $1"; echo ""; usage; exit 1 ;;
esac
