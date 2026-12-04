#!/usr/bin/env sh
# Generates .env with cryptographically random local secrets. Does not overwrite unless --force.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
ENV_FILE="$ROOT/.env"

if [ -f "$ENV_FILE" ] && [ "${1:-}" != "--force" ]; then
  echo ".env already exists. Use --force to regenerate (this invalidates existing DB volume credentials)."
  exit 0
fi

PG_PASSWORD=$(openssl rand -hex 32)      # 256 bits, URL-safe
JWT_SECRET=$(openssl rand -base64 48)    # 384 bits
TOTP_KEY=$(openssl rand -base64 32)      # AES-256 key for sealed TOTP secrets
DEMO_PASS="Demo-$(openssl rand -hex 8)"  # local-only demo accounts

umask 077
cat > "$ENV_FILE" <<EOF
POSTGRES_DB=ifms
POSTGRES_USER=ifms
POSTGRES_PASSWORD=$PG_PASSWORD
JWT_SECRET=$JWT_SECRET
IFMS_TOTP_KEY=$TOTP_KEY
SEED_DEMO_PASSWORD=$DEMO_PASS
RUST_LOG=info
EOF
echo "Created $ENV_FILE"
echo "Demo accounts password (local only): $DEMO_PASS"
