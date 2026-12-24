#!/usr/bin/env bash
# Creates .env with random passwords for local development. Never overwrites it.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -e .env ]]; then
  echo ".env already exists, leaving it alone."
  exit 0
fi

umask 077
for name in DB_PASSWORD KC_ADMIN_PASSWORD ALICE_PASSWORD BOB_PASSWORD ADMIN_PASSWORD; do
  echo "$name=$(openssl rand -hex 16)"
done > .env
echo "Created .env with random passwords. It is git-ignored."
