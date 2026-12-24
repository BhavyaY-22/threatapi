#!/usr/bin/env bash
# Attacks the running API with real Keycloak tokens and checks each answer.
# Needs: docker compose up, and the API running with the "local" profile.
set -euo pipefail
cd "$(dirname "$0")/.."

api="${API_URL:-http://localhost:8080}"
keycloak="${KEYCLOAK_URL:-http://localhost:8081}"
failed=0

# shellcheck source=/dev/null
source .env

login() {
  curl -sSf "$keycloak/realms/threatapi/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=threatapi-local-cli \
    --data-urlencode "username=$1" --data-urlencode "password=$2" | jq -r .access_token
}

# expect <status> <description> <curl arguments...>
expect() {
  local want="$1" what="$2" got
  shift 2
  got="$(curl -sS -o /dev/null -w '%{http_code}' "$@")"
  if [[ "$got" == "$want" ]]; then
    printf 'PASS  %s  %s\n' "$got" "$what"
  else
    printf 'FAIL  %s  %s (expected %s)\n' "$got" "$what" "$want"
    failed=1
  fi
}

alice="Authorization: Bearer $(login alice "$ALICE_PASSWORD")"
bob="Authorization: Bearer $(login bob "$BOB_PASSWORD")"
admin="Authorization: Bearer $(login admin "$ADMIN_PASSWORD")"

id="$(curl -sSf "$api/api/documents" -H "$alice" -H 'Content-Type: application/json' \
  -d '{"title": "Salary", "content": "for my eyes only"}' | jq -r .id)"
echo "Alice created document $id"

expect 401 "T01  no token"                        "$api/api/documents/$id"
expect 200 "T07  Alice reads her own document"    "$api/api/documents/$id" -H "$alice"
expect 404 "T07  Bob tries to read it"            "$api/api/documents/$id" -H "$bob"
expect 404 "T07  the admin tries to read it"      "$api/api/documents/$id" -H "$admin"
expect 403 "T11  Bob tries to delete it"          -X DELETE "$api/api/documents/$id" -H "$bob"
expect 400 "T10  asking for 1000 documents"       "$api/api/documents?size=1000" -H "$alice"
expect 204 "T11  the admin deletes it"            -X DELETE "$api/api/documents/$id" -H "$admin"

exit "$failed"
