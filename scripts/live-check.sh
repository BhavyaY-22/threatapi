#!/usr/bin/env bash
# Attacks the deployed system through its public address and checks each answer.
# Usage: bash scripts/live-check.sh https://dxxxx.cloudfront.net
# Reads the demo passwords from Secrets Manager with your own AWS login.
set -euo pipefail

base="${1:?usage: live-check.sh https://dxxxx.cloudfront.net}"
base="${base%/}"
redirect="http://127.0.0.1/callback"
oidc="$base/realms/threatapi/protocol/openid-connect"
failed=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

passwords="${DEMO_PASSWORDS:-$(aws secretsmanager get-secret-value \
  --secret-id threatapi/demo-users --query SecretString --output text)}"
password() { jq -r --arg user "$1" '.[$user]' <<< "$passwords"; }

report() { # <ok?> <got> <description> <expected>
  if [[ "$1" == yes ]]; then
    printf 'PASS  %-4s %s\n' "$2" "$3"
  else
    printf 'FAIL  %-4s %s (expected %s)\n' "$2" "$3" "$4"
    failed=1
  fi
}

expect() { # <status> <description> <curl arguments...>
  local want="$1" what="$2" got ok=no
  shift 2
  got="$(curl -sS -o /dev/null -w '%{http_code}' --path-as-is "$@" || true)"
  [[ "$got" == "$want" ]] && ok=yes
  report "$ok" "$got" "$what" "$want"
}

random() { openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-43; }

# Logs in the way a browser app does: open the login page, submit the form, take
# the one-time code from the redirect. Prints the code, or nothing if refused.
login_code() { # <user> <password> <code challenge>
  local jar="$tmp/$1-$RANDOM.cookies" action
  action="$(curl -sS -c "$jar" -b "$jar" -G "$oidc/auth" \
    -d client_id=threatapi-demo -d response_type=code -d scope=openid \
    --data-urlencode "redirect_uri=$redirect" --data-urlencode "state=$(random)" \
    -d "code_challenge=$3" -d code_challenge_method=S256 |
    grep -oE 'action="[^"]+"' | head -n 1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g' || true)"
  [[ -n "$action" ]] || { echo "No login form found at $oidc/auth" >&2; return 1; }
  curl -sS -o /dev/null -D - -c "$jar" -b "$jar" "$action" \
    --data-urlencode "username=$1" --data-urlencode "password=$2" |
    tr -d '\r' | sed -nE 's/^[Ll]ocation: .*[?&]code=([^&]+).*/\1/p'
}

login() { # <user>  ->  access token
  local verifier challenge code
  verifier="$(random)"
  challenge="$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  code="$(login_code "$1" "$(password "$1")" "$challenge")"
  [[ -n "$code" ]] || { echo "Login failed for $1" >&2; return 1; }
  curl -sSf "$oidc/token" -d grant_type=authorization_code -d client_id=threatapi-demo \
    --data-urlencode "redirect_uri=$redirect" --data-urlencode "code=$code" \
    --data-urlencode "code_verifier=$verifier" | jq -r .access_token
}

echo "Target: $base"
alice_token="$(login alice)"; alice="Authorization: Bearer $alice_token"
bob_token="$(login bob)"; bob="Authorization: Bearer $bob_token"
admin_token="$(login admin)"; admin="Authorization: Bearer $admin_token"

id="$(curl -sSf "$base/api/documents" -H "$alice" -H 'Content-Type: application/json' \
  -d '{"title": "Salary", "content": "for my eyes only"}' | jq -r .id)"
doc="$base/api/documents/$id"
echo "Alice created document $id"

echo; echo "Identity and access"
expect 401 "T01  no token"                                "$doc"
expect 401 "T01  a token with a changed signature"        "$doc" -H "${alice%?????}AAAAA"
expect 200 "T07  Alice reads her own document"            "$doc" -H "$alice"
expect 404 "T07  Bob tries to read it"                    "$doc" -H "$bob"
expect 404 "T07  the admin tries to read it"              "$doc" -H "$admin"
expect 403 "T11  Bob tries to delete it"                  -X DELETE "$doc" -H "$bob"
expect 400 "T10  asking for 1000 documents"               "$base/api/documents?size=1000" -H "$alice"

echo; echo "Blocked at the edge"
expect 404 "T02  Keycloak admin console"                  "$base/admin/"
expect 404 "T02  Keycloak master realm"                   "$base/realms/master/protocol/openid-connect/auth"
expect 404 "T02  master realm through a path trick"       "$base/realms/threatapi/protocol/openid-connect/../../../master/protocol/openid-connect/auth"
expect 404 "T02  the same trick, encoded"                 "$base/realms/threatapi/protocol/openid-connect/%2e%2e/%2e%2e/%2e%2e/master/protocol/openid-connect/auth"
expect 404 "T02  health endpoint"                         "$base/actuator/health"

echo; echo "Password login shortcut"
expect 400 "T02  direct password login is switched off"   "$oidc/token" -d grant_type=password \
  -d client_id=threatapi-demo -d username=alice --data-urlencode "password=$(password alice)"
expect 400 "T02  also for Keycloak's built-in client"     "$oidc/token" -d grant_type=password \
  -d client_id=admin-cli -d username=alice --data-urlencode "password=$(password alice)"

echo; echo "Caching"
for attempt in 1 2 3; do
  curl -sSf -o /dev/null -D "$tmp/headers" "$doc" -H "$alice"
  if grep -qiE '^x-cache: *(refresh)?hit' "$tmp/headers"; then
    report no hit "T13  Alice, request $attempt, served from cache" miss
  else
    report yes miss "T13  Alice, request $attempt, not served from cache"
  fi
done
expect 404 "T13  Bob asks for the same address right after" "$doc" -H "$bob"
expect 401 "T13  nobody asks for the same address"        "$doc"
no_store=no; grep -qiE '^cache-control:.*no-store' "$tmp/headers" && no_store=yes
report "$no_store" "$no_store" "T13  response says Cache-Control: no-store" yes

echo; echo "Transport"
case "$base" in
  https://*) expect 403 "T01  plain HTTP is refused, not redirected" "http://${base#https://}/api/documents" ;;
esac

echo; echo "Password guessing (locks Bob out for about a minute)"
for _ in 1 2 3 4 5 6; do login_code bob wrong-password "$(random)" > /dev/null; done
locked=no; [[ -z "$(login_code bob "$(password bob)" "$(random)")" ]] && locked=yes
report "$locked" "$locked" "T02  the correct password is refused during lockout" yes

echo
expect 204 "T11  the admin deletes the document"          -X DELETE "$doc" -H "$admin"

exit "$failed"
