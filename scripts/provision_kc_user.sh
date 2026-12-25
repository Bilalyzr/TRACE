#!/usr/bin/env bash
# Provision a TRACE login user in the Keycloak 'trace' realm (dev only).
set -euo pipefail
KC="http://localhost:18180"
ADMIN_USER="${KEYCLOAK_ADMIN:-trace-kc-admin}"
ADMIN_PASS="${KEYCLOAK_ADMIN_PASSWORD:-CHANGE_ME_KEYCLOAK_ADMIN_PASSWORD}"
U_NAME="${TRACE_DEV_OFFICER_USER:-officer.chennai}"
U_PASS="${TRACE_DEV_OFFICER_PASSWORD:-CHANGE_ME_DEV_OFFICER_PASSWORD}"
U_ROLE="supervisor"
U_UNIT="cyber-chennai"
U_DIST="chennai"

echo "Waiting for Keycloak at $KC ..."
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w "%{http_code}" -m 4 "$KC/realms/trace/.well-known/openid-configuration" || echo 000)
  if [ "$code" = "200" ]; then echo "Keycloak ready (realm trace up)."; break; fi
  sleep 3
  if [ "$i" = "60" ]; then echo "TIMEOUT waiting for Keycloak"; exit 1; fi
done

echo "Fetching admin token ..."
TOK=$(curl -s -m 10 -X POST "$KC/realms/master/protocol/openid-connect/token" \
  -d "client_id=admin-cli" -d "username=$ADMIN_USER" -d "password=$ADMIN_PASS" \
  -d "grant_type=password" | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
if [ -z "$TOK" ]; then echo "FAILED to get admin token"; exit 1; fi
echo "Admin token acquired."

# Create user (idempotent: ignore 409 conflict)
echo "Creating user $U_NAME ..."
curl -s -o /dev/null -w "create user -> %{http_code}\n" -X POST "$KC/admin/realms/trace/users" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"username\":\"$U_NAME\",\"enabled\":true,\"emailVerified\":true,\"firstName\":\"Officer\",\"lastName\":\"Chennai\",\"attributes\":{\"unit\":[\"$U_UNIT\"],\"district\":[\"$U_DIST\"]}}" || true

KC_UID=$(curl -s -m 10 "$KC/admin/realms/trace/users?username=$U_NAME&exact=true" \
  -H "Authorization: Bearer $TOK" | python -c "import sys,json;u=json.load(sys.stdin);print(u[0]['id'] if u else '')")
echo "User id: $KC_UID"
[ -z "$KC_UID" ] && { echo "no user id"; exit 1; }

# Ensure attributes set (in case user pre-existed)
curl -s -o /dev/null -w "set attrs -> %{http_code}\n" -X PUT "$KC/admin/realms/trace/users/$KC_UID" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"attributes\":{\"unit\":[\"$U_UNIT\"],\"district\":[\"$U_DIST\"]}}"

# Set password (non-temporary)
curl -s -o /dev/null -w "set password -> %{http_code}\n" -X PUT "$KC/admin/realms/trace/users/$KC_UID/reset-password" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"type\":\"password\",\"value\":\"$U_PASS\",\"temporary\":false}"

# Assign realm role
ROLE=$(curl -s -m 10 "$KC/admin/realms/trace/roles/$U_ROLE" -H "Authorization: Bearer $TOK")
RID=$(echo "$ROLE" | python -c "import sys,json;r=json.load(sys.stdin);print(r.get('id',''))")
curl -s -o /dev/null -w "assign role -> %{http_code}\n" -X POST "$KC/admin/realms/trace/users/$KC_UID/role-mappings/realm" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "[{\"id\":\"$RID\",\"name\":\"$U_ROLE\"}]"

echo ""
echo "============================================"
echo " Keycloak login ready:"
echo "   user: $U_NAME"
echo "   pass: $U_PASS"
echo "   role: $U_ROLE   scope: $U_UNIT / $U_DIST"
echo "============================================"
