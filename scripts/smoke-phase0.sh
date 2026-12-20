#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${1:-.env}"
COMPOSE_FILE="deploy/compose/docker-compose.yml"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Env file '$ENV_FILE' not found. Copy .env.example to .env first." >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

echo "[1/6] Validating docker compose config..."
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config >/dev/null

echo "[2/6] Checking PostgreSQL extensions (vector, pg_trgm, pgcrypto)..."
EXTS=$(docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc \
  "SELECT extname FROM pg_extension WHERE extname IN ('vector','pg_trgm','pgcrypto') ORDER BY extname;" | tr '\n' ',' | sed 's/,$//')
if [[ "$EXTS" != "pg_trgm,pgcrypto,vector" ]]; then
  echo "Expected pg_trgm,pgcrypto,vector; got '$EXTS'" >&2
  exit 1
fi
echo "  OK: Postgres extensions = $EXTS"

echo "[3/6] Checking NATS JetStream streams..."
for s in COLLECT_REQUEST COLLECT_RESULT ENRICH_REQUEST ENRICH_RESULT; do
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" run --rm --no-deps --entrypoint sh nats-init \
    -c "nats --server=nats://nats_admin:${NATS_ADMIN_PASSWORD}@nats:4222 stream info $s >/dev/null"
done
echo "  OK: All 4 JetStream streams present"

echo "[4/6] Checking OPA health (core-net)..."
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T openbao \
  sh -c "wget -qO- http://opa:8181/health >/dev/null"
echo "  OK: OPA /health -> 200"

echo "[5/6] Checking Keycloak health and trace realm (core-net)..."
KC_READY=0
for _ in $(seq 1 24); do
  if docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T openbao \
    sh -c "wget -qO- http://keycloak:9000/health/ready >/dev/null 2>&1 && wget -qO- http://keycloak:8080/realms/trace >/dev/null 2>&1"; then
    KC_READY=1
    break
  fi
  sleep 5
done
if [[ "$KC_READY" -ne 1 ]]; then
  echo "Keycloak health or trace realm did not become ready in time" >&2
  exit 1
fi
echo "  OK: Keycloak /health/ready & /realms/trace -> 200"

echo "[6/6] Checking HTTP 200 from all 14 Scam Range sites (16 routes) + zone isolation..."
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T scam-range python -c '
import urllib.request
slugs = [
    "01-investment", "02-recruitment", "03-instant-loan", "04-customer-care",
    "05-govt-scheme", "06-upi-qr", "07-bank-image-ocr", "08-gift-cards",
    "09-crypto-only", "10-cloaked", "11-login-wall", "12-captcha-gate",
    "13-hostile-trap", "14-cluster-a", "14-cluster-b", "14-cluster-c",
]
for s in slugs:
    with urllib.request.urlopen(f"http://127.0.0.1:8099/sites/{s}", timeout=5) as r:
        assert r.status == 200, f"{s}: {r.status}"
print("ALL_14_SCAM_RANGE_SITES_OK")
'
if docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T openbao \
  sh -c "wget -T 2 -qO- http://scam-range:8099/healthz >/dev/null 2>&1"; then
  echo "ISOLATION BREACH: core-net reached scam-range!" >&2
  exit 1
fi
echo "  OK: Split-zone isolation confirmed (core-net cannot reach scam-range)"
echo "PHASE 0 SMOKE GATE PASSED."
