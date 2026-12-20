param(
    [string]$EnvFile = ".env"
)

$ErrorActionPreference = "Stop"
$ComposeFile = "deploy/compose/docker-compose.yml"

if (-not (Test-Path $EnvFile)) {
    Write-Error "Env file '$EnvFile' not found. Copy .env.example to .env first."
}

Write-Host "[1/6] Validating docker compose config..."
docker compose -f $ComposeFile --env-file $EnvFile config | Out-Null

Write-Host "[2/6] Checking PostgreSQL extensions (vector, pg_trgm, pgcrypto)..."
$envMap = @{}
Get-Content $EnvFile | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        $envMap[$matches[1].Trim()] = $matches[2].Trim()
    }
}
$pgUser = $envMap["POSTGRES_USER"]
$pgDb = $envMap["POSTGRES_DB"]
$natsAdminPass = $envMap["NATS_ADMIN_PASSWORD"]

$exts = docker compose -f $ComposeFile --env-file $EnvFile exec -T postgres `
    psql -U $pgUser -d $pgDb -tAc "SELECT extname FROM pg_extension WHERE extname IN ('vector','pg_trgm','pgcrypto') ORDER BY extname;"
$extList = ($exts -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ","
if ($extList -ne "pg_trgm,pgcrypto,vector") {
    throw "Expected Postgres extensions pg_trgm,pgcrypto,vector; got '$extList'"
}
Write-Host "  OK: Postgres extensions = $extList"

Write-Host "[3/6] Checking NATS JetStream streams..."
$streams = @("COLLECT_REQUEST", "COLLECT_RESULT", "ENRICH_REQUEST", "ENRICH_RESULT")
foreach ($s in $streams) {
    docker compose -f $ComposeFile --env-file $EnvFile run --rm --no-deps --entrypoint sh nats-init `
        -c "nats --server=nats://nats_admin:$natsAdminPass@nats:4222 stream info $s >/dev/null"
    if ($LASTEXITCODE -ne 0) { throw "NATS stream $s missing" }
}
Write-Host "  OK: All 4 JetStream streams present"

Write-Host "[4/6] Checking OPA health (core-net)..."
docker compose -f $ComposeFile --env-file $EnvFile exec -T openbao `
    sh -c "wget -qO- http://opa:8181/health >/dev/null"
if ($LASTEXITCODE -ne 0) { throw "OPA health failed" }
Write-Host "  OK: OPA /health -> 200"

Write-Host "[5/6] Checking Keycloak health and trace realm (core-net)..."
$kcReady = $false
for ($i = 0; $i -lt 24; $i++) {
    docker compose -f $ComposeFile --env-file $EnvFile exec -T openbao `
        sh -c "wget -qO- http://keycloak:9000/health/ready >/dev/null 2>&1 && wget -qO- http://keycloak:8080/realms/trace >/dev/null 2>&1"
    if ($LASTEXITCODE -eq 0) {
        $kcReady = $true
        break
    }
    Start-Sleep -Seconds 5
}
if (-not $kcReady) { throw "Keycloak health or trace realm did not become ready in time" }
Write-Host "  OK: Keycloak /health/ready & /realms/trace -> 200"

Write-Host "[6/6] Checking HTTP 200 from all 14 Scam Range sites (16 routes) + zone isolation..."
$pyCheck = @'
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
'@
$pyCheck | docker compose -f $ComposeFile --env-file $EnvFile exec -T scam-range python -
if ($LASTEXITCODE -ne 0) { throw "Scam Range endpoint check failed" }

# Verify Core Zone cannot reach Enclave scam-range
docker compose -f $ComposeFile --env-file $EnvFile exec -T openbao `
    sh -c "wget -T 2 -qO- http://scam-range:8099/healthz >/dev/null 2>&1"
if ($LASTEXITCODE -eq 0) { throw "ISOLATION BREACH: core-net reached scam-range!" }
Write-Host "  OK: Split-zone isolation confirmed (core-net cannot reach scam-range)"
Write-Host "PHASE 0 SMOKE GATE PASSED."
