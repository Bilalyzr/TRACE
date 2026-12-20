param(
    [Parameter(Position = 0)]
    [ValidateSet("help", "setup", "lint", "typecheck", "test", "compose-up", "compose-down", "scam-range-up", "scam-range-down", "smoke")]
    [string]$Task = "help"
)

$ErrorActionPreference = "Stop"
$ComposeFile = "deploy/compose/docker-compose.yml"
$EnvFile = ".env"

switch ($Task) {
    "help" {
        Write-Host "TRACE Monorepo Task Runner (Windows PowerShell)"
        Write-Host "Usage: .\scripts\task.ps1 <task>"
        Write-Host "Tasks: setup, lint, typecheck, test, compose-up, compose-down, scam-range-up, scam-range-down, smoke"
    }
    "setup" { uv sync --all-packages --all-groups }
    "lint" {
        uv run ruff check .
        uv run ruff format --check .
    }
    "typecheck" { uv run mypy libs apps scam-range }
    "test" { uv run pytest }
    "compose-up" { docker compose -f $ComposeFile --env-file $EnvFile up -d }
    "compose-down" { docker compose -f $ComposeFile --env-file $EnvFile down }
    "scam-range-up" { docker compose -f $ComposeFile --env-file $EnvFile up -d --build scam-range }
    "scam-range-down" { docker compose -f $ComposeFile --env-file $EnvFile stop scam-range }
    "smoke" { & "$PSScriptRoot\smoke-phase0.ps1" }
}
