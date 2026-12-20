.PHONY: help setup lint typecheck test compose-up compose-down scam-range-up scam-range-down smoke

COMPOSE_FILE := deploy/compose/docker-compose.yml
ENV_FILE := .env

help:
	@echo "TRACE Monorepo Targets:"
	@echo "  make setup          - Sync uv workspace with editable libs/*"
	@echo "  make lint           - Run ruff check and format check"
	@echo "  make typecheck      - Run mypy (strict on libs/*)"
	@echo "  make test           - Run pytest across workspace"
	@echo "  make compose-up     - Start Core Zone + Enclave infrastructure"
	@echo "  make compose-down   - Stop infrastructure stack"
	@echo "  make scam-range-up  - Start isolated Scam Range lab on enclave-net"
	@echo "  make smoke          - Run Phase 0 infrastructure & scam-range smoke test"

setup:
	uv sync --all-packages --all-groups

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy libs apps scam-range

test:
	uv run pytest

compose-up:
	docker compose -f $(COMPOSE_FILE) --env-file $(ENV_FILE) up -d

compose-down:
	docker compose -f $(COMPOSE_FILE) --env-file $(ENV_FILE) down

scam-range-up:
	docker compose -f $(COMPOSE_FILE) --env-file $(ENV_FILE) up -d --build scam-range

scam-range-down:
	docker compose -f $(COMPOSE_FILE) --env-file $(ENV_FILE) stop scam-range

smoke:
	pwsh -File scripts/smoke-phase0.ps1
