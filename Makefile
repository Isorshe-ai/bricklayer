COMPOSE ?= docker compose

.PHONY: up down build test migrate backup restore logs smoke integration

up:
	$(COMPOSE) up --build -d

down:
	$(COMPOSE) down

build:
	$(COMPOSE) build

test:
	(cd backend && go test ./...)
	(cd agent && go test ./...)
	(cd web && npm ci && npm run build)

migrate:
	./scripts/migrate.sh

backup:
	./scripts/backup.sh

restore:
	./scripts/restore.sh $(FILE)

logs:
	$(COMPOSE) logs --tail=200 -f

smoke:
	./scripts/smoke.sh

integration:
	./tests/integration.sh
