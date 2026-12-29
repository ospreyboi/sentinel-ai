.PHONY: simulate-web up down seed db dev-mcp dev-api dev-ui test test-int eval lint logs migrate admin security

up:        ## build + start the whole stack in Docker
	docker compose up --build -d
seed:      ## load synthetic data + policies (run after `up`)
	docker compose run --rm seed
down:
	docker compose down
logs:
	docker compose logs -f api mcp
db:        ## only Postgres (for running services from your shell while learning)
	docker compose up -d db
dev-mcp:   ## run MCP server from source (hot edit)
	python -m mcp_server.server
dev-api:
	uvicorn backend.main:app --reload --port 8000
dev-ui:    ## React console with hot reload on :8501 (proxies /api to :8000)
	cd frontend && npm install && npm run dev
migrate:   ## upgrade the schema (Docker); from source: python -m scripts.migrate
	docker compose run --rm migrate
admin:     ## create the first administrator (interactive, Docker)
	docker compose run --rm migrate python -m scripts.users create-admin
test:      ## unit + integration + security + migration tests (needs `make db`; uses sentinel_test)
	pytest -q
test-int:  ## end-to-end: real Postgres + MCP server + API as the restricted app account
	RUN_INTEGRATION=1 pytest tests/e2e -v
security:  ## static security checks
	bandit -q -r backend core mcp_server agent scripts ingestion -c pyproject.toml
	pip-audit -r requirements.txt --progress-spinner off
simulate-web:  ## send normal visits + a scanner burst to the local ingest endpoint
	python -m scripts.simulate_web_traffic
eval:
	EMBEDDING_BACKEND=hash python -m evaluation.metrics
lint:
	ruff check . && ruff format --check . && cd frontend && npm run typecheck
