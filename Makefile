APP_NAME := api
BUILD_DIR := bin
COMPOSE := docker compose -f deploy/compose/docker-compose.yml
DEV_DATABASE_URL ?= postgres://cerberus:dev@localhost:5432/cerberus?sslmode=disable

.PHONY: all build run test test-short fmt vet lint tidy clean help sqlc migrate migrate-down migrate-status psql up down logs dev proto

all: build

build:
	mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/api

run:
	go run ./cmd/api

test:
	go test -race ./...

test-short:
	go test -short ./...

sqlc:
	sqlc generate

proto:
	buf lint
	buf format -w
	buf generate

migrate:
	DATABASE_URL="$(DEV_DATABASE_URL)" go run ./cmd/migrate up

migrate-down:
	DATABASE_URL="$(DEV_DATABASE_URL)" go run ./cmd/migrate down

migrate-status:
	DATABASE_URL="$(DEV_DATABASE_URL)" go run ./cmd/migrate status

psql:
	$(COMPOSE) exec postgres psql -U cerberus -d cerberus

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f

# One command for a new teammate: start everything, migrate, tail logs.
dev:
	$(COMPOSE) up -d --build --wait postgres
	$(MAKE) migrate
	$(COMPOSE) up -d --build api
	$(COMPOSE) logs -f api

fmt:
	gofmt -w .

vet:
	go vet ./...

lint:
	golangci-lint run

tidy:
	go mod tidy

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "Available targets:"
	@echo "  make build  - Build the API binary"
	@echo "  make run    - Run the API server"
	@echo "  make test   - Run all Go tests with the race detector"
	@echo "  make dev    - Start Postgres + API in Docker, migrate, tail logs"
	@echo "  make migrate / migrate-down / migrate-status - Manage the schema"
	@echo "  make sqlc   - Regenerate internal/store/db from SQL"
	@echo "  make psql   - Open psql in the Postgres container"
	@echo "  make fmt    - Format Go source files"
	@echo "  make vet    - Run Go static analysis"
	@echo "  make lint   - Run golangci-lint"
	@echo "  make tidy   - Clean Go module dependencies"
	@echo "  make clean  - Remove build artifacts"
