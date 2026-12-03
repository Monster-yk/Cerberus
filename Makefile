APP_NAME := api
BUILD_DIR := bin

.PHONY: all build run test fmt vet lint tidy clean help

all: build

build:
	mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/api

run:
	go run ./cmd/api

test:
	go test ./...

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
	@echo "  make test   - Run all Go tests"
	@echo "  make fmt    - Format Go source files"
	@echo "  make vet    - Run Go static analysis"
	@echo "  make lint   - Run golangci-lint"
	@echo "  make tidy   - Clean Go module dependencies"
	@echo "  make clean  - Remove build artifacts"
