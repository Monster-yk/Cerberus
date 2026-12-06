# syntax=docker/dockerfile:1

# ---- build stage: full Go toolchain, never shipped ----
ARG GO_VERSION=1.27
FROM golang:${GO_VERSION} AS build
WORKDIR /src

# Copy module files first so the dependency layer is cached between builds.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Which binary under cmd/ to build (api, ingest, worker, ...).
ARG SERVICE=api
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/app ./cmd/${SERVICE}

# ---- final stage: no shell, no package manager, non-root ----
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/app"]
