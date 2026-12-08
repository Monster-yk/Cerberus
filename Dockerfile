# syntax=docker/dockerfile:1
# cerberus-ignore: iac.docker.no-healthcheck -- distroless has no shell; Kubernetes probes /healthz
ARG GO_VERSION=1.27

# ---- dashboard build: produces web/dist, embedded by the api binary ----
FROM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

# ---- build stage: full Go toolchain, never shipped ----
FROM golang:${GO_VERSION} AS build
WORKDIR /src

# Copy module files first so the dependency layer is cached between builds.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=web /web/dist ./web/dist

# Which binary under cmd/ to build (api, ingest, worker, ...).
ARG SERVICE=api
# The SAST parser (tree-sitter) is C, so cgo is on. Link fully static so the
# binary still runs on distroless/static: netgo and osusergo keep glibc's
# NSS (DNS, user lookup) out of the link.
RUN CGO_ENABLED=1 GOOS=linux go build -trimpath -tags netgo,osusergo \
    -ldflags='-s -w -linkmode external -extldflags "-static"' \
    -o /out/app ./cmd/${SERVICE}

# ---- final stage: no shell, no package manager, non-root ----
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/app"]
