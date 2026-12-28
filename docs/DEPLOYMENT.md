# Deployment Guide

## Prerequisites

- Docker 24+ (for local compose stack) or Kubernetes 1.28+ with Helm 3.12+
- PostgreSQL 16+ database
- TLS-terminating ingress controller and secret manager

## Local Development (Docker Compose)

1. Export a local database password (never commit credentials):
   ```sh
   export POSTGRES_PASSWORD="replace-with-local-dev-password"
   ```
2. Start the stack:
   ```sh
   docker compose -f infra/docker-compose.yml up --build -d
   ```
3. Verify probes:
   ```sh
   curl -fsS http://127.0.0.1:8080/healthz
   curl -fsS http://127.0.0.1:8080/readyz
   ```

The compose stack automatically applies `infra/sql/001_schema.sql` on first database initialization and binds the API port to `127.0.0.1` only.

## Kubernetes Deployment

1. Create the dedicated namespace and inject database credentials from your secret store:
   ```sh
   kubectl create namespace security-platform
   ```
2. Apply the deployment manifest (or render via Helm with `infra/helm/values.yaml`):
   ```sh
   kubectl apply -f infra/k8s/deployment.yaml
   ```
3. Confirm rollout status and pod readiness:
   ```sh
   kubectl -n security-platform rollout status deployment/aisip-api
   ```

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `AISIP_ENV` | Yes | `development`, `staging`, or `production` |
| `AISIP_PORT` | No | Listening port (default `8080`) |
| `AISIP_DATABASE_URL` | Yes | PostgreSQL connection URI from secret store |
| `AISIP_LOG_LEVEL` | No | Logging verbosity (default `INFO`) |
| `AISIP_AUDIT_RETENTION_DAYS` | No | Minimum audit log retention days (default `365`) |

## Upgrades & Rollbacks

- Roll out with `maxUnavailable: 0` to maintain availability.
- Apply additive SQL migrations prior to deploying new image tags.
- Roll back immediately via `kubectl -n security-platform rollout undo deployment/aisip-api` if readiness or SLA alerts degrade.
