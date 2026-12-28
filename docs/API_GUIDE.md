# AISIP API Guide

All API routes are versioned under `/api/v1` except unauthenticated operational probes (`/healthz`, `/readyz`).

## Authentication & Authorization

- Clients send an `Authorization: Bearer <jwt>` header issued by the configured identity provider.
- Allowed signing algorithms are restricted (`RS256`, `ES256`); `alg: none` is always rejected.
- Every endpoint checks explicit RBAC permissions (deny-by-default).
- State-changing endpoints accept an `Idempotency-Key` header to safely retry requests without duplicating side effects.

## Standard Response Envelopes

Success (`2xx`):

```json
{
  "ok": true,
  "request_id": "req-01JABC123",
  "data": {}
}
```

Error (`4xx` / `5xx`):

```json
{
  "ok": false,
  "request_id": "req-01JABC123",
  "error": {
    "code": "forbidden",
    "message": "Missing required permission: incidents:contain"
  }
}
```

## Security Response Headers

Every response includes:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Cache-Control: no-store`

## Core Endpoints

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Public | Liveness probe |
| `GET` | `/readyz` | Public | Readiness probe |
| `GET` | `/api/v1/alerts` | `alerts:read` | Paginated alert list (`limit` 1..100, `offset` >= 0) |
| `POST` | `/api/v1/alerts/{id}/triage` | `alerts:write` | Update alert triage state |
| `GET` | `/api/v1/iocs` | `intel:read` | Query active IOC indicators |
| `POST` | `/api/v1/iocs` | `intel:write` | Ingest normalized IOC entry |
| `POST` | `/api/v1/incidents/{id}/contain` | `incidents:contain` | Request dual-control containment action |
| `GET` | `/api/v1/compliance/summary` | `compliance:read` | Framework control pass/partial/fail scores |
