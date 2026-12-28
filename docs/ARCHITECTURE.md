# AISIP Architecture

The **AI Security Intelligence Platform (`aisip`)** is a modular, defensive security platform designed to ingest telemetry, detect threats, enrich indicators, coordinate dual-control containment, and track compliance posture.

## High-Level Data Flow

```text
[Telemetry Sources]
        │
        ▼
  Ingestion & Schema Validation
        │
        ▼
  Normalization & Secret Redaction
        │
        ├──► Detection Engine (Rules / Sigma / Anomaly)
        ├──► Threat Intel Enrichment (IOC / STIX 2.1 / MITRE)
        ├──► AppSec Pipelines (SAST / Secrets / SBOM / CVSS)
        └──► Identity Analytics (Impossible Travel / RBAC / JWT Audit)
        │
        ▼
  Deduplication, Correlation & Alert SLA Tracking
        │
        ├──► Response Playbooks (Dual-Control Approvals & Webhooks)
        ├──► Compliance Evaluator & Evidence Ledger
        └──► Tamper-Evident Audit Chain (SHA-256 Hash Link)
        │
        ▼
  REST API (v1) ◄──► React/TypeScript SOC Dashboard
```

## Module Boundaries

| Layer | Package | Responsibility |
| --- | --- | --- |
| Telemetry | `src/aisip/ingestion` | Parsing, validation, normalization, and redaction |
| Detection | `src/aisip/detection` | Deterministic rules, Sigma matching, z-score/EWMA anomalies |
| Threat Intel | `src/aisip/threat_intel` | IOC defang/refang, TTL store, STIX 2.1 bundles, MITRE mapping |
| AppSec | `src/aisip/appsec` | Static checks, secret entropy/pattern scanning, SBOM, CVSS v3.1 |
| Identity | `src/aisip/identity` | Impossible travel velocity, RBAC policy, JWT claim auditing |
| Response | `src/aisip/response` | Incident lifecycle, containment approvals, HMAC webhook dispatch |
| Compliance | `src/aisip/compliance` | Control mapping, evidence validation, audit hash chains |
| API | `src/aisip/api` | Versioned HTTP endpoints, idempotency, health probes, RBAC guards |
| UI | `frontend/src` | Accessible React SOC overview, alerts, intel, findings, compliance |

## Design Principles

1. **Defensive Only**: No offensive exploitation tooling or credential harvesting capabilities.
2. **Standard-Library-First Core**: Core modules minimize third-party runtime surface area.
3. **Fail-Closed Defaults**: Deny-by-default RBAC, explicit approval gates for high-risk actions, and strict input validation.
4. **Tamper-Evident Observability**: Append-only SHA-256 linked audit records for every state transition and containment request.
