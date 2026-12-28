# AI Security Intelligence Platform

A modular defensive cybersecurity intelligence platform covering log/telemetry ingestion, SIEM normalization, IOC/threat-feed enrichment, anomaly & intrusion detection, MITRE ATT&CK mapping, vulnerability/SCA/secret scanning, incident response playbooks, compliance auditing (SOC2/ISO27001/NIST), tamper-evident audit chains, and a SOC web console.

## Module Layout

| Directory | Responsibility |
| --- | --- |
| `src/aisip/core/` | Config, exceptions, domain models, logging, telemetry, registry, resilience, cache, utils |
| `src/aisip/ingestion/` | Syslog, CEF, LEEF, JSONL, CloudTrail, Windows/auth log & threat-feed collectors |
| `src/aisip/detection/` | Signature rules, Sigma compiler, brute-force, port-scan, exfil, anomaly, UEBA detectors |
| `src/aisip/threat_intel/` | IOC parser/validator, STIX/TAXII models, IP/domain/hash scoring, MITRE ATT&CK mapper |
| `src/aisip/appsec/` | SAST AST rules, secret scanner, dependency/CVE matcher, IaC/Dockerfile checks, SBOM |
| `src/aisip/identity/` | Auth anomaly, privilege escalation, RBAC/ABAC policy audit, JWT/HMAC checks, session risk |
| `src/aisip/response/` | Alert deduplication, correlation, severity scoring, playbook engine, containment, tickets |
| `src/aisip/compliance/` | SOC2/ISO27001/NIST/CIS controls, evidence collector, drift checks, hash-chained audit |
| `src/aisip/api/` & `eval/` | FastAPI app/routes, SDK client, CLI, detection precision/recall eval & benchmarks |
| `frontend/src/` | TypeScript types, API client, React SOC console & Vitest component tests |
| `tests/` | Unit, integration, contract, and smoke test suites |
| `infra/` & `.github/` | Dockerfile, Compose, K8s, Helm, SQL schemas & CI/CD workflows |

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## License

MIT
