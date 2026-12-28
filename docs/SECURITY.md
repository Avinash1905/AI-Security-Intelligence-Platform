# Security Policy

## Scope & Defensive Commitment

AISIP is built strictly for **defensive security engineering**: telemetry ingestion, anomaly detection, threat intelligence enrichment, secure SDLC verification, identity auditing, and incident response orchestration.

## Built-In Security Controls

- **Least Privilege Runtime**: Container runs as non-root UID/GID `10001`, with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and all Linux capabilities dropped.
- **Dual-Control Containment**: High-risk response playbooks require two distinct approvers; requesters cannot self-approve.
- **SSRF Prevention**: Webhook dispatch validates schemes and rejects loopback/private/link-local targets unless explicitly allowlisted in isolated test environments.
- **Secret Hygiene**: Ingestion pipelines and error logs redact detected secrets before persistence or emission.
- **Audit Integrity**: Audit events are linked using SHA-256 hashes over canonical JSON payloads to expose retroactive tampering.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

1. Send an encrypted or private report to the maintainers security alias (`security@example.org`).
2. Include reproduction steps, affected component/version, and defensive impact assessment.
3. Maintainers acknowledge valid reports within 2 business days and coordinate a patched release before public disclosure.

## Hardening Checklist

- Rotate signing keys and database credentials regularly via your secret manager.
- Enforce TLS 1.2+ at ingress and mTLS between internal services.
- Keep Dependabot alerts enabled and review weekly CodeQL/Bandit/`pip-audit` runs.
- Preserve immutable audit log backups aligned with your retention and legal hold policies.
