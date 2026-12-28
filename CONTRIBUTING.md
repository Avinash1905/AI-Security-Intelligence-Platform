# Contributing to AISIP

Thank you for helping improve the AI Security Intelligence Platform!

## Development Setup

```sh
python -m pip install -e ".[dev]"
```

## Quality Checks

Run these checks before opening a pull request:

```sh
ruff check src tests
mypy src
pytest --cov=aisip --cov-report=term-missing
```

## Contribution Guidelines

1. **Branch Naming**: Use conventional prefixes (`feat/`, `fix/`, `test/`, `chore/`, `docs/`).
2. **Defensive Focus**: All contributions must strictly support defensive security use cases. Do not include offensive exploits, live credentials, or unredacted sensitive data.
3. **Typing & Style**: Maintain strict `mypy` compliance and 100-character line limits enforced by Ruff.
4. **Tests**: Include unit or integration tests covering both normal behavior and failure/boundary cases.
5. **Security Review**: Changes touching authentication, RBAC, containment playbooks, webhooks, or SQL schemas require review from two maintainers.
