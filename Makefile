.PHONY: help install test cov lint format typecheck check clean

PYTHON ?= python3
SRC := src tests

help:
	@echo "AISIP development targets:"
	@echo "  install     Install package in editable mode with dev extras"
	@echo "  test        Run pytest test suite"
	@echo "  cov         Run pytest with coverage report"
	@echo "  lint        Run ruff linter"
	@echo "  format      Format source files with ruff"
	@echo "  typecheck   Run mypy in strict mode"
	@echo "  check       Run lint, typecheck, and test"
	@echo "  clean       Remove build, cache, and coverage artifacts"

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

cov:
	$(PYTHON) -m pytest --cov=aisip --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check $(SRC)

format:
	$(PYTHON) -m ruff format $(SRC)

typecheck:
	$(PYTHON) -m mypy src/aisip

check: lint typecheck test

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage
