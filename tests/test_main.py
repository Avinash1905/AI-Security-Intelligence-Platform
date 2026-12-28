"""Smoke tests for package metadata, CLI entrypoint, and API factory imports."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import aisip
from aisip.api.app import HAS_FASTAPI, InMemoryStore, create_app
from aisip.cli import build_parser, main


@pytest.mark.unit
def test_package_metadata() -> None:
    assert aisip.__app_name__ == "aisip"
    assert isinstance(aisip.__version__, str)
    assert len(aisip.__version__.split(".")) >= 3


@pytest.mark.unit
def test_cli_parser_registers_expected_subcommands() -> None:
    parser = build_parser()
    args = parser.parse_args(["alerts", "--severity", "high", "--limit", "10"])
    assert args.command == "alerts"
    assert args.severity == "high"
    assert args.limit == 10


@pytest.mark.unit
def test_cli_local_ingest_parses_syslog_file(
    tmp_path: Path,
    rfc5424_sample: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    log_file = tmp_path / "events.log"
    log_file.write_text(rfc5424_sample + "\n", encoding="utf-8")

    exit_code = main(["ingest", str(log_file), "--format", "syslog", "--local"])
    assert exit_code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["events"][0]["host"] == "host01.example.local"


@pytest.mark.unit
def test_api_store_and_optional_app_factory() -> None:
    store = InMemoryStore(seed=True)
    assert len(store.alerts) >= 1
    assert len(store.rules) >= 1

    if HAS_FASTAPI:
        app = create_app(store=store)
        assert app is not None
    else:
        with pytest.raises(ImportError):
            create_app(store=store)
