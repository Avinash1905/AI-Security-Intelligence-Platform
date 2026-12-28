"""Command-line interface for AISIP operations, API client calls, and server startup."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from aisip import __version__
from aisip.api.client import AISIPClient, AISIPClientError
from aisip.ingestion.cef import CEFParser
from aisip.ingestion.leef import LEEFParser
from aisip.ingestion.syslog import SyslogParser

try:
    import uvicorn

    HAS_UVICORN = True
except ImportError:  # pragma: no cover - optional dependency
    uvicorn = None  # type: ignore[assignment]
    HAS_UVICORN = False


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=False))


def _parse_single_line(line: str, fmt: str) -> dict[str, object]:
    normalized = fmt.lower()
    if normalized == "syslog":
        return SyslogParser().parse(line).to_dict()
    if normalized == "cef":
        return CEFParser().parse(line).to_dict()
    if normalized == "leef":
        return LEEFParser().parse(line).to_dict()
    if "CEF:" in line:
        return CEFParser().parse(line).to_dict()
    if "LEEF:" in line:
        return LEEFParser().parse(line).to_dict()
    return SyslogParser().parse(line).to_dict()


def build_parser() -> argparse.ArgumentParser:
    """Create the root ``aisip`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="aisip",
        description="AI Security Intelligence Platform (AISIP) CLI",
    )
    parser.add_argument("--version", action="version", version=f"aisip {__version__}")
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="AISIP API base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument("--api-key", default=None, help="Optional API key header value")

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("health", help="Check API server health")
    subparsers.add_parser("status", help="Display API server status and store counts")

    alerts_cmd = subparsers.add_parser("alerts", help="List SOC alerts from the API")
    alerts_cmd.add_argument("--severity", default=None)
    alerts_cmd.add_argument("--status", default=None)
    alerts_cmd.add_argument("--query", default=None)
    alerts_cmd.add_argument("--limit", type=int, default=50)

    ingest_cmd = subparsers.add_parser("ingest", help="Parse or upload a log file")
    ingest_cmd.add_argument("path", type=Path, help="Path to log file")
    ingest_cmd.add_argument(
        "--format",
        choices=("auto", "syslog", "cef", "leef"),
        default="auto",
        help="Log format hint",
    )
    ingest_cmd.add_argument(
        "--local",
        action="store_true",
        help="Parse locally instead of posting to the API",
    )

    ioc_cmd = subparsers.add_parser("ioc-lookup", help="Look up an IOC indicator via the API")
    ioc_cmd.add_argument("value", help="IP, domain, URL, email, or file hash")

    subparsers.add_parser("compliance", help="Fetch executive compliance scorecards")

    serve_cmd = subparsers.add_parser("serve", help="Run the FastAPI server using uvicorn")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8000)
    serve_cmd.add_argument("--reload", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        if not HAS_UVICORN or uvicorn is None:
            print("Error: 'uvicorn' is required to run the API server.", file=sys.stderr)
            return 2
        uvicorn.run("aisip.api.app:app", host=args.host, port=args.port, reload=args.reload)
        return 0

    if args.command == "ingest" and args.local:
        lines = [
            ln for ln in args.path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        events = [_parse_single_line(ln, args.format) for ln in lines]
        _print_json({"count": len(events), "events": events})
        return 0

    try:
        with AISIPClient(base_url=args.base_url, api_key=args.api_key) as client:
            if args.command == "health":
                _print_json(client.health())
            elif args.command == "status":
                _print_json(client.status())
            elif args.command == "alerts":
                _print_json(
                    client.list_alerts(
                        severity=args.severity,
                        status=args.status,
                        query=args.query,
                        limit=args.limit,
                    )
                )
            elif args.command == "ingest":
                lines = [
                    ln for ln in args.path.read_text(encoding="utf-8").splitlines() if ln.strip()
                ]
                _print_json(client.ingest_events(lines, event_format=args.format))
            elif args.command == "ioc-lookup":
                _print_json(client.lookup_ioc(args.value))
            elif args.command == "compliance":
                _print_json(client.compliance_scorecards())
    except AISIPClientError as exc:
        print(f"API error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"I/O error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
