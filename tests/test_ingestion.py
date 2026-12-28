"""Unit tests for RFC 3164/5424 syslog, CEF, and LEEF ingestion parsers."""

from __future__ import annotations

import pytest

from aisip.core.exceptions import ParseError
from aisip.core.models import EventCategory, Severity
from aisip.ingestion.cef import CEFParser, map_cef_severity, parse_cef_extensions
from aisip.ingestion.leef import LEEFParser, decode_leef_delimiter, parse_leef_attributes
from aisip.ingestion.syslog import SyslogParser, parse_structured_data


@pytest.mark.unit
def test_syslog_rfc5424_parse_and_structured_data(rfc5424_sample: str) -> None:
    parser = SyslogParser()
    assert parser.can_parse(rfc5424_sample)

    event = parser.parse(rfc5424_sample)
    assert event.host == "host01.example.local"
    assert event.category == EventCategory.AUTHENTICATION
    assert event.metadata["syslog_rfc"] == "5424"
    assert event.metadata["app_name"] == "sshd"
    assert event.metadata["structured_data"]["auth@32473"] == {
        "user": "alice",
        "result": "fail",
    }
    assert event.message == "Failed password for alice"


@pytest.mark.unit
def test_syslog_rfc3164_parse(rfc3164_sample: str) -> None:
    parser = SyslogParser(default_year=2026)
    event = parser.parse(rfc3164_sample)
    assert event.metadata["syslog_rfc"] == "3164"
    assert event.host == "bastion-01"
    assert event.metadata["app_name"] == "sshd"
    assert event.metadata["proc_id"] == "912"
    assert event.severity == Severity.CRITICAL
    assert event.timestamp.year == 2026


@pytest.mark.unit
def test_syslog_invalid_pri_and_unterminated_sd() -> None:
    parser = SyslogParser()
    with pytest.raises(ParseError):
        parser.parse("<250>1 2026-12-28T05:00:00Z h app - - - bad pri")
    with pytest.raises(ParseError):
        parse_structured_data('[broken@1 k="val"')


@pytest.mark.unit
def test_cef_parse_escaping_and_preamble(cef_sample: str) -> None:
    parser = CEFParser()
    assert parser.can_parse(cef_sample)

    event = parser.parse(cef_sample)
    assert event.src_ip == "198.51.100.24"
    assert event.src_port == 42000
    assert event.dst_ip == "10.0.1.15"
    assert event.dst_port == 22
    assert event.protocol == "TCP"
    assert event.action == "block"
    assert event.severity == Severity.HIGH
    assert event.message == "Blocked repeated=SSH attempt"
    assert event.metadata["preamble"] == "Dec 28 05:14:15 fw-01"


@pytest.mark.unit
def test_cef_severity_mapping_and_extensions() -> None:
    assert map_cef_severity("1") == Severity.INFO
    assert map_cef_severity("3") == Severity.LOW
    assert map_cef_severity("5") == Severity.MEDIUM
    assert map_cef_severity("8") == Severity.HIGH
    assert map_cef_severity("10") == Severity.CRITICAL
    assert map_cef_severity("very-high") == Severity.CRITICAL

    ext = parse_cef_extensions(r"src=10.0.0.1 msg=line1\nline2 act=allow")
    assert ext["msg"] == "line1\nline2"
    assert ext["act"] == "allow"


@pytest.mark.unit
def test_cef_rejects_malformed_header() -> None:
    parser = CEFParser()
    with pytest.raises(ParseError):
        parser.parse("CEF:0|Vendor|Product|only-three-fields")


@pytest.mark.unit
def test_leef2_parse_with_hex_delimiter(leef2_sample: str) -> None:
    parser = LEEFParser()
    assert parser.can_parse(leef2_sample)

    event = parser.parse(leef2_sample)
    assert event.metadata["leef_version"] == "2.0"
    assert event.src_ip == "203.0.113.10"
    assert event.dst_ip == "10.0.2.20"
    assert event.dst_port == 22
    assert event.user == "bob"
    assert event.severity == Severity.HIGH
    assert event.category == EventCategory.AUTHENTICATION
    assert event.message == "Login denied"


@pytest.mark.unit
def test_leef1_and_delimiter_helpers() -> None:
    raw = "LEEF:1.0|Acme|Gateway|1.0|DENY_ACL|src=192.0.2.5\tdst=10.0.0.9\tsev=3"
    event = LEEFParser().parse(raw)
    assert event.metadata["leef_version"] == "1.0"
    assert event.severity == Severity.LOW
    assert event.src_ip == "192.0.2.5"

    assert decode_leef_delimiter("0x09") == "\t"
    assert decode_leef_delimiter("^") == "^"
    assert parse_leef_attributes("a=1^b=2", "^") == {"a": "1", "b": "2"}


@pytest.mark.unit
def test_leef_rejects_unsupported_version_and_bad_hex() -> None:
    parser = LEEFParser()
    with pytest.raises(ParseError):
        parser.parse("LEEF:3.0|Vendor|Prod|1.0|EVT|src=10.0.0.1")
    with pytest.raises(ParseError):
        decode_leef_delimiter("0xZZ")
