"""Unit and API tests for Phase 1: LogLens Parser Engine."""

from __future__ import annotations

import io
from pathlib import Path

from backend.app import create_app
from backend.parser import iter_parsed_logs, parse_line, stream_parse_summary

SAMPLE_LOG = Path(__file__).resolve().parent.parent / "sample_logs" / "demo_access.log"


def test_parse_common_log_format() -> None:
    line = '127.0.0.1 - frank [10/Oct/2026:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326'
    entry = parse_line(line, line_number=7)
    assert entry is not None
    assert entry["line_number"] == 7
    assert entry["format"] == "clf"
    assert entry["ip"] == "127.0.0.1"
    assert entry["ident"] is None
    assert entry["user"] == "frank"
    assert entry["method"] == "GET"
    assert entry["path"] == "/apache_pb.gif"
    assert entry["protocol"] == "HTTP/1.0"
    assert entry["status_code"] == 200
    assert entry["bytes_sent"] == 2326
    assert entry["referrer"] is None
    assert entry["user_agent"] is None
    assert entry["timestamp_iso"] == "2026-10-10T13:55:36-07:00"


def test_parse_combined_log_format_with_hyphen_bytes() -> None:
    line = (
        '192.168.1.10 - - [18/Nov/2026:15:45:00 +0000] '
        '"GET /index.html HTTP/1.1" 304 - "-" "Mozilla/5.0 (Windows NT 10.0)"'
    )
    entry = parse_line(line)
    assert entry is not None
    assert entry["format"] == "combined"
    assert entry["status_code"] == 304
    assert entry["bytes_sent"] == 0
    assert entry["referrer"] is None
    assert entry["user_agent"] == "Mozilla/5.0 (Windows NT 10.0)"


def test_parse_ipv6_and_query_with_spaces_sqli() -> None:
    line = (
        '2001:db8:85a3::8a2e:370:7334 - - [18/Nov/2026:14:55:12 +0000] '
        '"GET /products?id=1\' OR 1=1-- HTTP/1.1" 403 512 "-" "sqlmap/1.8.2"'
    )
    entry = parse_line(line)
    assert entry is not None
    assert entry["ip"] == "2001:db8:85a3::8a2e:370:7334"
    assert entry["method"] == "GET"
    assert entry["path"] == "/products?id=1' OR 1=1--"
    assert entry["protocol"] == "HTTP/1.1"
    assert entry["status_code"] == 403
    assert entry["user_agent"] == "sqlmap/1.8.2"


def test_parse_malformed_and_blank_lines() -> None:
    assert parse_line("") is None
    assert parse_line("   \r\n") is None
    assert parse_line("not a valid apache log line") is None


def test_chunked_streaming_splits_across_tiny_chunks() -> None:
    content = (
        '10.0.0.1 - - [18/Nov/2026:08:00:00 +0000] "GET /a HTTP/1.1" 200 10\n'
        '10.0.0.2 - - [18/Nov/2026:08:01:00 +0000] "POST /b HTTP/1.1" 401 20\n'
        '10.0.0.3 - - [18/Nov/2026:08:02:00 +0000] "GET /c HTTP/1.1" 404 30'
    ).encode("utf-8")

    # Force lines to be split across many small chunks (no trailing newline either)
    parsed = list(iter_parsed_logs(io.BytesIO(content), chunk_size=17))
    assert len(parsed) == 3
    assert [entry["ip"] for _, entry, _ in parsed if entry] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert [ln for ln, _, _ in parsed] == [1, 2, 3]


def test_stream_summary_bounds_sample_entries() -> None:
    single = b'198.51.100.1 - - [18/Nov/2026:08:00:00 +0000] "GET /home HTTP/1.1" 200 100 "-" "Agent"\n'
    data = io.BytesIO(single * 250)
    result = stream_parse_summary(data, sample_limit=10, chunk_size=1024)
    assert result["summary"]["total_lines"] == 250
    assert result["summary"]["parsed_lines"] == 250
    assert result["summary"]["failed_lines"] == 0
    assert result["summary"]["unique_ips"] == 1
    assert len(result["entries"]) == 10


def test_api_health_and_parse_endpoints() -> None:
    app = create_app()
    client = app.test_client()

    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert health_res.get_json()["status"] == "ok"

    # Multipart upload
    with SAMPLE_LOG.open("rb") as fh:
        upload_res = client.post(
            "/api/parse?sample_limit=5",
            data={"file": (fh, "demo_access.log")},
            content_type="multipart/form-data",
        )
    assert upload_res.status_code == 200
    payload = upload_res.get_json()
    assert payload["source"] == "demo_access.log"
    assert payload["summary"]["total_lines"] == 40
    assert payload["summary"]["parsed_lines"] == 39
    assert payload["summary"]["failed_lines"] == 1
    assert len(payload["entries"]) == 5
    assert payload["unparsed_samples"][0]["raw"].startswith("this is a malformed line")

    # Raw streaming endpoint
    raw_res = client.post(
        "/api/parse/stream?filename=raw.log",
        data=b'1.2.3.4 - - [18/Nov/2026:08:00:00 +0000] "GET /ping HTTP/1.1" 200 2\n',
        content_type="application/octet-stream",
    )
    assert raw_res.status_code == 200
    assert raw_res.get_json()["summary"]["parsed_lines"] == 1

    # Sample endpoint
    sample_res = client.post("/api/parse/sample?sample_limit=10")
    assert sample_res.status_code == 200
    assert sample_res.get_json()["summary"]["parsed_lines"] == 39

    # Bad extension rejected
    bad_res = client.post(
        "/api/parse",
        data={"file": (io.BytesIO(b"hello"), "bad.exe")},
        content_type="multipart/form-data",
    )
    assert bad_res.status_code == 400
