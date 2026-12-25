"""Unit and API tests for Phase 2: LogLens Threat Detection Engine."""

from __future__ import annotations

import io
from pathlib import Path

from backend.app import create_app
from backend.detector import SignatureEngine, stream_analyze_logs
from backend.parser import parse_line

SAMPLE_LOG = Path(__file__).resolve().parent.parent / "sample_logs" / "demo_access.log"


def test_detect_sqli_xss_traversal_and_command_injection() -> None:
    engine = SignatureEngine()

    sqli_or = parse_line('1.1.1.1 - - [18/Nov/2026:08:00:00 +0000] "GET /items?id=1\' OR 1=1-- HTTP/1.1" 403 100')
    sqli_union = parse_line('1.1.1.2 - - [18/Nov/2026:08:00:00 +0000] "GET /items?id=1 UNION SELECT user,pass FROM users HTTP/1.1" 403 100')
    xss_script = parse_line('1.1.1.3 - - [18/Nov/2026:08:00:00 +0000] "GET /q?s=<script>alert(1)</script> HTTP/1.1" 400 100')
    xss_js = parse_line('1.1.1.4 - - [18/Nov/2026:08:00:00 +0000] "GET /r?to=javascript:alert(1) HTTP/1.1" 400 100')
    traversal_encoded = parse_line('1.1.1.5 - - [18/Nov/2026:08:00:00 +0000] "GET /f?p=..%2F..%2Fetc%2Fpasswd HTTP/1.1" 403 100')
    cmdi = parse_line('1.1.1.6 - - [18/Nov/2026:08:00:00 +0000] "GET /ping?h=127.0.0.1;cat /etc/passwd HTTP/1.1" 403 100')
    benign = parse_line('1.1.1.7 - - [18/Nov/2026:08:00:00 +0000] "GET /about HTTP/1.1" 200 1200 "-" "Mozilla/5.0"')

    assert "sql_injection" in {m["type"] for m in engine.match_entry(sqli_or)}
    assert "sql_injection" in {m["type"] for m in engine.match_entry(sqli_union)}
    assert "critical" in {m["severity"] for m in engine.match_entry(sqli_union)}
    assert "xss" in {m["type"] for m in engine.match_entry(xss_script)}
    assert "xss" in {m["type"] for m in engine.match_entry(xss_js)}
    assert "directory_traversal" in {m["type"] for m in engine.match_entry(traversal_encoded)}
    assert "command_injection" in {m["type"] for m in engine.match_entry(cmdi)}
    assert engine.match_entry(benign) == []


def test_brute_force_detection_respects_threshold_and_window() -> None:
    lines = [
        '45.155.205.11 - - [18/Nov/2026:10:00:01 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        '45.155.205.11 - - [18/Nov/2026:10:00:02 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        '45.155.205.11 - - [18/Nov/2026:10:00:03 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        '45.155.205.11 - - [18/Nov/2026:10:00:04 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        '45.155.205.11 - - [18/Nov/2026:10:00:05 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        '45.155.205.11 - - [18/Nov/2026:10:00:06 +0000] "POST /login HTTP/1.1" 401 100 "-" "curl/8.0"',
        # Spread far apart — should NOT trigger brute force within 300s window
        '203.0.113.99 - - [18/Nov/2026:08:00:00 +0000] "POST /login HTTP/1.1" 401 100 "-" "Mozilla/5.0"',
        '203.0.113.99 - - [18/Nov/2026:09:00:00 +0000] "POST /login HTTP/1.1" 401 100 "-" "Mozilla/5.0"',
        '203.0.113.99 - - [18/Nov/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 100 "-" "Mozilla/5.0"',
        '203.0.113.99 - - [18/Nov/2026:11:00:00 +0000] "POST /login HTTP/1.1" 401 100 "-" "Mozilla/5.0"',
        '203.0.113.99 - - [18/Nov/2026:12:00:00 +0000] "POST /login HTTP/1.1" 401 100 "-" "Mozilla/5.0"',
    ]
    result = stream_analyze_logs(io.BytesIO("\n".join(lines).encode("utf-8")))
    assert result["summary"]["brute_force_ips"] == 1
    assert result["brute_force_alerts"][0]["ip"] == "45.155.205.11"
    assert result["brute_force_alerts"][0]["status_401_count"] == 6
    assert result["top_attackers"][0]["ip"] == "45.155.205.11"
    assert result["top_attackers"][0]["severity"] == "high"
    assert result["top_attackers"][0]["top_type"] == "brute_force"


def test_api_signatures_and_analyze_sample() -> None:
    app = create_app()
    client = app.test_client()

    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert health_res.get_json()["phase"] >= 2
    assert health_res.get_json()["signature_count"] >= 8

    sig_res = client.get("/api/signatures")
    assert sig_res.status_code == 200
    sigs = sig_res.get_json()["signatures"]
    assert {s["type"] for s in sigs} >= {"sql_injection", "xss", "directory_traversal"}

    res = client.post("/api/analyze/sample")
    assert res.status_code == 200
    data = res.get_json()
    summary = data["summary"]
    assert summary["parsed_lines"] == 39
    assert summary["failed_lines"] == 1
    assert summary["threat_lines"] >= 20
    assert summary["brute_force_ips"] == 2  # 45.155.205.11 and 114.114.114.114
    assert summary["attack_types"]["sql_injection"] >= 4
    assert summary["attack_types"]["xss"] >= 3
    assert summary["attack_types"]["directory_traversal"] >= 4
    assert len(data["timeline"]) >= 7
    assert len(data["top_attackers"]) >= 5
    # Verify threat events include severity & type tagging
    first_event = data["threat_events"][0]
    assert first_event["severity"] in {"low", "medium", "high", "critical"}
    assert isinstance(first_event["type"], str)

    # Also test multipart upload on /api/analyze
    with SAMPLE_LOG.open("rb") as fh:
        up_res = client.post(
            "/api/analyze?threat_limit=5",
            data={"file": (fh, "demo_access.log")},
            content_type="multipart/form-data",
        )
    assert up_res.status_code == 200
    assert len(up_res.get_json()["threat_events"]) == 5

    # Test raw stream on /api/analyze/stream
    stream_res = client.post(
        "/api/analyze/stream?filename=live.log",
        data=b'198.51.100.5 - - [18/Nov/2026:12:00:00 +0000] "GET /?x=<script>alert(1)</script> HTTP/1.1" 400 10\n',
        content_type="application/octet-stream",
    )
    assert stream_res.status_code == 200
    assert stream_res.get_json()["summary"]["threat_lines"] == 1
    assert stream_res.get_json()["threat_events"][0]["type"] == "xss"
