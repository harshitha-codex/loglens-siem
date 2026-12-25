"""Streaming Apache/Nginx log parser supporting Common (CLF) and Combined Log Formats."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path
import re
import time
from typing import Any, BinaryIO, Iterator, TextIO

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB

# Matches both Apache/Nginx Combined Log Format (with referrer & user-agent)
# and Common Log Format (without referrer & user-agent).
# Example Combined:
#   192.168.1.10 - frank [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "http://example.com" "Mozilla/5.0"
# Example CLF:
#   127.0.0.1 - - [10/Oct/2026:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326
LOG_LINE_REGEX = re.compile(
    r"^(?P<ip>\S+)\s+"
    r"(?P<ident>\S+)\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>(?:\\.|[^"\\])*)"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+|-)"
    r'(?:\s+"(?P<referrer>(?:\\.|[^"\\])*)"\s+"(?P<user_agent>(?:\\.|[^"\\])*)")?'
    r"\s*$"
)

# Splits the quoted request field into method, path, and optional HTTP protocol.
REQUEST_REGEX = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>.+?)(?:\s+(?P<protocol>HTTP/\d+(?:\.\d+)?))?$")

CLF_TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_timestamp(raw_timestamp: str) -> str | None:
    """Convert a CLF timestamp (e.g. '10/Oct/2026:13:55:36 +0000') to ISO 8601."""
    try:
        return datetime.strptime(raw_timestamp, CLF_TIMESTAMP_FORMAT).isoformat()
    except ValueError:
        return None


def _unescape_quoted(value: str | None) -> str | None:
    if value is None or value == "-":
        return None
    return value.replace(r"\"", '"').replace(r"\\", "\\")


def parse_line(line: str, line_number: int = 1) -> dict[str, Any] | None:
    """Parse a single Apache/Nginx CLF or Combined log line into a dictionary.

    Returns None if the line does not match a valid CLF/Combined format.
    """
    cleaned = line.rstrip("\r\n")
    if not cleaned:
        return None

    match = LOG_LINE_REGEX.match(cleaned)
    if not match:
        return None

    groups = match.groupdict()
    request_raw = groups["request"]
    req_match = REQUEST_REGEX.match(request_raw)

    if req_match:
        method = req_match.group("method")
        path = req_match.group("path")
        protocol = req_match.group("protocol")
    else:
        method = None
        path = request_raw or None
        protocol = None

    raw_bytes = groups["bytes"]
    bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)
    has_combined_fields = groups["referrer"] is not None or groups["user_agent"] is not None
    raw_timestamp = groups["timestamp"]

    return {
        "line_number": line_number,
        "format": "combined" if has_combined_fields else "clf",
        "ip": groups["ip"],
        "ident": None if groups["ident"] == "-" else groups["ident"],
        "user": None if groups["user"] == "-" else groups["user"],
        "timestamp": raw_timestamp,
        "timestamp_iso": parse_timestamp(raw_timestamp),
        "method": method,
        "path": path,
        "protocol": protocol,
        "status_code": int(groups["status"]),
        "bytes_sent": bytes_sent,
        "referrer": _unescape_quoted(groups["referrer"]),
        "user_agent": _unescape_quoted(groups["user_agent"]),
        "raw": cleaned,
    }


def iter_lines_chunked(
    stream: BinaryIO | TextIO,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    encoding: str = "utf-8",
) -> Iterator[tuple[int, str]]:
    """Yield (line_number, line) from a binary or text stream in fixed-size chunks.

    Reads at most `chunk_size` bytes/characters at a time (plus the current
    incomplete line), keeping memory usage constant even for multi-GB files.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    line_number = 0
    buffer_bytes = b""
    buffer_text = ""
    mode_is_bytes: bool | None = None

    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break

        if mode_is_bytes is None:
            mode_is_bytes = isinstance(chunk, (bytes, bytearray))

        if mode_is_bytes:
            buffer_bytes += bytes(chunk)
            lines = buffer_bytes.split(b"\n")
            buffer_bytes = lines.pop()
            for raw_line in lines:
                line_number += 1
                yield line_number, raw_line.decode(encoding, errors="replace").rstrip("\r")
        else:
            buffer_text += str(chunk)
            lines = buffer_text.split("\n")
            buffer_text = lines.pop()
            for raw_line in lines:
                line_number += 1
                yield line_number, raw_line.rstrip("\r")

    # Flush trailing line if the file does not end with a newline
    if mode_is_bytes and buffer_bytes:
        line_number += 1
        yield line_number, buffer_bytes.decode(encoding, errors="replace").rstrip("\r")
    elif mode_is_bytes is False and buffer_text:
        line_number += 1
        yield line_number, buffer_text.rstrip("\r")


def iter_parsed_logs(
    stream: BinaryIO | TextIO,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    encoding: str = "utf-8",
) -> Iterator[tuple[int, dict[str, Any] | None, str]]:
    """Stream-parse log lines, yielding (line_number, parsed_entry_or_none, raw_line)."""
    for line_number, raw_line in iter_lines_chunked(stream, chunk_size=chunk_size, encoding=encoding):
        if not raw_line.strip():
            continue
        yield line_number, parse_line(raw_line, line_number=line_number), raw_line


def stream_parse_summary(
    stream: BinaryIO | TextIO,
    sample_limit: int = 50,
    unparsed_limit: int = 10,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Consume a log stream in chunks and return parse metrics plus a bounded sample."""
    start = time.perf_counter()

    total_lines = 0
    parsed_lines = 0
    failed_lines = 0
    total_bytes_sent = 0
    raw_bytes_processed = 0

    format_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    unique_ips: set[str] = set()

    sample_entries: list[dict[str, Any]] = []
    unparsed_samples: list[dict[str, Any]] = []

    for line_number, entry, raw_line in iter_parsed_logs(stream, chunk_size=chunk_size):
        total_lines += 1
        raw_bytes_processed += len(raw_line.encode("utf-8", errors="replace")) + 1

        if entry is None:
            failed_lines += 1
            if len(unparsed_samples) < unparsed_limit:
                unparsed_samples.append({"line_number": line_number, "raw": raw_line[:300]})
            continue

        parsed_lines += 1
        total_bytes_sent += entry["bytes_sent"]
        format_counts[entry["format"]] += 1
        method_counts[entry["method"] or "UNKNOWN"] += 1
        status_counts[str(entry["status_code"])] += 1
        unique_ips.add(entry["ip"])

        if len(sample_entries) < sample_limit:
            sample_entries.append(entry)

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    return {
        "summary": {
            "total_lines": total_lines,
            "parsed_lines": parsed_lines,
            "failed_lines": failed_lines,
            "unique_ips": len(unique_ips),
            "total_bytes_sent": total_bytes_sent,
            "raw_bytes_processed": raw_bytes_processed,
            "chunk_size_bytes": chunk_size,
            "elapsed_ms": elapsed_ms,
            "formats": dict(format_counts),
            "methods": dict(method_counts.most_common()),
            "status_codes": dict(sorted(status_counts.items())),
        },
        "entries": sample_entries,
        "unparsed_samples": unparsed_samples,
    }


def parse_file_summary(
    file_path: str | Path,
    sample_limit: int = 50,
    unparsed_limit: int = 10,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Open a log file in binary mode and stream-parse it without loading it into RAM."""
    path = Path(file_path)
    with path.open("rb") as handle:
        result = stream_parse_summary(
            handle,
            sample_limit=sample_limit,
            unparsed_limit=unparsed_limit,
            chunk_size=chunk_size,
        )
    result["source"] = path.name
    return result
