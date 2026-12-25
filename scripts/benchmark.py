"""Benchmark comparing chunked streaming analysis vs full-file RAM loading."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
import tracemalloc

from backend.detector import SignatureEngine, stream_analyze_logs
from backend.parser import parse_line

SAMPLE_LOG = Path(__file__).resolve().parent.parent / "sample_logs" / "demo_access.log"


def run_benchmark(repeat_count: int = 2500) -> None:
    sample_bytes = SAMPLE_LOG.read_bytes()
    engine = SignatureEngine()

    with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as tmp:
        for _ in range(repeat_count):
            tmp.write(sample_bytes)
        tmp_path = Path(tmp.name)

    try:
        file_size_mb = tmp_path.stat().st_size / (1024 * 1024)

        # 1) Full-file in-memory load (naive approach)
        tracemalloc.start()
        t0 = time.perf_counter()
        raw_text = tmp_path.read_text(encoding="utf-8", errors="replace")
        all_entries = [parse_line(line, i) for i, line in enumerate(raw_text.splitlines(), 1)]
        naive_threats = sum(1 for e in all_entries if e and engine.match_entry(e))
        naive_ms = (time.perf_counter() - t0) * 1000
        _, naive_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 2) LogLens chunked streaming parser + detector (64 KiB chunks)
        tracemalloc.start()
        t1 = time.perf_counter()
        with tmp_path.open("rb") as fh:
            result = stream_analyze_logs(fh, engine=engine)
        stream_ms = (time.perf_counter() - t1) * 1000
        _, stream_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        print(f"File size:        {file_size_mb:.2f} MB ({result['summary']['total_lines']:,} lines)")
        print(f"Naive full-load:  {naive_ms:.1f} ms | Peak Python RAM: {naive_peak / (1024 * 1024):.2f} MB | Matches: {naive_threats:,}")
        print(f"Streaming 64 KiB: {stream_ms:.1f} ms | Peak Python RAM: {stream_peak / (1024 * 1024):.2f} MB | Threat lines: {result['summary']['threat_lines']:,}")
        if stream_peak > 0:
            print(f"Memory reduction: {naive_peak / stream_peak:.1f}x lower peak RAM")
    finally:
        tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    run_benchmark()
