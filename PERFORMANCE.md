# Performance Note: Handling Large Log Files (Streaming vs. Full Loading)

A single day of production Apache or Nginx traffic can easily reach **500 MB to 1 GB+** (millions of log lines). Loading that file into browser memory or holding the full parsed list in Python RAM quickly causes out-of-memory crashes and frozen browser tabs.

LogLens avoids this by combining **fixed-chunk backend streaming**, **bounded aggregation**, and an **async background job queue**.

---

## Architecture Comparison

| Approach | How Input Is Read | Peak RAM Complexity | Browser Impact |
| :--- | :--- | :--- | :--- |
| **Naive full-file load** | `read_text()` + `splitlines()` + store all parsed dicts | `O(N)` — grows linearly with file size (~10× file size in Python dicts) | Freezes/crashes on large uploads |
| **LogLens streaming pipeline** | Read **64 KiB chunks**, parse line-by-line via generator, aggregate counters on the fly | `O(1)` buffer + bounded sample/threat caps + compact IP/hour aggregates | Non-blocking upload with live progress bar |

---

## How LogLens Streams Large Files

1. **Chunked disk spooling (`backend/jobs.py`)**
   - `save_stream_to_temp` copies the incoming HTTP upload stream to a temporary file under `uploads/` in **64 KiB chunks** (`DEFAULT_CHUNK_SIZE = 65536`), never reading the full body into RAM.
   - Temporary files are automatically deleted inside a `finally` block once analysis finishes.
2. **Line-by-line generator (`backend/parser.py`)**
   - `iter_lines_chunked` reads at most 64 KiB at a time, keeps only the single incomplete trailing line between chunk boundaries, decodes with `errors="replace"`, and yields `(line_number, line)`.
   - `iter_parsed_logs` parses one line at a time using pre-compiled CLF/Combined regex patterns and discards the raw string immediately after analysis.
3. **Single-pass bounded aggregation (`backend/detector.py`)**
   - `stream_analyze_logs` runs all compiled regex signatures and sliding-window `401` brute-force checks (`collections.deque` per IP) in **one pass**.
   - Only compact counters (`timeline` buckets per hour, `status_codes`, `methods`, `attack_types`, `severity_counts`), `top_attackers`, and capped lists (`sample_limit=50`, `threat_limit=200`, `unparsed_limit=10`) are retained in memory.
4. **Raw HTTP stream endpoints**
   - `POST /api/parse/stream` and `POST /api/analyze/stream` pipe `request.stream` directly into the generator with **zero temporary file buffering**.
5. **Async Job Queue (`Upload → Job ID → Poll → Report`)**
   - `POST /api/jobs` returns `202 Accepted` immediately with a `job_id`.
   - A `ThreadPoolExecutor` worker processes the file in the background while `_ProgressReader` reports exact `bytes_processed` and `progress` (`0–100%`).
   - The React dashboard polls `GET /api/jobs/<job_id>` every `350 ms` and fetches the report once completed.

---

## Measured Benchmark

Run locally via `python -m scripts.benchmark` (repeating `sample_logs/demo_access.log` to generate a realistic **11.29 MB / 100,000-line** log file, profiled with Python `tracemalloc`):

| Metric | Naive Full Load | LogLens Streaming (64 KiB) |
| :--- | :---: | :---: |
| Input size | 11.29 MB (100,000 lines) | 11.29 MB (100,000 lines) |
| **Peak Python RAM** | **115.38 MB** | **3.76 MB** |
| Memory reduction | Baseline | **30.7× lower peak RAM** |
| Detection coverage | 55,000 regex-only matches | 74,996 threat lines (includes 401 brute-force bursts) |

*(Elapsed wall time in both runs was ~45–47 s due to `tracemalloc` allocation-tracking overhead; without `tracemalloc`, parsing runs substantially faster. At 500 MB+, the naive approach requires >5 GB of RAM while LogLens stays within a few megabytes.)*

---

## Future Production Scaling Notes
- For multi-instance deployments, swap the in-memory `JobManager` store with **Redis + Celery / RQ** and store uploaded files in **S3 / GCS** with pre-signed multipart uploads.
- Replace the `unique_ips` Python `set` with a **HyperLogLog** sketch if tracking tens of millions of distinct IPs.
