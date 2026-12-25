# LogLens — Simplified Security Log Analysis (SIEM-lite)

LogLens is an automated Apache/Nginx security log analysis platform that streams `.log` files in chunks, detects attack patterns using a JSON regex signature database and sliding-window brute-force detection, maps malicious IPs with GeoIP, and presents findings in a React + Recharts dashboard.

---

## Features by Phase

- **Phase 1 — Streaming Parser Engine** (`backend/parser.py`)
  - Supports Apache & Nginx **Common Log Format (CLF)** and **Combined Log Format** (IPv4 & IPv6).
  - Extracts `ip`, `timestamp` (raw + ISO 8601), `method`, `path`, `protocol`, `status_code`, `bytes_sent`, `referrer`, and `user_agent`.
  - Reads input in fixed **64 KiB chunks** line-by-line to keep memory usage near constant.
- **Phase 2 — Threat Detection Engine** (`backend/signatures.json`, `backend/detector.py`)
  - JSON regex database covering **SQL Injection**, **XSS**, **Directory Traversal** (including double URL-encoding), **Command Injection**, **Reconnaissance Probes**, and **Scanner User-Agents**.
  - Sliding-window **Brute-Force Detection** for repeated `401 Unauthorized` bursts from a single IP (default: `5` within `300s`).
  - Tags each threat line with `severity` (`low` / `medium` / `high` / `critical`), `type`, and `risk_score`.
- **Phase 3 — Analysis Dashboard & GeoIP** (`backend/geoip.py`, `frontend/`)
  - **Attacks per Hour** timeline (`Recharts` LineChart) vs total requests.
  - **Attacker Geo-Map** (`d3-geo` + `topojson-client` + `world-atlas`) supporting optional MaxMind `.mmdb` databases (`GEOIP_DB_PATH`) with an automatic offline CIDR fallback.
  - **Attack Vectors** bar chart & **Severity Distribution** donut chart.
  - **Top Attackers** table with expandable sample payloads and country codes.
  - **Threat Events Inspector** with live search, severity, and type filtering.
  - **"Load Demo Log"** button to immediately populate the dashboard from `sample_logs/demo_access.log`.
- **Phase 4 — Optimization, Async Job Queue & Export** (`backend/jobs.py`, `PERFORMANCE.md`, `Dockerfile`)
  - Async job workflow: `Upload → Job ID (202) → Poll Status (0–100%) → View Report`.
  - **Export Report** as **JSON** or **CSV** directly from the dashboard or API.
  - Streaming vs full-load benchmark documented in [PERFORMANCE.md](PERFORMANCE.md) (**30.7× lower peak RAM** on 100,000 lines).

---

## Project Structure

```text
├── backend/
│   ├── app.py              # Flask API + production SPA serving
│   ├── parser.py           # Chunked CLF/Combined regex parser
│   ├── detector.py         # Signature engine, brute-force & aggregator
│   ├── signatures.json     # Attack regex signature database
│   ├── geoip.py            # MaxMind MMDB / offline CIDR GeoIP resolver
│   └── jobs.py             # Async ThreadPool job queue + CSV exporter
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── styles.css
│   │   ├── utils/format.js
│   │   └── components/     # TimelineChart, GeoMap, AttackCharts, Tables
│   ├── package.json
│   └── vite.config.js
├── sample_logs/
│   └── demo_access.log     # Pre-loaded sample log with realistic attacks
├── scripts/
│   └── benchmark.py        # Streaming vs naive full-load RAM benchmark
├── tests/                  # pytest suite (14 tests across all 4 phases)
├── Dockerfile
├── PERFORMANCE.md
└── requirements.txt
```

---

## Quick Start (Local Development)

### 1. Backend (Flask API)
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m backend.app
```
API listens on `http://127.0.0.1:5000`.

### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
Dashboard listens on `http://localhost:5173` (proxies `/api` to port `5000`). Click **Load Demo Log** or upload any `.log` / `.txt` / `.access` file.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service status, active phase, signature count, GeoIP mode |
| `GET` | `/api/signatures` | Returns loaded `signatures.json` database |
| `GET` | `/api/geoip/<ip>` | Single-IP GeoIP lookup |
| `POST` | `/api/parse` / `/api/parse/stream` / `/api/parse/sample` | Parser-only streaming endpoints |
| `POST` | `/api/analyze` / `/api/analyze/stream` / `/api/analyze/sample` | Synchronous parse + threat detection + GeoIP |
| `POST` | `/api/jobs` | Submit multipart `file` or `?sample=true`; returns `202` + `job_id` |
| `GET` | `/api/jobs` | List recent async jobs |
| `GET` | `/api/jobs/<job_id>` | Poll job status & progress (`0–100%`) |
| `GET` | `/api/jobs/<job_id>/report` | Fetch completed analysis report |
| `GET` | `/api/jobs/<job_id>/export?format=json\|csv` | Download report as JSON or CSV |
| `DELETE` | `/api/jobs/<job_id>` | Remove a job from the queue |

---

## Optional: MaxMind GeoLite2 Database
Install `geoip2` (`pip install geoip2`), download `GeoLite2-City.mmdb` from MaxMind, and place it at `backend/data/GeoLite2-City.mmdb` (or set `GEOIP_DB_PATH`). LogLens automatically switches from `offline_cidr` to `maxmind_mmdb`.

---

## Testing & Benchmark
```powershell
# Run all 14 unit and API integration tests
.\.venv\Scripts\pytest -v

# Run streaming vs full-load RAM benchmark
.\.venv\Scripts\python -m scripts.benchmark
```

## Docker Deployment
```bash
docker build -t loglens .
docker run -p 5000:5000 loglens
```
The multi-stage [Dockerfile](Dockerfile) builds the React dashboard into `frontend/dist` and serves both the UI and API from a single Gunicorn + Flask container on port `5000`.
