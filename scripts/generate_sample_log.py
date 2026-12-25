"""Generate a second realistic Apache/Nginx demo log file (ecommerce_attack.log)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

OUTPUT_PATH = Path(__file__).resolve().parent.parent / "sample_logs" / "ecommerce_attack.log"

NORMAL_IPS = [
    ("192.168.10.21", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
    ("192.168.10.42", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/605.1.15"),
    ("10.0.2.15", "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"),
    ("172.16.4.8", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X)"),
    ("104.244.42.19", "Mozilla/5.0 (Android 14; Mobile) Chrome/128.0"),
    ("203.0.113.14", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/128.0"),
]

NORMAL_PATHS = [
    "/", "/products", "/products/laptop-pro", "/products/wireless-headphones",
    "/cart", "/api/v1/catalog", "/api/v1/health", "/static/bundle.js",
    "/static/theme.css", "/checkout/summary", "/help/shipping",
]

ATTACK_SCENARIOS = [
    # (ip, user_agent, method, path, status_code, bytes_sent)
    ("198.51.100.77", "sqlmap/1.8.4", "GET", "/products?category=1' OR 1=1--", 403, 512),
    ("198.51.100.77", "sqlmap/1.8.4", "GET", "/products?id=42 UNION SELECT email,password_hash FROM customers", 403, 512),
    ("198.51.100.77", "sqlmap/1.8.4", "GET", "/orders?id=99; DROP TABLE sessions--", 403, 512),
    ("198.51.100.77", "sqlmap/1.8.4", "GET", "/search?q=shoe' AND SLEEP(5)--", 403, 512),
    ("103.21.244.88", "Mozilla/5.0", "GET", "/search?q=<script>alert('xss')</script>", 400, 320),
    ("103.21.244.88", "Mozilla/5.0", "GET", "/review?redirect=javascript:alert(document.domain)", 400, 318),
    ("103.21.244.88", "Mozilla/5.0", "GET", "/profile?img=x onerror=fetch('http://evil.example/c')", 400, 340),
    ("185.220.101.90", "curl/8.6.0", "GET", "/invoices?file=../../../etc/passwd", 403, 401),
    ("185.220.101.90", "curl/8.6.0", "GET", "/assets/..%2F..%2F..%2Fetc%2Fshadow", 403, 401),
    ("185.220.101.90", "curl/8.6.0", "GET", "/export?template=..\\..\\windows\\win.ini", 403, 401),
    ("91.134.200.55", "Nikto/2.5.0", "GET", "/.env", 403, 401),
    ("91.134.200.55", "Nikto/2.5.0", "GET", "/.git/config", 403, 401),
    ("91.134.200.55", "Nikto/2.5.0", "GET", "/wp-login.php", 404, 612),
    ("91.134.200.55", "Nikto/2.5.0", "GET", "/api/debug?cmd=127.0.0.1;whoami", 403, 512),
    ("193.32.162.44", "nuclei/3.3.0", "GET", "/admin/login.php", 404, 612),
    ("193.32.162.44", "nuclei/3.3.0", "GET", "/api/status?host=localhost|cat /etc/passwd", 403, 512),
    ("192.0.2.120", "gobuster/3.6", "GET", "/phpmyadmin/index.php", 404, 612),
    ("192.0.2.120", "gobuster/3.6", "GET", "/config.php.bak", 403, 401),
    ("51.15.42.10", "sqlmap/1.8.4", "GET", "/api/items?sort=price UNION ALL SELECT table_name,column_name FROM information_schema.columns", 403, 512),
    ("1.10.20.30", "Mozilla/5.0", "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 400, 320),
]

BRUTE_FORCE_IPS = [
    ("45.155.205.72", "python-requests/2.32.3", "/api/v1/auth/login", 14, 1),
    ("114.114.114.200", "Hydra/9.5", "/admin/auth", 12, 9),
    ("185.220.102.18", "curl/8.6.0", "/api/v1/token", 9, 17),
]


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def generate() -> None:
    rng = random.Random(20261118)
    base = datetime(2026, 11, 19, 0, 0, 0, tzinfo=timezone.utc)
    records: list[tuple[datetime, str]] = []

    # 140 normal browsing lines across 24 hours
    for _ in range(140):
        offset_sec = rng.randint(0, 23 * 3600 + 3500)
        ts = base + timedelta(seconds=offset_sec)
        ip, ua = rng.choice(NORMAL_IPS)
        path = rng.choice(NORMAL_PATHS)
        status = rng.choices([200, 304, 404], weights=[84, 11, 5])[0]
        size = 0 if status == 304 else rng.randint(240, 48000)
        size_str = "-" if status == 304 else str(size)
        line = f'{ip} - - [{_fmt_ts(ts)}] "GET {path} HTTP/1.1" {status} {size_str} "https://shop.loglens.local/" "{ua}"'
        records.append((ts, line))

    # 70 targeted attack lines distributed across the day
    for _ in range(70):
        offset_sec = rng.randint(0, 23 * 3600 + 3500)
        ts = base + timedelta(seconds=offset_sec)
        ip, ua, method, path, status, size = rng.choice(ATTACK_SCENARIOS)
        line = f'{ip} - - [{_fmt_ts(ts)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'
        records.append((ts, line))

    # 35 brute-force 401 burst lines (3 distinct attackers at different hours)
    for ip, ua, path, count, hour in BRUTE_FORCE_IPS:
        burst_start = base + timedelta(hours=hour, minutes=14, seconds=0)
        for i in range(count):
            ts = burst_start + timedelta(seconds=i * 2)
            line = f'{ip} - - [{_fmt_ts(ts)}] "POST {path} HTTP/1.1" 401 182 "-" "{ua}"'
            records.append((ts, line))

    # 5 CLF (Common Log Format) health checks + 2 malformed lines
    for hour in (2, 7, 12, 18, 22):
        ts = base + timedelta(hours=hour, minutes=30)
        records.append((ts, f'10.0.0.1 - - [{_fmt_ts(ts)}] "GET /healthz HTTP/1.1" 200 12'))
    records.append((base + timedelta(hours=6, minutes=5), "CORRUPTED_LOG_ENTRY missing timestamp and status"))
    records.append((base + timedelta(hours=19, minutes=42), "worker[412]: upstream reset connection"))

    records.sort(key=lambda item: item[0])
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text("\n".join(line for _, line in records) + "\n", encoding="utf-8")
    print(f"Generated {len(records)} lines -> {OUTPUT_PATH} ({OUTPUT_PATH.stat().st_size:,} bytes)")


if __name__ == "__main__":
    generate()
