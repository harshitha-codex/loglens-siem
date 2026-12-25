"""Generate a polished 16:9 PowerPoint presentation for LogLens with real dashboard screenshots."""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = BASE_DIR / "ppt_assets"
OUTPUT_PPTX = BASE_DIR / "LogLens_Presentation.pptx"

# Cohesive LogLens Dark SIEM Palette
BG = RGBColor(0x08, 0x0D, 0x18)
CARD = RGBColor(0x11, 0x1B, 0x2E)
CARD_ALT = RGBColor(0x0F, 0x17, 0x2A)
BORDER = RGBColor(0x1E, 0x2D, 0x47)
TEXT = RGBColor(0xE2, 0xE8, 0xF0)
MUTED = RGBColor(0x94, 0xA3, 0xB8)
DIM = RGBColor(0x64, 0x74, 0x8B)
CYAN = RGBColor(0x38, 0xBD, 0xF8)
EMERALD = RGBColor(0x10, 0xB9, 0x81)
ROSE = RGBColor(0xF4, 0x3F, 0x5E)
ORANGE = RGBColor(0xF9, 0x73, 0x16)
INDIGO = RGBColor(0x81, 0x8C, 0xF8)
YELLOW = RGBColor(0xEA, 0xB3, 0x08)

FONT = "Segoe UI"


def crop_screenshots() -> dict[str, Path]:
    """Crop the tall full-page Chrome screenshots into crisp landscape slide panels."""
    demo1 = Image.open(ASSETS_DIR / "shot_demo1_full.png")
    w1, h1 = demo1.size
    print(f"shot_demo1_full.png size: {w1}x{h1}")

    demo2 = Image.open(ASSETS_DIR / "shot_demo2_full.png")
    w2, h2 = demo2.size
    print(f"shot_demo2_full.png size: {w2}x{h2}")

    # Exact proportional crops matching the rendered layout bands
    crops = {
        "landing": ASSETS_DIR / "shot_landing.png",
        "d1_top": ASSETS_DIR / "crop_d1_top.png",
        "d1_mid": ASSETS_DIR / "crop_d1_mid.png",
        "d1_bot": ASSETS_DIR / "crop_d1_bot.png",
        "d2_top": ASSETS_DIR / "crop_d2_top.png",
    }

    # Demo 1 bands: header + KPIs + BF alerts + Attacks per Hour
    demo1.crop((0, 0, w1, int(h1 * 0.312))).save(crops["d1_top"])
    # Demo 1 middle: Attack Vectors + Severity Donut + Attacker Geo-Map
    demo1.crop((0, int(h1 * 0.314), w1, int(h1 * 0.678))).save(crops["d1_mid"])
    # Demo 1 bottom: Top Attackers table + Threat Events Inspector
    demo1.crop((0, int(h1 * 0.68), w1, h1)).save(crops["d1_bot"])
    # Demo 2 overview: header + KPIs + BF alerts + 24h Attacks per Hour + Attack Vectors + Donut
    demo2.crop((0, 0, w2, int(h2 * 0.456))).save(crops["d2_top"])

    return crops


def build_benchmark_chart() -> Path:
    """Create a dark-mode high-DPI matplotlib chart comparing Naive vs Streaming peak RAM."""
    out_path = ASSETS_DIR / "benchmark_chart.png"
    labels = ["20,000 lines\n(2.26 MB log)", "100,000 lines\n(11.29 MB log)"]
    naive_mb = [23.41, 115.38]
    stream_mb = [1.22, 3.76]

    x = np.arange(len(labels))
    width = 0.34

    fig, ax = plt.subplots(figsize=(6.8, 4.1), dpi=220)
    fig.patch.set_facecolor("#111b2e")
    ax.set_facecolor("#0b1220")

    b1 = ax.bar(x - width / 2, naive_mb, width, label="Naive Full-File Load (RAM)", color="#f43f5e", edgecolor="#fda4af", linewidth=0.6)
    b2 = ax.bar(x + width / 2, stream_mb, width, label="LogLens 64 KiB Streaming", color="#10b981", edgecolor="#6ee7b7", linewidth=0.6)

    for bar in b1:
        val = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, val + 2.5, f"{val:.2f} MB", ha="center", va="bottom", color="#fda4af", fontsize=10, fontweight="bold")
    for bar, ratio in zip(b2, ("19.3× less", "30.7× less")):
        val = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, val + 2.5, f"{val:.2f} MB\n({ratio})", ha="center", va="bottom", color="#6ee7b7", fontsize=9.5, fontweight="bold")

    ax.set_ylabel("Peak Python RAM (MB)", color="#cbd5e1", fontsize=10.5)
    ax.set_title("Peak Memory Usage: Full Load vs. Chunked Streaming", color="#e2e8f0", fontsize=12.5, fontweight="bold", pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, color="#e2e8f0", fontsize=10)
    ax.set_ylim(0, 142)
    ax.tick_params(axis="y", colors="#94a3b8")
    ax.grid(axis="y", color="#1e2d47", linestyle="--", linewidth=0.8)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color("#2d4266")

    ax.legend(facecolor="#111b2e", edgecolor="#2d4266", labelcolor="#e2e8f0", fontsize=9.5, loc="upper left")
    fig.tight_layout()
    fig.savefig(out_path, facecolor=fig.get_facecolor())
    plt.close(fig)
    return out_path


def set_bg(slide, color=BG) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_rect(slide, x, y, w, h, fill_color=CARD, line_color=BORDER, radius=0.04, line_pt=1.0):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.adjustments[0] = radius
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    if line_color is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line_color
        shape.line.width = Pt(line_pt)
    return shape


def add_text(slide, x, y, w, h, text, size=14, color=TEXT, bold=False, align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP, font=FONT):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return box


def add_bullets(slide, x, y, w, h, items: list[tuple[str, str]], size=13, spacing=10) -> None:
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(spacing)
        p.line_spacing = 1.2
        r_dot = p.add_run()
        r_dot.text = "▸ "
        r_dot.font.name = FONT
        r_dot.font.size = Pt(size)
        r_dot.font.bold = True
        r_dot.font.color.rgb = CYAN
        if lead:
            r_lead = p.add_run()
            r_lead.text = lead + " "
            r_lead.font.name = FONT
            r_lead.font.size = Pt(size)
            r_lead.font.bold = True
            r_lead.font.color.rgb = TEXT
        r_body = p.add_run()
        r_body.text = body
        r_body.font.name = FONT
        r_body.font.size = Pt(size)
        r_body.font.color.rgb = MUTED


def add_header(slide, kicker: str, title: str, slide_num: int, total_slides: int = 12) -> None:
    # Subtle top accent bar
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.06))
    bar.fill.solid()
    bar.fill.fore_color.rgb = CYAN
    bar.line.fill.background()

    add_text(slide, 0.65, 0.30, 8.0, 0.28, kicker.upper(), size=10.5, color=CYAN, bold=True)
    add_text(slide, 0.65, 0.56, 11.5, 0.52, title, size=24, color=TEXT, bold=True)
    add_text(slide, 11.8, 7.05, 0.95, 0.28, f"{slide_num} / {total_slides}", size=10, color=DIM, align=PP_ALIGN.RIGHT)
    add_text(slide, 0.65, 7.05, 6.5, 0.28, "LogLens — Simplified Security Log Analysis (SIEM-lite)", size=9.5, color=DIM)


def add_image_fit(slide, img_path: Path, x: float, y: float, max_w: float, max_h: float, border: bool = True) -> None:
    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w = iw * ratio
    h = ih * ratio
    px = x + (max_w - w) / 2
    py = y + (max_h - h) / 2
    if border:
        add_rect(slide, px - 0.04, py - 0.04, w + 0.08, h + 0.08, fill_color=CARD_ALT, line_color=BORDER, radius=0.02, line_pt=1.2)
    slide.shapes.add_picture(str(img_path), Inches(px), Inches(py), width=Inches(w), height=Inches(h))


def build_presentation() -> None:
    crops = crop_screenshots()
    bench_chart = build_benchmark_chart()

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # ------------------------------------------------------------------
    # SLIDE 1 — Title Slide
    # ------------------------------------------------------------------
    s1 = prs.slides.add_slide(blank)
    set_bg(s1)
    accent = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.10))
    accent.fill.solid()
    accent.fill.fore_color.rgb = CYAN
    accent.line.fill.background()

    # Decorative shield badge card
    add_rect(s1, 0.85, 1.45, 1.0, 1.0, fill_color=CYAN, line_color=None, radius=0.22)
    add_text(s1, 0.85, 1.56, 1.0, 0.8, "LL", size=34, color=BG, bold=True, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)

    add_text(s1, 0.85, 2.75, 10.5, 0.9, "LogLens", size=54, color=TEXT, bold=True)
    add_text(s1, 0.85, 3.68, 10.8, 0.65, "Simplified Security Log Analysis (SIEM-lite)", size=26, color=CYAN, bold=False)
    add_text(
        s1, 0.85, 4.42, 9.8, 0.85,
        "Automated Apache/Nginx log parsing, Regex threat detection, brute-force burst alerts,\nGeoIP attack mapping, async job processing & interactive dashboards.",
        size=15.5, color=MUTED,
    )

    add_rect(s1, 0.85, 5.85, 11.6, 0.95, fill_color=CARD, line_color=BORDER, radius=0.08)
    add_text(s1, 1.15, 6.02, 3.8, 0.6, "Author\nHarshitha", size=12.5, color=TEXT, bold=True)
    add_text(s1, 4.85, 6.02, 4.6, 0.6, "GitHub Repository\ngithub.com/harshitha-codex/loglens-siem", size=12.5, color=CYAN, bold=False)
    add_text(s1, 9.65, 6.02, 2.6, 0.6, "Domain\nCybersecurity  |  2026", size=12.5, color=MUTED, align=PP_ALIGN.RIGHT)

    # ------------------------------------------------------------------
    # SLIDE 2 — Problem Statement & Overview
    # ------------------------------------------------------------------
    s2 = prs.slides.add_slide(blank)
    set_bg(s2)
    add_header(s2, "Overview", "Problem Statement & LogLens Solution", 2)

    add_rect(s2, 0.65, 1.45, 5.85, 5.2, fill_color=CARD, line_color=BORDER, radius=0.04)
    add_text(s2, 0.95, 1.72, 5.2, 0.4, "The Challenge", size=18, color=ROSE, bold=True)
    add_bullets(s2, 0.95, 2.28, 5.2, 4.0, [
        ("Massive Log Volumes:", "A single day of Apache/Nginx access logs can reach 500 MB – 1 GB+ (millions of lines)."),
        ("Manual Review Is Impossible:", "SysAdmins cannot grep through unstructured logs manually to spot active attacks."),
        ("Browser Crashes:", "Loading large log files directly into client-side RAM freezes or crashes the browser."),
        ("Hidden Attack Vectors:", "Encoded payloads (e.g. ..%2F..%2F) and repeated 401 bursts evade simple string checks."),
    ], size=14, spacing=14)

    add_rect(s2, 6.83, 1.45, 5.85, 5.2, fill_color=CARD, line_color=BORDER, radius=0.04)
    add_text(s2, 7.13, 1.72, 5.2, 0.4, "The LogLens Solution", size=18, color=EMERALD, bold=True)
    add_bullets(s2, 7.13, 2.28, 5.2, 4.0, [
        ("Who Attacked You:", "Identifies top malicious IPs, automated scanners, and global GeoIP origins."),
        ("How They Attacked:", "Detects SQLi, XSS, Directory Traversal, Command Injection, Recon & Brute Force."),
        ("When It Happened:", "Hourly attack timeline overlays malicious events against total HTTP traffic."),
        ("Built for Scale:", "64 KiB chunked streaming backend achieves 30.7× lower peak RAM vs. full loading."),
    ], size=14, spacing=14)

    # ------------------------------------------------------------------
    # SLIDE 3 — System Architecture
    # ------------------------------------------------------------------
    s3 = prs.slides.add_slide(blank)
    set_bg(s3)
    add_header(s3, "Architecture", "End-to-End Streaming SIEM-lite Pipeline", 3)

    stages = [
        ("1. Upload / Stream", "Multipart .log upload\nor raw HTTP stream\n64 KiB disk spool", CYAN),
        ("2. Parser Engine", "CLF & Combined Regex\nIP, Timestamp, Method,\nPath, Status, UA", INDIGO),
        ("3. Threat Detector", "JSON Signatures (11)\nDouble URL-decode\n401 Brute-Force Window", ROSE),
        ("4. GeoIP & Aggreg.", "MaxMind MMDB +\nOffline CIDR fallback\nHourly & IP Stats", ORANGE),
        ("5. Async Job Queue", "ThreadPoolExecutor\nPOST 202 → Job ID\nPoll 0–100% progress", YELLOW),
        ("6. Dashboards", "React + Recharts UI\nStreamlit Cloud App\nJSON & CSV Export", EMERALD),
    ]

    box_w = 1.82
    gap = 0.24
    start_x = 0.60
    for idx, (st_title, st_body, st_color) in enumerate(stages):
        bx = start_x + idx * (box_w + gap)
        add_rect(s3, bx, 1.85, box_w, 2.05, fill_color=CARD, line_color=st_color, radius=0.07, line_pt=1.8)
        add_text(s3, bx + 0.12, 2.02, box_w - 0.24, 0.5, st_title, size=12.5, color=st_color, bold=True, align=PP_ALIGN.CENTER)
        add_text(s3, bx + 0.12, 2.62, box_w - 0.24, 1.15, st_body, size=11, color=TEXT, align=PP_ALIGN.CENTER)
        if idx < len(stages) - 1:
            add_text(s3, bx + box_w, 2.62, gap, 0.4, "→", size=18, color=MUTED, bold=True, align=PP_ALIGN.CENTER)

    # Tech stack cards below
    stack = [
        ("Backend", "Python 3.13 · Flask · Flask-CORS\nThreadPoolExecutor · Gunicorn", CYAN),
        ("Detection & GeoIP", "Regex Engine · signatures.json\nSliding-window 401 · MaxMind / CIDR", ROSE),
        ("Frontend Dashboards", "React 18 · Vite · Recharts · d3-geo\nStreamlit · Plotly (Cloud Deployed)", EMERALD),
        ("Quality & DevOps", "pytest (14 tests) · AppTest\nMulti-stage Dockerfile · Benchmark", ORANGE),
    ]
    cw = 2.86
    cgap = 0.20
    for idx, (label, desc, col) in enumerate(stack):
        cx = 0.65 + idx * (cw + cgap)
        add_rect(s3, cx, 4.55, cw, 1.65, fill_color=CARD_ALT, line_color=BORDER, radius=0.06)
        add_text(s3, cx + 0.18, 4.78, cw - 0.36, 0.38, label, size=14, color=col, bold=True)
        add_text(s3, cx + 0.18, 5.22, cw - 0.36, 0.85, desc, size=11.5, color=MUTED)

    # ------------------------------------------------------------------
    # SLIDE 4 — Phase 1: Parser Engine
    # ------------------------------------------------------------------
    s4 = prs.slides.add_slide(blank)
    set_bg(s4)
    add_header(s4, "Phase 1", "The Streaming Parser Engine (backend/parser.py)", 4)

    add_rect(s4, 0.65, 1.40, 5.9, 5.2, fill_color=CARD, line_color=BORDER, radius=0.04)
    add_text(s4, 0.95, 1.65, 5.3, 0.4, "Key Engineering Design", size=17, color=CYAN, bold=True)
    add_bullets(s4, 0.95, 2.20, 5.3, 4.1, [
        ("Dual Format Support:", "Parses both Apache/Nginx Common (CLF) and Combined Log Formats including IPv4, IPv6, and escaped quotes."),
        ("Chunked Line Generator:", "iter_lines_chunked() reads 64 KiB at a time and handles lines split across chunk boundaries cleanly."),
        ("Fault Tolerance:", "Malformed or blank lines are tracked in failed_lines and bounded unparsed_samples without crashing."),
        ("API Endpoints:", "POST /api/parse (multipart upload), POST /api/parse/stream (zero-spool raw stream), POST /api/parse/sample."),
    ], size=13, spacing=13)

    add_rect(s4, 6.85, 1.40, 5.83, 5.2, fill_color=CARD, line_color=BORDER, radius=0.04)
    add_text(s4, 7.15, 1.65, 5.2, 0.4, "Extracted Structured JSON Fields", size=17, color=EMERALD, bold=True)
    fields = [
        ("ip", "Client IPv4 or IPv6 address"),
        ("timestamp / _iso", "CLF timestamp normalized to ISO 8601"),
        ("method", "HTTP verb (GET, POST, etc.)"),
        ("path", "Full request URI & query payload"),
        ("protocol", "HTTP version (e.g. HTTP/1.1)"),
        ("status_code", "Integer HTTP status (200, 401, 403...)"),
        ("bytes_sent", "Response size (0 when '-')"),
        ("referrer", "Unescaped Referer header (Combined)"),
        ("user_agent", "Client / scanner UA string (Combined)"),
        ("format / line_no", "'clf' or 'combined' + source line #"),
    ]
    for i, (fname, fdesc) in enumerate(fields):
        ry = 2.22 + i * 0.42
        add_rect(s4, 7.15, ry, 1.85, 0.34, fill_color=CARD_ALT, line_color=BORDER, radius=0.12)
        add_text(s4, 7.22, ry + 0.02, 1.72, 0.30, fname, size=10.5, color=CYAN, bold=True, font="Consolas")
        add_text(s4, 9.14, ry + 0.02, 3.35, 0.30, fdesc, size=11, color=TEXT)

    # ------------------------------------------------------------------
    # SLIDE 5 — Phase 2: Threat Detection Engine
    # ------------------------------------------------------------------
    s5 = prs.slides.add_slide(blank)
    set_bg(s5)
    add_header(s5, "Phase 2", "Threat Detection Engine (signatures.json & detector.py)", 5)

    sig_cards = [
        ("SQL Injection", "CRITICAL / HIGH", ROSE, "' OR 1=1, UNION SELECT, DROP TABLE,\nSLEEP(), information_schema"),
        ("Cross-Site Scripting", "HIGH / MEDIUM", ORANGE, "<script> tags, javascript: URIs,\ninline DOM handlers (onerror=)"),
        ("Directory Traversal", "HIGH", ORANGE, "../../etc/passwd, /etc/shadow,\n..\\win.ini & double URL-encoding"),
        ("Command Injection", "CRITICAL", ROSE, "Shell chaining (;, |, &&) followed by\ncat, whoami, bash, curl, wget"),
        ("Brute Force (401)", "HIGH", YELLOW, "Sliding-window rule: ≥5 HTTP 401\nresponses from 1 IP within 300s"),
        ("Recon & Scanners", "MEDIUM", CYAN, "/.env, /.git, /wp-login.php, plus\nsqlmap, Nikto, Hydra, nuclei UAs"),
    ]

    for i, (cname, csev, ccol, cdesc) in enumerate(sig_cards):
        col_i = i % 3
        row_i = i // 3
        cx = 0.65 + col_i * 4.08
        cy = 1.45 + row_i * 2.05
        add_rect(s5, cx, cy, 3.85, 1.82, fill_color=CARD, line_color=BORDER, radius=0.05)
        add_text(s5, cx + 0.22, cy + 0.18, 2.6, 0.38, cname, size=15.5, color=TEXT, bold=True)
        add_rect(s5, cx + 0.22, cy + 0.60, 1.65, 0.28, fill_color=CARD_ALT, line_color=ccol, radius=0.35, line_pt=1.2)
        add_text(s5, cx + 0.26, cy + 0.61, 1.57, 0.26, csev, size=8.5, color=ccol, bold=True, align=PP_ALIGN.CENTER)
        add_text(s5, cx + 0.22, cy + 1.02, 3.4, 0.68, cdesc, size=11.5, color=MUTED)

    add_rect(s5, 0.65, 5.65, 12.03, 1.05, fill_color=CARD_ALT, line_color=CYAN, radius=0.06, line_pt=1.2)
    add_text(
        s5, 0.92, 5.80, 11.5, 0.78,
        "Scoring & Evasion Handling:  Every matched log entry is tagged with primary severity, attack type, matched signature IDs, and a capped risk_score (0–100).\n"
        "Paths & referrers are double URL-decoded before matching so obfuscated attacks like ..%252F..%252Fetc%252Fpasswd are reliably caught.",
        size=12, color=TEXT,
    )

    # ------------------------------------------------------------------
    # SLIDE 6 — Live Output: Landing Screen
    # ------------------------------------------------------------------
    s6 = prs.slides.add_slide(blank)
    set_bg(s6)
    add_header(s6, "Live Output  ·  React UI", "Dashboard Landing & One-Click Demo Controls", 6)
    add_image_fit(s6, crops["landing"], 0.65, 1.25, 12.03, 5.45)
    add_text(
        s6, 0.65, 6.72, 12.03, 0.30,
        "Actual browser capture (http://127.0.0.1:5000) — drag-and-drop .log upload, Load Demo Log, and Demo 2 (24h E-Commerce Log).",
        size=10.5, color=MUTED, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 7 — Live Output: Demo 1 Top (KPIs + BF Alerts + Timeline)
    # ------------------------------------------------------------------
    s7 = prs.slides.add_slide(blank)
    set_bg(s7)
    add_header(s7, "Live Output  ·  Demo 1 (demo_access.log)", "KPI Summary, Brute-Force Alerts & Attacks per Hour", 7)
    add_image_fit(s7, crops["d1_top"], 0.65, 1.22, 12.03, 5.45)
    add_text(
        s7, 0.65, 6.72, 12.03, 0.30,
        "Async Job ID 4bcb6f3848cb completed in 9.64 ms: 39 parsed requests, 26 threat lines (41 matches), 19 critical/high, 2 brute-force IPs (8× & 6× HTTP 401).",
        size=10.5, color=MUTED, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 8 — Live Output: Demo 1 Middle (Vectors, Donut, Geo-Map)
    # ------------------------------------------------------------------
    s8 = prs.slides.add_slide(blank)
    set_bg(s8)
    add_header(s8, "Live Output  ·  Demo 1 (demo_access.log)", "Attack Vectors, Severity Distribution & Attacker Geo-Map", 8)
    add_image_fit(s8, crops["d1_mid"], 0.65, 1.22, 12.03, 5.45)
    add_text(
        s8, 0.65, 6.72, 12.03, 0.30,
        "Offline SVG world Geo-Map (d3-geo + world-atlas) mapping 8 malicious countries with severity-coded bubbles; MaxMind GeoLite2 .mmdb auto-supported.",
        size=10.5, color=MUTED, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 9 — Live Output: Demo 1 Bottom (Top Attackers & Events)
    # ------------------------------------------------------------------
    s9 = prs.slides.add_slide(blank)
    set_bg(s9)
    add_header(s9, "Live Output  ·  Demo 1 (demo_access.log)", "Top Attackers Table & Filterable Threat Events Inspector", 9)
    add_image_fit(s9, crops["d1_bot"], 0.65, 1.22, 12.03, 5.45)
    add_text(
        s9, 0.65, 6.72, 12.03, 0.30,
        "Expandable attacker rows show sample payloads & user-agents; Threat Events Inspector filters live by keyword, severity, and attack type.",
        size=10.5, color=MUTED, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 10 — Live Output: Demo 2 (24h E-Commerce Log)
    # ------------------------------------------------------------------
    s10 = prs.slides.add_slide(blank)
    set_bg(s10)
    add_header(s10, "Live Output  ·  Demo 2 (ecommerce_attack.log)", "24-Hour E-Commerce Attack Scenario (252 Lines)", 10)
    add_image_fit(s10, crops["d2_top"], 0.65, 1.22, 12.03, 5.45)
    add_text(
        s10, 0.65, 6.72, 12.03, 0.30,
        "Job ID 364af5be4cb0 (63.33 ms): 250 parsed (2 malformed), 97 threat lines (172 matches), 66 critical/high, 11 attackers across 10 countries & 3 brute-force IPs.",
        size=10.5, color=MUTED, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 11 — Phase 4: Performance Benchmark & Async Jobs
    # ------------------------------------------------------------------
    s11 = prs.slides.add_slide(blank)
    set_bg(s11)
    add_header(s11, "Phase 4  ·  Optimization & Scale", "Streaming vs. Full-Load Benchmark & Async Job Queue", 11)

    add_image_fit(s11, bench_chart, 0.65, 1.42, 7.15, 4.45)

    add_rect(s11, 8.05, 1.42, 4.63, 4.45, fill_color=CARD, line_color=BORDER, radius=0.05)
    add_text(s11, 8.32, 1.66, 4.1, 0.38, "Async Job Queue Flow", size=16.5, color=CYAN, bold=True)
    add_bullets(s11, 8.32, 2.18, 4.1, 3.5, [
        ("Upload (202 Accepted):", "POST /api/jobs spools file to disk in 64 KiB chunks & returns job_id immediately."),
        ("Poll Status:", "GET /api/jobs/<id> reports live bytes_processed & progress (0–100%)."),
        ("View Report:", "GET /api/jobs/<id>/report delivers full enriched JSON once finished."),
        ("Export & Cleanup:", "GET /api/jobs/<id>/export?format=csv|json; temp upload auto-deleted in finally."),
    ], size=12, spacing=12)

    add_rect(s11, 0.65, 6.08, 12.03, 0.68, fill_color=CARD_ALT, line_color=EMERALD, radius=0.08, line_pt=1.2)
    add_text(
        s11, 0.90, 6.21, 11.5, 0.42,
        "Measured with Python tracemalloc (scripts/benchmark.py):   100,000 lines (11.29 MB)  →  115.38 MB naive  vs.  3.76 MB streaming  (30.7× lower peak RAM!)",
        size=12.5, color=EMERALD, bold=True, align=PP_ALIGN.CENTER,
    )

    # ------------------------------------------------------------------
    # SLIDE 12 — Testing, Deliverables & Conclusion
    # ------------------------------------------------------------------
    s12 = prs.slides.add_slide(blank)
    set_bg(s12)
    add_header(s12, "Wrap-Up", "Verification, Deliverables & Future Roadmap", 12)

    # 4 metric cards
    metrics = [
        ("14 / 14", "pytest Tests Passed", EMERALD),
        ("30.7×", "Lower Peak RAM", CYAN),
        ("11 + 1", "Signatures + BF Rule", ORANGE),
        ("2 Apps", "React + Streamlit UI", INDIGO),
    ]
    mw = 2.86
    mgap = 0.20
    for i, (big, sub, col) in enumerate(metrics):
        mx = 0.65 + i * (mw + mgap)
        add_rect(s12, mx, 1.42, mw, 1.35, fill_color=CARD, line_color=col, radius=0.08, line_pt=1.5)
        add_text(s12, mx, 1.56, mw, 0.68, big, size=32, color=col, bold=True, align=PP_ALIGN.CENTER)
        add_text(s12, mx, 2.26, mw, 0.34, sub, size=12, color=TEXT, align=PP_ALIGN.CENTER)

    add_rect(s12, 0.65, 3.05, 5.85, 2.85, fill_color=CARD, line_color=BORDER, radius=0.05)
    add_text(s12, 0.95, 3.28, 5.2, 0.38, "Project Deliverables", size=16.5, color=EMERALD, bold=True)
    add_bullets(s12, 0.95, 3.76, 5.2, 2.0, [
        ("GitHub Repository:", "github.com/harshitha-codex/loglens-siem"),
        ("Live Cloud Hosting:", "Streamlit Cloud (streamlit_app.py) + Dockerfile"),
        ("Demo Logs:", "demo_access.log (40 lines) & ecommerce_attack.log (252 lines)"),
        ("Performance Note:", "PERFORMANCE.md with benchmark & streaming analysis"),
    ], size=12.5, spacing=10)

    add_rect(s12, 6.83, 3.05, 5.85, 2.85, fill_color=CARD, line_color=BORDER, radius=0.05)
    add_text(s12, 7.13, 3.28, 5.2, 0.38, "Future Production Scaling", size=16.5, color=CYAN, bold=True)
    add_bullets(s12, 7.13, 3.76, 5.2, 2.0, [
        ("Distributed Queue:", "Swap in-memory ThreadPoolExecutor with Redis + Celery."),
        ("Object Storage:", "Pre-signed S3 / GCS uploads for multi-GB enterprise logs."),
        ("Cardinality Sketches:", "Use HyperLogLog for tens of millions of unique IPs."),
        ("Live Threat Feeds:", "Connect MaxMind GeoLite2 .mmdb & real-time log tailing."),
    ], size=12.5, spacing=10)

    add_rect(s12, 0.65, 6.12, 12.03, 0.68, fill_color=CARD_ALT, line_color=CYAN, radius=0.08, line_pt=1.2)
    add_text(
        s12, 0.9, 6.22, 11.5, 0.45,
        "Thank You!   ·   LogLens — Simplified Security Log Analysis   ·   github.com/harshitha-codex/loglens-siem",
        size=14, color=TEXT, bold=True, align=PP_ALIGN.CENTER,
    )

    prs.save(str(OUTPUT_PPTX))
    print(f"Saved presentation -> {OUTPUT_PPTX} ({OUTPUT_PPTX.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_presentation()
