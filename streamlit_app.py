"""LogLens — Streamlit Cloud dashboard reusing the streaming parser, detector, and GeoIP modules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from backend.detector import SignatureEngine, stream_analyze_logs
from backend.geoip import GeoIPResolver, enrich_analysis_with_geoip
from backend.jobs import build_report_csv

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOGS = {
    "Demo 1 — General Attacks (40 lines)": BASE_DIR / "sample_logs" / "demo_access.log",
    "Demo 2 — 24h E-Commerce Attacks (252 lines)": BASE_DIR / "sample_logs" / "ecommerce_attack.log",
}

SEVERITY_COLORS = {
    "critical": "#f43f5e",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
}

TYPE_LABELS = {
    "sql_injection": "SQL Injection",
    "xss": "XSS",
    "directory_traversal": "Directory Traversal",
    "brute_force": "Brute Force",
    "command_injection": "Command Injection",
    "reconnaissance": "Reconnaissance",
    "scanner": "Scanner UA",
}


def fmt_type(value: str | None) -> str:
    if not value:
        return "Unknown"
    return TYPE_LABELS.get(value, value.replace("_", " ").title())


def fmt_bytes(num_bytes: int) -> str:
    value = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" or value >= 10 else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


@st.cache_resource
def get_engines() -> tuple[SignatureEngine, GeoIPResolver]:
    return SignatureEngine(), GeoIPResolver()


def analyze_binary_stream(stream: Any, source_name: str) -> dict[str, Any]:
    engine, geo = get_engines()
    result = stream_analyze_logs(stream, engine=engine)
    result["source"] = source_name
    return enrich_analysis_with_geoip(result, geo)


def render_dashboard(report: dict[str, Any]) -> None:
    summary = report["summary"]

    # Export & metadata bar
    meta_col, json_col, csv_col = st.columns([4, 1, 1])
    with meta_col:
        st.caption(
            f"**Source:** `{report.get('source', 'Uploaded Log')}` · "
            f"**Processed:** {fmt_bytes(summary['raw_bytes_processed'])} · "
            f"**Chunk size:** {fmt_bytes(summary['chunk_size_bytes'])} · "
            f"**Unparsed lines:** {summary['failed_lines']} · "
            f"**Elapsed:** {summary['elapsed_ms']} ms"
        )
    with json_col:
        st.download_button(
            "Export JSON",
            data=json.dumps(report, indent=2),
            file_name="loglens-report.json",
            mime="application/json",
            use_container_width=True,
        )
    with csv_col:
        st.download_button(
            "Export CSV",
            data=build_report_csv(report),
            file_name="loglens-report.csv",
            mime="text/csv",
            use_container_width=True,
        )

    if summary["parsed_lines"] == 0 and summary["failed_lines"] > 0:
        st.warning(
            f"No valid Apache/Nginx Common or Combined Log Format lines were found in "
            f"**{report.get('source')}** ({summary['failed_lines']} unparsed line(s)). "
            "Upload a valid `.log` file or click a **Load Demo** button in the sidebar."
        )

    # KPI Row
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Parsed Requests", f"{summary['parsed_lines']:,}", f"{summary['unique_ips']} unique IPs")
    k2.metric("Threat Lines", f"{summary['threat_lines']:,}", f"{summary['total_threat_matches']} matches")
    crit_high = summary["severity_counts"].get("critical", 0) + summary["severity_counts"].get("high", 0)
    k3.metric(
        "Critical / High",
        f"{crit_high:,}",
        f"{summary['severity_counts'].get('critical', 0)} critical · {summary['severity_counts'].get('high', 0)} high",
    )
    k4.metric("Unique Attackers", f"{summary['unique_attackers']:,}", f"{len(report.get('geo_summary', []))} countries")
    k5.metric("Brute-Force IPs", f"{summary['brute_force_ips']:,}", "Repeated 401 bursts")

    # Brute-Force Alerts
    bf_alerts = report.get("brute_force_alerts", [])
    if bf_alerts:
        st.subheader("Active Brute-Force Alerts (401 Unauthorized Bursts)")
        cols = st.columns(min(3, len(bf_alerts)))
        for idx, alert in enumerate(bf_alerts):
            with cols[idx % len(cols)]:
                st.error(
                    f"**`{alert['ip']}`** — **{alert['status_401_count']}× 401** (HIGH)\n\n"
                    f"Last seen: `{alert['last_seen']}`"
                )

    st.divider()

    # Row 1: Timeline + Severity / Attack Vectors
    left, right = st.columns([1.45, 1])

    with left:
        st.subheader("Attacks per Hour")
        timeline = report.get("timeline", [])
        if not timeline:
            st.info("No timeline data available.")
        else:
            df_time = pd.DataFrame(timeline)
            fig_time = go.Figure()
            fig_time.add_trace(
                go.Scatter(
                    x=df_time["hour"],
                    y=df_time["total_attacks"],
                    mode="lines+markers",
                    name="Attacks",
                    line={"color": "#f43f5e", "width": 3},
                )
            )
            fig_time.add_trace(
                go.Scatter(
                    x=df_time["hour"],
                    y=df_time["total_requests"],
                    mode="lines+markers",
                    name="Total Requests",
                    line={"color": "#38bdf8", "width": 2, "dash": "dash"},
                )
            )
            fig_time.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.5)",
                height=340,
                margin={"l": 10, "r": 10, "t": 15, "b": 10},
                legend={"orientation": "h", "y": 1.12},
            )
            st.plotly_chart(fig_time, use_container_width=True)

    with right:
        st.subheader("Severity Distribution")
        sev_counts = summary.get("severity_counts", {})
        if not sev_counts:
            st.info("No threat severity data available.")
        else:
            df_sev = pd.DataFrame(
                [
                    {"Severity": sev.title(), "Count": count, "Color": SEVERITY_COLORS.get(sev, "#38bdf8")}
                    for sev in ("critical", "high", "medium", "low")
                    if (count := sev_counts.get(sev, 0)) > 0
                ]
            )
            fig_sev = px.pie(
                df_sev,
                names="Severity",
                values="Count",
                hole=0.55,
                color="Severity",
                color_discrete_map={r["Severity"]: r["Color"] for _, r in df_sev.iterrows()},
            )
            fig_sev.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                height=340,
                margin={"l": 10, "r": 10, "t": 15, "b": 10},
            )
            st.plotly_chart(fig_sev, use_container_width=True)

    # Row 2: Attack Vectors Bar Chart + Attacker Geo-Map
    vec_col, map_col = st.columns([1, 1.5])

    with vec_col:
        st.subheader("Attack Vectors")
        attack_types = summary.get("attack_types", {})
        if not attack_types:
            st.info("No attack vectors detected.")
        else:
            df_vec = pd.DataFrame(
                [{"Type": fmt_type(k), "Matches": v} for k, v in attack_types.items()]
            ).sort_values("Matches")
            fig_vec = px.bar(
                df_vec,
                x="Matches",
                y="Type",
                orientation="h",
                color="Matches",
                color_continuous_scale="Turbo",
            )
            fig_vec.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.5)",
                height=380,
                coloraxis_showscale=False,
                margin={"l": 10, "r": 10, "t": 15, "b": 10},
            )
            st.plotly_chart(fig_vec, use_container_width=True)

    with map_col:
        st.subheader("Attacker Geo-Map")
        geo_summary = report.get("geo_summary", [])
        if not geo_summary:
            st.info("No external attacker locations mapped.")
        else:
            df_geo = pd.DataFrame(
                [
                    {
                        "Country": f"{g['country']} ({g['country_code']})",
                        "City": g.get("city") or "",
                        "lat": g["lat"],
                        "lon": g["lon"],
                        "Attacks": g["attack_count"],
                        "Unique IPs": g["unique_ips"],
                        "Severity": (g.get("top_severity") or "low").upper(),
                    }
                    for g in geo_summary
                ]
            )
            fig_map = px.scatter_geo(
                df_geo,
                lat="lat",
                lon="lon",
                size="Attacks",
                color="Severity",
                hover_name="Country",
                hover_data={"City": True, "Attacks": True, "Unique IPs": True, "lat": False, "lon": False},
                color_discrete_map={k.upper(): v for k, v in SEVERITY_COLORS.items()},
                projection="natural earth",
                size_max=28,
            )
            fig_map.update_geos(
                bgcolor="#0b1220",
                landcolor="#1e293b",
                oceancolor="#0b1220",
                showocean=True,
                showcountries=True,
                countrycolor="#334155",
                coastlinecolor="#334155",
            )
            fig_map.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                height=380,
                margin={"l": 0, "r": 0, "t": 10, "b": 0},
            )
            st.plotly_chart(fig_map, use_container_width=True)

    # Top Attackers Table
    st.subheader("Top Attackers")
    attackers = report.get("top_attackers", [])
    if not attackers:
        st.info("No malicious IPs detected.")
    else:
        df_att = pd.DataFrame(
            [
                {
                    "IP Address": a["ip"],
                    "Country": (a.get("geo") or {}).get("country") or "Unknown",
                    "Code": (a.get("geo") or {}).get("country_code") or "UN",
                    "Attacks": a["attack_count"],
                    "Severity": (a.get("severity") or "low").upper(),
                    "Primary Type": fmt_type(a.get("top_type")),
                    "Risk Score": a["risk_score"],
                    "Last Seen": a["last_seen"],
                    "Sample Path": (a.get("sample_paths") or [""])[0],
                }
                for a in attackers
            ]
        )
        st.dataframe(df_att, use_container_width=True, hide_index=True)

    # Threat Events Inspector with Filters
    st.subheader("Threat Events Inspector")
    events = report.get("threat_events", [])
    if not events:
        st.info("No threat events flagged.")
    else:
        f1, f2, f3 = st.columns([2, 1, 1])
        search = f1.text_input("Filter by IP, path, or user-agent", placeholder="e.g. sqlmap, /etc/passwd, 198.51...")
        sev_choice = f2.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
        all_types = sorted({e.get("type") for e in events if e.get("type")})
        type_choice = f3.selectbox("Attack Type", ["All"] + [fmt_type(t) for t in all_types])

        filtered = []
        q = search.strip().lower()
        for e in events:
            if sev_choice != "All" and (e.get("severity") or "").lower() != sev_choice.lower():
                continue
            if type_choice != "All" and fmt_type(e.get("type")) != type_choice:
                continue
            if q:
                haystack = f"{e.get('ip','')} {e.get('path','')} {e.get('user_agent','')} {e.get('type','')}".lower()
                if q not in haystack:
                    continue
            filtered.append(
                {
                    "Line": e.get("line_number"),
                    "Timestamp": e.get("timestamp_iso") or e.get("timestamp"),
                    "Severity": (e.get("severity") or "low").upper(),
                    "Type": fmt_type(e.get("type")),
                    "IP": e.get("ip"),
                    "Status": e.get("status_code"),
                    "Method": e.get("method"),
                    "Path": e.get("path"),
                }
            )
        st.caption(f"Showing {len(filtered)} of {len(events)} tagged threat events")
        st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)


def main() -> None:
    st.set_page_config(
        page_title="LogLens — Security Log Analysis",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("🛡️ LogLens — Security Log Analysis (SIEM-lite)")
    st.caption(
        "Streaming Apache/Nginx log analyzer with Regex threat signatures, brute-force detection, "
        "GeoIP mapping, and CSV/JSON report export."
    )

    with st.sidebar:
        st.header("Load Log Data")
        uploaded = st.file_uploader(
            "Upload Apache/Nginx log file",
            type=["log", "txt", "access"],
            help="Supports Common Log Format (CLF) and Combined Log Format.",
        )

        st.markdown("**Or try a built-in demo log:**")
        if st.button("Load Demo 1 (40 lines)", use_container_width=True):
            path = SAMPLE_LOGS["Demo 1 — General Attacks (40 lines)"]
            with path.open("rb") as fh:
                st.session_state["report"] = analyze_binary_stream(fh, path.name)
            st.session_state["upload_key"] = None

        if st.button("Load Demo 2 (252 lines, 24h)", use_container_width=True):
            path = SAMPLE_LOGS["Demo 2 — 24h E-Commerce Attacks (252 lines)"]
            with path.open("rb") as fh:
                st.session_state["report"] = analyze_binary_stream(fh, path.name)
            st.session_state["upload_key"] = None

        st.divider()
        engine, geo = get_engines()
        st.markdown(f"**Signatures loaded:** `{len(engine.compiled_signatures)}`")
        st.markdown(f"**GeoIP source:** `{geo.backend_mode}`")
        st.markdown("**Streaming chunk size:** `64 KB`")

    if uploaded is not None:
        upload_key = f"{uploaded.name}:{uploaded.size}"
        if st.session_state.get("upload_key") != upload_key:
            with st.spinner(f"Streaming and analyzing {uploaded.name}..."):
                uploaded.seek(0)
                st.session_state["report"] = analyze_binary_stream(uploaded, uploaded.name)
                st.session_state["upload_key"] = upload_key

    report = st.session_state.get("report")
    if not report:
        st.info(
            "👈 Upload an Apache/Nginx `.log` file from the sidebar or click **Load Demo 1** / "
            "**Load Demo 2** to explore the security dashboard."
        )
        return

    render_dashboard(report)


if __name__ == "__main__":
    main()
