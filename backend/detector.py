"""Phase 2: Threat Detection Engine using Regex signatures and brute-force tracking."""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime
import json
from pathlib import Path
import re
import time
from typing import Any, BinaryIO, TextIO
from urllib.parse import unquote_plus

from backend.parser import DEFAULT_CHUNK_SIZE, iter_parsed_logs

DEFAULT_SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _compile_flags(flag_names: list[str] | None) -> int:
    flags = 0
    for name in flag_names or []:
        upper = name.upper()
        if upper == "IGNORECASE":
            flags |= re.IGNORECASE
        elif upper == "MULTILINE":
            flags |= re.MULTILINE
        elif upper == "DOTALL":
            flags |= re.DOTALL
    return flags


def load_signatures(path: str | Path = DEFAULT_SIGNATURES_PATH) -> dict[str, Any]:
    """Load the JSON attack signature database from disk."""
    sig_path = Path(path)
    with sig_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "signatures" not in data or not isinstance(data["signatures"], list):
        raise ValueError("signatures.json must contain a 'signatures' list")
    return data


class SignatureEngine:
    """Compiles attack regex signatures and evaluates parsed log entries."""

    def __init__(self, signature_data: dict[str, Any] | None = None, path: str | Path = DEFAULT_SIGNATURES_PATH) -> None:
        self.raw_config = signature_data if signature_data is not None else load_signatures(path)
        self.brute_force_config: dict[str, Any] = self.raw_config.get(
            "brute_force",
            {
                "status_code": 401,
                "threshold": 5,
                "window_seconds": 300,
                "type": "brute_force",
                "severity": "high",
                "risk_score": 80,
                "description": "High frequency of 401 Unauthorized responses from a single IP.",
            },
        )
        self.compiled_signatures: list[dict[str, Any]] = []
        for sig in self.raw_config["signatures"]:
            self.compiled_signatures.append(
                {
                    "id": sig["id"],
                    "name": sig["name"],
                    "type": sig["type"],
                    "severity": sig["severity"].lower(),
                    "risk_score": int(sig.get("risk_score", 50)),
                    "target": sig.get("target", "path"),
                    "regex": re.compile(sig["pattern"], _compile_flags(sig.get("flags"))),
                    "description": sig.get("description", ""),
                }
            )

    @staticmethod
    def _decode_value(value: str | None) -> str:
        if not value:
            return ""
        # Decode twice to catch double URL-encoding evasion (e.g., %252e%252e%252f)
        once = unquote_plus(value)
        return unquote_plus(once)

    def match_entry(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        """Return all regex signature matches for a single parsed log entry."""
        raw_path = entry.get("path") or ""
        decoded_path = self._decode_value(raw_path)
        raw_ua = entry.get("user_agent") or ""
        raw_ref = entry.get("referrer") or ""
        decoded_ref = self._decode_value(raw_ref)

        targets = {
            "path": (raw_path, decoded_path),
            "user_agent": (raw_ua,),
            "referrer": (raw_ref, decoded_ref),
            "any": (raw_path, decoded_path, raw_ua, decoded_ref),
        }

        matches: list[dict[str, Any]] = []
        for sig in self.compiled_signatures:
            candidates = targets.get(sig["target"], (raw_path, decoded_path))
            for candidate in candidates:
                if candidate and sig["regex"].search(candidate):
                    matches.append(
                        {
                            "id": sig["id"],
                            "name": sig["name"],
                            "type": sig["type"],
                            "severity": sig["severity"],
                            "risk_score": sig["risk_score"],
                            "target": sig["target"],
                            "description": sig["description"],
                        }
                    )
                    break
        return matches


def _parse_iso_epoch(timestamp_iso: str | None) -> float | None:
    if not timestamp_iso:
        return None
    try:
        return datetime.fromisoformat(timestamp_iso).timestamp()
    except ValueError:
        return None


def _hour_bucket(timestamp_iso: str | None) -> str:
    if not timestamp_iso:
        return "unknown"
    # Group by date + hour in UTC/local ISO prefix: 'YYYY-MM-DD HH:00'
    return f"{timestamp_iso[:10]} {timestamp_iso[11:13]}:00"


def _highest_severity(severities: list[str]) -> str | None:
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))


def score_entry(entry: dict[str, Any], threats: list[dict[str, Any]]) -> dict[str, Any]:
    """Attach threat detection tags (`severity`, `type`, `risk_score`, `threats`) to a log entry."""
    if not threats:
        entry["is_threat"] = False
        entry["severity"] = None
        entry["type"] = None
        entry["risk_score"] = 0
        entry["threats"] = []
        return entry

    # Pick the highest-severity (tie-break: highest risk_score) match as the primary tag
    primary = max(
        threats,
        key=lambda t: (SEVERITY_RANK.get(t["severity"], 0), t["risk_score"]),
    )
    max_score = primary["risk_score"]
    extra_bonus = min(15, (len(threats) - 1) * 5)

    entry["is_threat"] = True
    entry["severity"] = primary["severity"]
    entry["type"] = primary["type"]
    entry["risk_score"] = min(100, max_score + extra_bonus)
    entry["threats"] = threats
    return entry


def stream_analyze_logs(
    stream: BinaryIO | TextIO,
    engine: SignatureEngine | None = None,
    sample_limit: int = 50,
    threat_limit: int = 200,
    unparsed_limit: int = 10,
    top_attackers_limit: int = 25,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Stream-parse and analyze log lines for threats, brute force, timeline, and top attackers."""
    start = time.perf_counter()
    detector = engine if engine is not None else SignatureEngine()

    bf_cfg = detector.brute_force_config
    bf_status = int(bf_cfg.get("status_code", 401))
    bf_threshold = int(bf_cfg.get("threshold", 5))
    bf_window = int(bf_cfg.get("window_seconds", 300))

    total_lines = 0
    parsed_lines = 0
    failed_lines = 0
    threat_lines = 0
    total_threat_matches = 0
    total_bytes_sent = 0
    raw_bytes_processed = 0

    format_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    attack_type_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    unique_ips: set[str] = set()

    # Per-IP sliding window of 401 timestamps (or None count if timestamps absent)
    bf_windows: dict[str, deque[float]] = {}
    bf_fallback_counts: Counter[str] = Counter()
    bf_alerts: dict[str, dict[str, Any]] = {}

    # Timeline aggregation keyed by hour string
    timeline_map: dict[str, dict[str, Any]] = {}

    # Attacker aggregation keyed by IP
    ip_stats: dict[str, dict[str, Any]] = {}

    sample_entries: list[dict[str, Any]] = []
    threat_events: list[dict[str, Any]] = []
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
        ip = entry["ip"]
        ts_iso = entry["timestamp_iso"]
        epoch = _parse_iso_epoch(ts_iso)
        hour = _hour_bucket(ts_iso)

        total_bytes_sent += entry["bytes_sent"]
        format_counts[entry["format"]] += 1
        method_counts[entry["method"] or "UNKNOWN"] += 1
        status_counts[str(entry["status_code"])] += 1
        unique_ips.add(ip)

        # Ensure timeline bucket exists
        bucket = timeline_map.get(hour)
        if bucket is None:
            bucket = {
                "hour": hour,
                "total_requests": 0,
                "total_attacks": 0,
                "by_type": Counter(),
            }
            timeline_map[hour] = bucket
        bucket["total_requests"] += 1

        # Match regex signatures
        threats = detector.match_entry(entry)

        # Brute-force detection for repeated 401 Unauthorized responses
        if entry["status_code"] == bf_status:
            is_bf_burst = False
            if epoch is not None:
                win = bf_windows.setdefault(ip, deque())
                win.append(epoch)
                cutoff = epoch - bf_window
                while win and win[0] < cutoff:
                    win.popleft()
                if len(win) >= bf_threshold:
                    is_bf_burst = True
            else:
                bf_fallback_counts[ip] += 1
                if bf_fallback_counts[ip] >= bf_threshold:
                    is_bf_burst = True

            if is_bf_burst:
                bf_threat = {
                    "id": "brute-force-401",
                    "name": "Brute Force (Repeated 401 Unauthorized)",
                    "type": bf_cfg.get("type", "brute_force"),
                    "severity": bf_cfg.get("severity", "high").lower(),
                    "risk_score": int(bf_cfg.get("risk_score", 80)),
                    "target": "status_code",
                    "description": bf_cfg.get(
                        "description",
                        f"Exceeded {bf_threshold} HTTP {bf_status} responses within {bf_window}s.",
                    ),
                }
                threats.append(bf_threat)

                alert = bf_alerts.get(ip)
                if alert is None:
                    bf_alerts[ip] = {
                        "ip": ip,
                        "type": bf_threat["type"],
                        "severity": bf_threat["severity"],
                        "status_401_count": bf_threshold,
                        "first_seen": ts_iso or entry["timestamp"],
                        "last_seen": ts_iso or entry["timestamp"],
                        "window_seconds": bf_window,
                    }
                else:
                    alert["status_401_count"] += 1
                    alert["last_seen"] = ts_iso or entry["timestamp"]

        score_entry(entry, threats)

        if entry["is_threat"]:
            threat_lines += 1
            total_threat_matches += len(threats)
            bucket["total_attacks"] += 1
            severity_counts[entry["severity"]] += 1

            seen_types_on_line: set[str] = set()
            for threat in threats:
                attack_type = threat["type"]
                attack_type_counts[attack_type] += 1
                if attack_type not in seen_types_on_line:
                    bucket["by_type"][attack_type] += 1
                    seen_types_on_line.add(attack_type)

            # Update per-IP attacker aggregation
            stat = ip_stats.get(ip)
            if stat is None:
                stat = {
                    "ip": ip,
                    "attack_count": 0,
                    "risk_score_total": 0,
                    "max_risk_score": 0,
                    "severities": [],
                    "attack_types": Counter(),
                    "first_seen": ts_iso or entry["timestamp"],
                    "last_seen": ts_iso or entry["timestamp"],
                    "sample_paths": [],
                    "user_agents": set(),
                }
                ip_stats[ip] = stat

            stat["attack_count"] += 1
            stat["risk_score_total"] += entry["risk_score"]
            stat["max_risk_score"] = max(stat["max_risk_score"], entry["risk_score"])
            stat["severities"].append(entry["severity"])
            for attack_type in seen_types_on_line:
                stat["attack_types"][attack_type] += 1
            ts_display = ts_iso or entry["timestamp"]
            if ts_display < stat["first_seen"]:
                stat["first_seen"] = ts_display
            if ts_display > stat["last_seen"]:
                stat["last_seen"] = ts_display
            if entry["path"] and len(stat["sample_paths"]) < 3 and entry["path"] not in stat["sample_paths"]:
                stat["sample_paths"].append(entry["path"])
            if entry["user_agent"] and len(stat["user_agents"]) < 3:
                stat["user_agents"].add(entry["user_agent"])

            if len(threat_events) < threat_limit:
                threat_events.append(
                    {
                        "line_number": entry["line_number"],
                        "ip": ip,
                        "timestamp": entry["timestamp"],
                        "timestamp_iso": ts_iso,
                        "method": entry["method"],
                        "path": entry["path"],
                        "status_code": entry["status_code"],
                        "user_agent": entry["user_agent"],
                        "severity": entry["severity"],
                        "type": entry["type"],
                        "risk_score": entry["risk_score"],
                        "matched_signatures": [t["id"] for t in threats],
                        "threat_names": [t["name"] for t in threats],
                    }
                )

        if len(sample_entries) < sample_limit:
            sample_entries.append(entry)

    # Finalize timeline sorted chronologically
    timeline = [
        {
            "hour": bucket["hour"],
            "total_requests": bucket["total_requests"],
            "total_attacks": bucket["total_attacks"],
            "by_type": dict(bucket["by_type"]),
        }
        for bucket in sorted(timeline_map.values(), key=lambda b: b["hour"])
    ]

    # Finalize top attackers sorted by attack_count desc, then risk_score_total desc
    top_attackers = []
    for stat in ip_stats.values():
        top_type = stat["attack_types"].most_common(1)[0][0] if stat["attack_types"] else None
        top_attackers.append(
            {
                "ip": stat["ip"],
                "attack_count": stat["attack_count"],
                "risk_score": stat["max_risk_score"],
                "risk_score_total": stat["risk_score_total"],
                "severity": _highest_severity(stat["severities"]),
                "top_type": top_type,
                "attack_types": dict(stat["attack_types"].most_common()),
                "first_seen": stat["first_seen"],
                "last_seen": stat["last_seen"],
                "sample_paths": stat["sample_paths"],
                "user_agents": sorted(stat["user_agents"]),
            }
        )
    top_attackers.sort(key=lambda a: (a["attack_count"], a["risk_score_total"]), reverse=True)
    top_attackers = top_attackers[:top_attackers_limit]

    brute_force_alerts = sorted(
        bf_alerts.values(),
        key=lambda a: a["status_401_count"],
        reverse=True,
    )

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    return {
        "summary": {
            "total_lines": total_lines,
            "parsed_lines": parsed_lines,
            "failed_lines": failed_lines,
            "threat_lines": threat_lines,
            "total_threat_matches": total_threat_matches,
            "unique_ips": len(unique_ips),
            "unique_attackers": len(ip_stats),
            "brute_force_ips": len(brute_force_alerts),
            "total_bytes_sent": total_bytes_sent,
            "raw_bytes_processed": raw_bytes_processed,
            "chunk_size_bytes": chunk_size,
            "elapsed_ms": elapsed_ms,
            "formats": dict(format_counts),
            "methods": dict(method_counts.most_common()),
            "status_codes": dict(sorted(status_counts.items())),
            "attack_types": dict(attack_type_counts.most_common()),
            "severity_counts": dict(severity_counts),
        },
        "timeline": timeline,
        "top_attackers": top_attackers,
        "brute_force_alerts": brute_force_alerts,
        "threat_events": threat_events,
        "entries": sample_entries,
        "unparsed_samples": unparsed_samples,
    }


def analyze_file(
    file_path: str | Path,
    engine: SignatureEngine | None = None,
    sample_limit: int = 50,
    threat_limit: int = 200,
    unparsed_limit: int = 10,
    top_attackers_limit: int = 25,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Open a log file in binary mode and run streaming parse + threat analysis."""
    path = Path(file_path)
    with path.open("rb") as handle:
        result = stream_analyze_logs(
            handle,
            engine=engine,
            sample_limit=sample_limit,
            threat_limit=threat_limit,
            unparsed_limit=unparsed_limit,
            top_attackers_limit=top_attackers_limit,
            chunk_size=chunk_size,
        )
    result["source"] = path.name
    return result
