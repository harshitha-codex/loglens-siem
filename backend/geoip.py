"""Phase 3: GeoIP lookup resolver supporting optional MaxMind MMDB with offline fallback."""

from __future__ import annotations

from collections import Counter
import ipaddress
import os
from pathlib import Path
from typing import Any

DEFAULT_MMDB_PATHS = (
    Path(__file__).resolve().parent / "data" / "GeoLite2-City.mmdb",
    Path(__file__).resolve().parent / "data" / "GeoLite2-Country.mmdb",
)

# Representative offline GeoIP fallback database (CIDR -> location metadata).
# Used automatically when a local MaxMind .mmdb file is not configured.
# Includes common demo / RFC 5737 documentation / public ranges for offline visualization.
OFFLINE_CIDR_DB: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = [
    # RFC 5737 documentation & demo attacker IPs (spread across regions for SIEM demo)
    (ipaddress.ip_network("198.51.100.0/24"), {"country": "United States", "country_code": "US", "city": "Ashburn", "lat": 39.0438, "lon": -77.4874}),
    (ipaddress.ip_network("192.0.2.0/24"), {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041}),
    (ipaddress.ip_network("203.0.113.0/24"), {"country": "Singapore", "country_code": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198}),
    (ipaddress.ip_network("185.220.100.0/22"), {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821}),
    (ipaddress.ip_network("45.155.205.0/24"), {"country": "Russia", "country_code": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173}),
    (ipaddress.ip_network("91.134.0.0/16"), {"country": "France", "country_code": "FR", "city": "Paris", "lat": 48.8566, "lon": 2.3522}),
    (ipaddress.ip_network("103.21.244.0/22"), {"country": "India", "country_code": "IN", "city": "Mumbai", "lat": 19.0760, "lon": 72.8777}),
    (ipaddress.ip_network("114.114.0.0/16"), {"country": "China", "country_code": "CN", "city": "Nanjing", "lat": 32.0603, "lon": 118.7969}),
    (ipaddress.ip_network("193.32.160.0/22"), {"country": "Ukraine", "country_code": "UA", "city": "Kyiv", "lat": 50.4501, "lon": 30.5234}),
    (ipaddress.ip_network("104.244.40.0/21"), {"country": "United States", "country_code": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194}),
    # Broader fallback regional /8 ranges for arbitrary external IPs
    (ipaddress.ip_network("1.0.0.0/8"), {"country": "Australia", "country_code": "AU", "city": "Sydney", "lat": -33.8688, "lon": 151.2093}),
    (ipaddress.ip_network("45.0.0.0/8"), {"country": "Brazil", "country_code": "BR", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333}),
    (ipaddress.ip_network("51.0.0.0/8"), {"country": "United Kingdom", "country_code": "GB", "city": "London", "lat": 51.5072, "lon": -0.1276}),
    (ipaddress.ip_network("91.0.0.0/8"), {"country": "Germany", "country_code": "DE", "city": "Berlin", "lat": 52.5200, "lon": 13.4050}),
    (ipaddress.ip_network("103.0.0.0/8"), {"country": "Japan", "country_code": "JP", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503}),
    (ipaddress.ip_network("185.0.0.0/8"), {"country": "Poland", "country_code": "PL", "city": "Warsaw", "lat": 52.2297, "lon": 21.0122}),
    (ipaddress.ip_network("193.0.0.0/8"), {"country": "United Kingdom", "country_code": "GB", "city": "Manchester", "lat": 53.4808, "lon": -2.2426}),
    (ipaddress.ip_network("2001:db8::/32"), {"country": "United States", "country_code": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060}),
]

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class GeoIPResolver:
    """Resolves IP addresses to geographic coordinates using MaxMind MMDB or offline fallback."""

    def __init__(self, mmdb_path: str | Path | None = None) -> None:
        self._reader = None
        self._mmdb_path: Path | None = None
        self._init_maxmind(mmdb_path)

    def _init_maxmind(self, explicit_path: str | Path | None) -> None:
        candidates: list[Path] = []
        if explicit_path:
            candidates.append(Path(explicit_path))
        env_path = os.getenv("GEOIP_DB_PATH")
        if env_path:
            candidates.append(Path(env_path))
        candidates.extend(DEFAULT_MMDB_PATHS)

        existing = next((p for p in candidates if p.exists()), None)
        if not existing:
            return

        try:
            import geoip2.database  # type: ignore[import-not-found]

            self._reader = geoip2.database.Reader(str(existing))
            self._mmdb_path = existing
        except Exception:
            self._reader = None
            self._mmdb_path = None

    @property
    def backend_mode(self) -> str:
        return "maxmind_mmdb" if self._reader is not None else "offline_cidr"

    def lookup(self, ip_str: str) -> dict[str, Any]:
        """Return geographic metadata for an IPv4/IPv6 address."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return {
                "country": "Unknown",
                "country_code": "UN",
                "city": None,
                "lat": None,
                "lon": None,
                "source": "invalid",
            }

        if self._reader is not None:
            try:
                response = self._reader.city(ip_str)
                lat = response.location.latitude
                lon = response.location.longitude
                if response.country.name:
                    return {
                        "country": response.country.name,
                        "country_code": response.country.iso_code or "UN",
                        "city": response.city.name,
                        "lat": lat,
                        "lon": lon,
                        "source": "maxmind_mmdb",
                    }
            except Exception:
                pass

        # Check offline database before classifying RFC5737 doc ranges as private
        for network, meta in OFFLINE_CIDR_DB:
            if addr in network:
                return {**meta, "source": "offline_cidr"}

        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return {
                "country": "Private Network",
                "country_code": "LAN",
                "city": "Local",
                "lat": None,
                "lon": None,
                "source": "private",
            }

        return {
            "country": "Unknown",
            "country_code": "UN",
            "city": None,
            "lat": None,
            "lon": None,
            "source": "unknown",
        }

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None


def enrich_analysis_with_geoip(
    analysis: dict[str, Any],
    resolver: GeoIPResolver | None = None,
) -> dict[str, Any]:
    """Attach GeoIP metadata to top_attackers and build country-level geo_summary."""
    geo_resolver = resolver if resolver is not None else GeoIPResolver()
    country_agg: dict[str, dict[str, Any]] = {}

    for attacker in analysis.get("top_attackers", []):
        geo = geo_resolver.lookup(attacker["ip"])
        attacker["geo"] = geo

        if geo["lat"] is None or geo["lon"] is None:
            continue

        key = geo["country_code"]
        bucket = country_agg.get(key)
        if bucket is None:
            bucket = {
                "country": geo["country"],
                "country_code": geo["country_code"],
                "city": geo["city"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "attack_count": 0,
                "unique_ips": 0,
                "ips": [],
                "attack_types": Counter(),
                "top_severity": "low",
            }
            country_agg[key] = bucket

        bucket["attack_count"] += attacker["attack_count"]
        bucket["unique_ips"] += 1
        if len(bucket["ips"]) < 5:
            bucket["ips"].append(attacker["ip"])
        for attack_type, count in attacker.get("attack_types", {}).items():
            bucket["attack_types"][attack_type] += count
        if SEVERITY_ORDER.get(attacker.get("severity") or "low", 0) > SEVERITY_ORDER.get(
            bucket["top_severity"], 0
        ):
            bucket["top_severity"] = attacker["severity"]

    geo_summary = [
        {
            **bucket,
            "attack_types": dict(bucket["attack_types"].most_common()),
        }
        for bucket in sorted(country_agg.values(), key=lambda b: b["attack_count"], reverse=True)
    ]

    analysis["geo_summary"] = geo_summary
    analysis["geo_source"] = geo_resolver.backend_mode
    return analysis
