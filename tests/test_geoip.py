"""Unit and API tests for Phase 3: GeoIP Enrichment."""

from __future__ import annotations

from backend.app import create_app
from backend.geoip import GeoIPResolver


def test_geoip_resolver_demo_and_private_ips() -> None:
    resolver = GeoIPResolver()
    us = resolver.lookup("198.51.100.24")
    assert us["country_code"] == "US"
    assert us["lat"] is not None and us["lon"] is not None

    ru = resolver.lookup("45.155.205.11")
    assert ru["country_code"] == "RU"

    cn = resolver.lookup("114.114.114.114")
    assert cn["country_code"] == "CN"

    lan = resolver.lookup("192.168.1.10")
    assert lan["country_code"] == "LAN"
    assert lan["lat"] is None


def test_api_analyze_sample_includes_geoip_summary() -> None:
    app = create_app()
    client = app.test_client()

    health = client.get("/api/health").get_json()
    assert health["phase"] >= 3
    assert health["geoip_mode"] in {"maxmind_mmdb", "offline_cidr"}

    geo_res = client.get("/api/geoip/185.220.101.34")
    assert geo_res.status_code == 200
    assert geo_res.get_json()["country_code"] == "DE"

    res = client.post("/api/analyze/sample")
    assert res.status_code == 200
    data = res.get_json()
    assert "geo_summary" in data
    assert len(data["geo_summary"]) >= 6
    assert all("geo" in attacker for attacker in data["top_attackers"])
    codes = {entry["country_code"] for entry in data["geo_summary"]}
    assert {"US", "DE", "RU", "CN", "FR", "IN", "NL", "UA"} <= codes
