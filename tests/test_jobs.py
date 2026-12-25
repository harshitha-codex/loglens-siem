"""End-to-end tests for Phase 4: Async Job Queue & Report Export."""

from __future__ import annotations

import io
from pathlib import Path
import time

from backend.app import create_app

SAMPLE_LOG = Path(__file__).resolve().parent.parent / "sample_logs" / "demo_access.log"


def _wait_for_job(client, job_id: str, timeout: float = 5.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        res = client.get(f"/api/jobs/{job_id}")
        assert res.status_code == 200
        body = res.get_json()
        if body["status"] in {"completed", "failed"}:
            return body
        time.sleep(0.05)
    raise AssertionError(f"Job {job_id} did not finish within {timeout}s")


def test_async_job_upload_poll_report_and_export() -> None:
    app = create_app()
    client = app.test_client()

    health = client.get("/api/health").get_json()
    assert health["phase"] == 4
    assert "async_job_queue" in health["capabilities"]
    assert "report_export" in health["capabilities"]

    # 1. Upload file -> receive Job ID (202 Accepted)
    with SAMPLE_LOG.open("rb") as fh:
        create_res = client.post(
            "/api/jobs",
            data={"file": (fh, "demo_access.log")},
            content_type="multipart/form-data",
        )
    assert create_res.status_code == 202
    job = create_res.get_json()
    job_id = job["job_id"]
    assert job["filename"] == "demo_access.log"
    assert job["poll_url"] == f"/api/jobs/{job_id}"

    # 2. Poll until completed
    final_status = _wait_for_job(client, job_id)
    assert final_status["status"] == "completed"
    assert final_status["progress"] == 100

    # 3. View Report
    report_res = client.get(f"/api/jobs/{job_id}/report")
    assert report_res.status_code == 200
    report = report_res.get_json()
    assert report["job_id"] == job_id
    assert report["summary"]["parsed_lines"] == 39
    assert report["summary"]["threat_lines"] == 26
    assert len(report["geo_summary"]) >= 6

    # 4. Export JSON & CSV
    json_export = client.get(f"/api/jobs/{job_id}/export?format=json")
    assert json_export.status_code == 200
    assert "attachment" in json_export.headers.get("Content-Disposition", "")
    assert json_export.get_json()["job_id"] == job_id

    csv_export = client.get(f"/api/jobs/{job_id}/export?format=csv")
    assert csv_export.status_code == 200
    assert csv_export.mimetype == "text/csv"
    csv_lines = csv_export.get_data(as_text=True).strip().splitlines()
    assert csv_lines[0].startswith("line_number,timestamp,severity,type")
    assert len(csv_lines) == 1 + len(report["threat_events"])

    # Invalid export format
    bad_export = client.get(f"/api/jobs/{job_id}/export?format=xml")
    assert bad_export.status_code == 400

    # 5. List and delete
    list_res = client.get("/api/jobs")
    assert list_res.status_code == 200
    assert any(j["job_id"] == job_id for j in list_res.get_json()["jobs"])

    del_res = client.delete(f"/api/jobs/{job_id}")
    assert del_res.status_code == 200
    assert client.get(f"/api/jobs/{job_id}").status_code == 404


def test_async_sample_job_and_bad_extension() -> None:
    app = create_app()
    client = app.test_client()

    bad = client.post(
        "/api/jobs",
        data={"file": (io.BytesIO(b"bad"), "malware.exe")},
        content_type="multipart/form-data",
    )
    assert bad.status_code == 400

    res = client.post("/api/jobs?sample=true")
    assert res.status_code == 202
    job_id = res.get_json()["job_id"]
    final_status = _wait_for_job(client, job_id)
    assert final_status["status"] == "completed"
    # Ensure sample log file was NOT deleted
    assert SAMPLE_LOG.exists()

    # Second demo log (ecommerce_attack.log)
    eco_res = client.post("/api/jobs?sample=ecommerce")
    assert eco_res.status_code == 202
    eco_job_id = eco_res.get_json()["job_id"]
    eco_status = _wait_for_job(client, eco_job_id)
    assert eco_status["status"] == "completed"
    eco_report = client.get(f"/api/jobs/{eco_job_id}/report").get_json()
    assert eco_report["summary"]["parsed_lines"] == 250
    assert eco_report["summary"]["failed_lines"] == 2
    assert eco_report["summary"]["brute_force_ips"] == 3
