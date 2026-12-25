"""Phase 4: Async Job Queue with chunked disk spooling, live progress tracking, and CSV/JSON export."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import io
from pathlib import Path
import threading
from typing import Any, BinaryIO
import uuid

from backend.detector import SignatureEngine, stream_analyze_logs
from backend.geoip import GeoIPResolver, enrich_analysis_with_geoip
from backend.parser import DEFAULT_CHUNK_SIZE

BASE_DIR = Path(__file__).resolve().parent.parent
UPLOADS_DIR = BASE_DIR / "uploads"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class _ProgressReader:
    """Thin binary stream wrapper that reports bytes read on each chunk."""

    def __init__(self, handle: BinaryIO, total_bytes: int, on_progress: Any) -> None:
        self._handle = handle
        self._total_bytes = max(1, total_bytes)
        self._read_bytes = 0
        self._on_progress = on_progress

    def read(self, size: int = -1) -> bytes:
        chunk = self._handle.read(size)
        if chunk:
            self._read_bytes += len(chunk)
            pct = min(99, int((self._read_bytes / self._total_bytes) * 100))
            self._on_progress(self._read_bytes, pct)
        return chunk


def save_stream_to_temp(stream: BinaryIO, target_path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Write an incoming binary upload stream to disk in fixed-size chunks (never loading into RAM)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    bytes_written = 0
    with target_path.open("wb") as out:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            out.write(chunk)
            bytes_written += len(chunk)
    return bytes_written


def build_report_csv(report: dict[str, Any]) -> str:
    """Serialize threat events and attacker geo metadata from a report into CSV text."""
    geo_by_ip = {
        attacker["ip"]: (attacker.get("geo") or {})
        for attacker in report.get("top_attackers", [])
    }

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "line_number",
            "timestamp",
            "severity",
            "type",
            "risk_score",
            "ip",
            "country",
            "country_code",
            "method",
            "status_code",
            "path",
            "user_agent",
            "matched_signatures",
        ]
    )

    for event in report.get("threat_events", []):
        geo = geo_by_ip.get(event.get("ip", ""), {})
        writer.writerow(
            [
                event.get("line_number", ""),
                event.get("timestamp_iso") or event.get("timestamp") or "",
                event.get("severity") or "",
                event.get("type") or "",
                event.get("risk_score", 0),
                event.get("ip") or "",
                geo.get("country") or "",
                geo.get("country_code") or "",
                event.get("method") or "",
                event.get("status_code") or "",
                event.get("path") or "",
                event.get("user_agent") or "",
                ";".join(event.get("matched_signatures") or []),
            ]
        )

    return buffer.getvalue()


class JobManager:
    """In-memory async job queue backed by a thread pool for large log file analysis."""

    def __init__(
        self,
        signature_engine: SignatureEngine,
        geo_resolver: GeoIPResolver,
        uploads_dir: Path = UPLOADS_DIR,
        max_workers: int = 2,
    ) -> None:
        self._engine = signature_engine
        self._geo_resolver = geo_resolver
        self._uploads_dir = uploads_dir
        self._uploads_dir.mkdir(parents=True, exist_ok=True)
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="loglens-job")
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def _public_metadata(self, job: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "filename": job["filename"],
            "file_size_bytes": job["file_size_bytes"],
            "bytes_processed": job["bytes_processed"],
            "status": job["status"],
            "progress": job["progress"],
            "created_at": job["created_at"],
            "started_at": job["started_at"],
            "completed_at": job["completed_at"],
            "error": job["error"],
            "poll_url": f"/api/jobs/{job['job_id']}",
            "report_url": f"/api/jobs/{job['job_id']}/report",
        }

    def submit_file(
        self,
        file_path: Path,
        filename: str,
        file_size_bytes: int,
        delete_after: bool = True,
        sample_limit: int = 50,
        threat_limit: int = 200,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        job_record: dict[str, Any] = {
            "job_id": job_id,
            "filename": filename,
            "file_size_bytes": file_size_bytes,
            "bytes_processed": 0,
            "status": "queued",
            "progress": 0,
            "created_at": _utc_now_iso(),
            "started_at": None,
            "completed_at": None,
            "error": None,
            "result": None,
        }

        with self._lock:
            self._jobs[job_id] = job_record
            meta = self._public_metadata(job_record)

        self._executor.submit(
            self._run_job,
            job_id,
            file_path,
            filename,
            file_size_bytes,
            delete_after,
            sample_limit,
            threat_limit,
            chunk_size,
        )
        return meta

    def submit_upload_stream(
        self,
        stream: BinaryIO,
        filename: str,
        sample_limit: int = 50,
        threat_limit: int = 200,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> dict[str, Any]:
        temp_name = f"{uuid.uuid4().hex}.log"
        temp_path = self._uploads_dir / temp_name
        size_bytes = save_stream_to_temp(stream, temp_path, chunk_size=chunk_size)
        return self.submit_file(
            file_path=temp_path,
            filename=filename,
            file_size_bytes=size_bytes,
            delete_after=True,
            sample_limit=sample_limit,
            threat_limit=threat_limit,
            chunk_size=chunk_size,
        )

    def _run_job(
        self,
        job_id: str,
        file_path: Path,
        filename: str,
        file_size_bytes: int,
        delete_after: bool,
        sample_limit: int,
        threat_limit: int,
        chunk_size: int,
    ) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job["status"] = "processing"
            job["started_at"] = _utc_now_iso()

        def on_progress(bytes_read: int, pct: int) -> None:
            with self._lock:
                if job_id in self._jobs:
                    self._jobs[job_id]["bytes_processed"] = bytes_read
                    self._jobs[job_id]["progress"] = pct

        try:
            with file_path.open("rb") as fh:
                reader = _ProgressReader(fh, file_size_bytes, on_progress)
                result = stream_analyze_logs(
                    reader,  # type: ignore[arg-type]
                    engine=self._engine,
                    sample_limit=sample_limit,
                    threat_limit=threat_limit,
                    chunk_size=chunk_size,
                )
            result["source"] = filename
            result["job_id"] = job_id
            enrich_analysis_with_geoip(result, self._geo_resolver)

            with self._lock:
                if job_id in self._jobs:
                    self._jobs[job_id]["status"] = "completed"
                    self._jobs[job_id]["progress"] = 100
                    self._jobs[job_id]["bytes_processed"] = file_size_bytes
                    self._jobs[job_id]["completed_at"] = _utc_now_iso()
                    self._jobs[job_id]["result"] = result
        except Exception as exc:
            with self._lock:
                if job_id in self._jobs:
                    self._jobs[job_id]["status"] = "failed"
                    self._jobs[job_id]["completed_at"] = _utc_now_iso()
                    self._jobs[job_id]["error"] = str(exc)
        finally:
            if delete_after and file_path.exists():
                try:
                    file_path.unlink()
                except OSError:
                    pass

    def get_status(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return self._public_metadata(job) if job else None

    def get_report(self, job_id: str) -> tuple[str, dict[str, Any] | None]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return "not_found", None
            status = job["status"]
            if status != "completed":
                return status, self._public_metadata(job)
            return "completed", job["result"]

    def list_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._jobs.values(), key=lambda j: j["created_at"], reverse=True)
            return [self._public_metadata(j) for j in items[:limit]]

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            return self._jobs.pop(job_id, None) is not None

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
