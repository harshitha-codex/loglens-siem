"""LogLens Flask API server — Phase 4: Async Job Queue, Export & Production Serving."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Callable

from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS

from backend.detector import SignatureEngine, analyze_file, stream_analyze_logs
from backend.geoip import GeoIPResolver, enrich_analysis_with_geoip
from backend.jobs import JobManager, build_report_csv
from backend.parser import DEFAULT_CHUNK_SIZE, parse_file_summary, stream_parse_summary

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_LOG_PATH = BASE_DIR / "sample_logs" / "demo_access.log"
SAMPLE_LOGS = {
    "demo": SAMPLE_LOG_PATH,
    "ecommerce": BASE_DIR / "sample_logs" / "ecommerce_attack.log",
}
FRONTEND_DIST_DIR = BASE_DIR / "frontend" / "dist"
ALLOWED_EXTENSIONS = {".log", ".txt", ".access"}


def _parse_int_param(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = request.args.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _handle_stream_request(
    processor: Callable[..., dict],
    post_process: Callable[[dict], dict] | None = None,
    **kwargs,
) -> tuple:
    """Common request handler for multipart upload, JSON inline logs, or text/plain stream."""
    if "file" in request.files:
        uploaded = request.files["file"]
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "No file selected"}), 400

        ext = Path(uploaded.filename).suffix.lower()
        if ext and ext not in ALLOWED_EXTENSIONS:
            return jsonify(
                {
                    "error": f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}"
                }
            ), 400

        uploaded.stream.seek(0)
        result = processor(uploaded.stream, **kwargs)
        result["source"] = uploaded.filename
        if post_process:
            result = post_process(result)
        return jsonify(result), 200

    if request.is_json:
        payload = request.get_json(silent=True) or {}
        if isinstance(payload.get("logs"), str):
            result = processor(io.BytesIO(payload["logs"].encode("utf-8")), **kwargs)
            result["source"] = "inline_text"
            if post_process:
                result = post_process(result)
            return jsonify(result), 200
    elif request.content_type and "text/plain" in request.content_type:
        result = processor(request.stream, **kwargs)
        result["source"] = "raw_stream"
        if post_process:
            result = post_process(result)
        return jsonify(result), 200

    return jsonify(
        {
            "error": "Provide a multipart 'file' upload, JSON {'logs': '...'}, or text/plain stream body."
        }
    ), 400


def create_app() -> Flask:
    app = Flask(__name__)
    CORS(app)
    signature_engine = SignatureEngine()
    geo_resolver = GeoIPResolver()
    job_manager = JobManager(signature_engine=signature_engine, geo_resolver=geo_resolver)

    def _enrich(result: dict) -> dict:
        return enrich_analysis_with_geoip(result, geo_resolver)

    @app.get("/api/health")
    def health() -> tuple:
        return jsonify(
            {
                "status": "ok",
                "service": "LogLens API",
                "phase": 4,
                "capabilities": [
                    "clf_parser",
                    "combined_parser",
                    "streaming_upload",
                    "regex_signatures",
                    "brute_force_detection",
                    "severity_scoring",
                    "attack_aggregation",
                    "geoip_lookup",
                    "async_job_queue",
                    "report_export",
                ],
                "signature_count": len(signature_engine.compiled_signatures),
                "geoip_mode": geo_resolver.backend_mode,
            }
        ), 200

    @app.get("/api/signatures")
    def get_signatures() -> tuple:
        """Return the loaded JSON attack signature database."""
        return jsonify(signature_engine.raw_config), 200

    @app.get("/api/geoip/<ip>")
    def lookup_geoip(ip: str) -> tuple:
        """Resolve a single IP address to geographic location metadata."""
        return jsonify({"ip": ip, **geo_resolver.lookup(ip)}), 200

    # --- Phase 1: Parser-only endpoints ---
    @app.post("/api/parse")
    def parse_upload() -> tuple:
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        chunk_size = _parse_int_param("chunk_size", default=DEFAULT_CHUNK_SIZE, minimum=1024, maximum=1024 * 1024)
        return _handle_stream_request(
            stream_parse_summary,
            sample_limit=sample_limit,
            chunk_size=chunk_size,
        )

    @app.post("/api/parse/stream")
    def parse_raw_stream() -> tuple:
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        chunk_size = _parse_int_param("chunk_size", default=DEFAULT_CHUNK_SIZE, minimum=1024, maximum=1024 * 1024)
        filename = request.args.get("filename", "streamed_upload.log")
        result = stream_parse_summary(request.stream, sample_limit=sample_limit, chunk_size=chunk_size)
        result["source"] = filename
        return jsonify(result), 200

    @app.post("/api/parse/sample")
    def parse_sample() -> tuple:
        if not SAMPLE_LOG_PATH.exists():
            return jsonify({"error": f"Sample log not found at {SAMPLE_LOG_PATH.name}"}), 404
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        return jsonify(parse_file_summary(SAMPLE_LOG_PATH, sample_limit=sample_limit)), 200

    # --- Phase 2 & 3: Synchronous threat detection, aggregation & GeoIP ---
    @app.post("/api/analyze")
    def analyze_upload() -> tuple:
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        threat_limit = _parse_int_param("threat_limit", default=200, minimum=1, maximum=1000)
        chunk_size = _parse_int_param("chunk_size", default=DEFAULT_CHUNK_SIZE, minimum=1024, maximum=1024 * 1024)
        return _handle_stream_request(
            stream_analyze_logs,
            post_process=_enrich,
            engine=signature_engine,
            sample_limit=sample_limit,
            threat_limit=threat_limit,
            chunk_size=chunk_size,
        )

    @app.post("/api/analyze/stream")
    def analyze_raw_stream() -> tuple:
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        threat_limit = _parse_int_param("threat_limit", default=200, minimum=1, maximum=1000)
        chunk_size = _parse_int_param("chunk_size", default=DEFAULT_CHUNK_SIZE, minimum=1024, maximum=1024 * 1024)
        filename = request.args.get("filename", "streamed_upload.log")
        result = stream_analyze_logs(
            request.stream,
            engine=signature_engine,
            sample_limit=sample_limit,
            threat_limit=threat_limit,
            chunk_size=chunk_size,
        )
        result["source"] = filename
        return jsonify(_enrich(result)), 200

    @app.post("/api/analyze/sample")
    def analyze_sample() -> tuple:
        if not SAMPLE_LOG_PATH.exists():
            return jsonify({"error": f"Sample log not found at {SAMPLE_LOG_PATH.name}"}), 404
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        threat_limit = _parse_int_param("threat_limit", default=200, minimum=1, maximum=1000)
        result = analyze_file(
            SAMPLE_LOG_PATH,
            engine=signature_engine,
            sample_limit=sample_limit,
            threat_limit=threat_limit,
        )
        return jsonify(_enrich(result)), 200

    # --- Phase 4: Async Job Queue (Upload -> Job ID -> Poll -> View Report -> Export) ---
    @app.post("/api/jobs")
    def create_job() -> tuple:
        sample_limit = _parse_int_param("sample_limit", default=50, minimum=1, maximum=500)
        threat_limit = _parse_int_param("threat_limit", default=200, minimum=1, maximum=1000)
        chunk_size = _parse_int_param("chunk_size", default=DEFAULT_CHUNK_SIZE, minimum=1024, maximum=1024 * 1024)

        if "file" in request.files:
            uploaded = request.files["file"]
            if not uploaded or not uploaded.filename:
                return jsonify({"error": "No file selected"}), 400

            ext = Path(uploaded.filename).suffix.lower()
            if ext and ext not in ALLOWED_EXTENSIONS:
                return jsonify(
                    {
                        "error": f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}"
                    }
                ), 400

            uploaded.stream.seek(0)
            job = job_manager.submit_upload_stream(
                stream=uploaded.stream,
                filename=uploaded.filename,
                sample_limit=sample_limit,
                threat_limit=threat_limit,
                chunk_size=chunk_size,
            )
            return jsonify(job), 202

        raw_sample = request.args.get("sample", "").lower()
        sample_key: str | None = None
        if raw_sample in {"1", "true", "yes", "demo"}:
            sample_key = "demo"
        elif raw_sample in SAMPLE_LOGS:
            sample_key = raw_sample
        elif request.is_json:
            payload = request.get_json(silent=True) or {}
            val = payload.get("sample")
            if val is True or val in {"demo", "true", "1"}:
                sample_key = "demo"
            elif isinstance(val, str) and val in SAMPLE_LOGS:
                sample_key = val

        if sample_key is not None:
            sample_path = SAMPLE_LOGS[sample_key]
            if not sample_path.exists():
                return jsonify({"error": f"Sample log '{sample_key}' not found"}), 404
            job = job_manager.submit_file(
                file_path=sample_path,
                filename=sample_path.name,
                file_size_bytes=sample_path.stat().st_size,
                delete_after=False,
                sample_limit=sample_limit,
                threat_limit=threat_limit,
                chunk_size=chunk_size,
            )
            return jsonify(job), 202

        return jsonify({"error": "Upload a multipart 'file' or pass ?sample=true."}), 400

    @app.get("/api/jobs")
    def list_jobs() -> tuple:
        limit = _parse_int_param("limit", default=20, minimum=1, maximum=100)
        return jsonify({"jobs": job_manager.list_jobs(limit=limit)}), 200

    @app.get("/api/jobs/<job_id>")
    def get_job_status(job_id: str) -> tuple:
        status = job_manager.get_status(job_id)
        if not status:
            return jsonify({"error": f"Job '{job_id}' not found"}), 404
        return jsonify(status), 200

    @app.get("/api/jobs/<job_id>/report")
    def get_job_report(job_id: str) -> tuple:
        state, payload = job_manager.get_report(job_id)
        if state == "not_found":
            return jsonify({"error": f"Job '{job_id}' not found"}), 404
        if state == "failed":
            return jsonify({"error": payload.get("error", "Job failed"), "job": payload}), 500
        if state != "completed":
            return jsonify({"error": "Job is not completed yet", "job": payload}), 409
        return jsonify(payload), 200

    @app.get("/api/jobs/<job_id>/export")
    def export_job_report(job_id: str) -> Response | tuple:
        fmt = request.args.get("format", "json").lower()
        state, report = job_manager.get_report(job_id)
        if state == "not_found":
            return jsonify({"error": f"Job '{job_id}' not found"}), 404
        if state != "completed" or report is None:
            return jsonify({"error": "Report is not ready for export", "status": state}), 409

        if fmt == "csv":
            csv_body = build_report_csv(report)
            return Response(
                csv_body,
                mimetype="text/csv",
                headers={
                    "Content-Disposition": f'attachment; filename="loglens-report-{job_id}.csv"'
                },
            )

        if fmt == "json":
            return Response(
                json.dumps(report, indent=2),
                mimetype="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="loglens-report-{job_id}.json"'
                },
            )

        return jsonify({"error": f"Unsupported export format '{fmt}'. Use 'json' or 'csv'."}), 400

    @app.delete("/api/jobs/<job_id>")
    def delete_job(job_id: str) -> tuple:
        if not job_manager.delete_job(job_id):
            return jsonify({"error": f"Job '{job_id}' not found"}), 404
        return jsonify({"deleted": job_id}), 200

    # --- Serve built React SPA for single-service deployment ---
    if FRONTEND_DIST_DIR.exists():
        @app.get("/")
        def serve_index():
            return send_from_directory(FRONTEND_DIST_DIR, "index.html")

        @app.get("/<path:asset_path>")
        def serve_spa(asset_path: str):
            if asset_path.startswith("api/"):
                return jsonify({"error": "API endpoint not found"}), 404
            candidate = FRONTEND_DIST_DIR / asset_path
            if candidate.is_file():
                return send_from_directory(FRONTEND_DIST_DIR, asset_path)
            return send_from_directory(FRONTEND_DIST_DIR, "index.html")

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
