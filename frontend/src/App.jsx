import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Clock,
  Download,
  FileJson,
  FileSpreadsheet,
  Flame,
  Loader2,
  Play,
  Shield,
  ShieldAlert,
  Upload,
  Users,
  Zap,
} from "lucide-react";
import TimelineChart from "./components/TimelineChart";
import GeoMap from "./components/GeoMap";
import AttackCharts from "./components/AttackCharts";
import TopAttackersTable from "./components/TopAttackersTable";
import ThreatEventsTable from "./components/ThreatEventsTable";
import { formatBytes, formatNumber, formatTimestamp } from "./utils/format";

function downloadBlob(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function csvEscape(val) {
  const s = String(val ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildClientCsv(report) {
  const geoByIp = Object.fromEntries(
    (report.top_attackers || []).map((a) => [a.ip, a.geo || {}])
  );
  const header = [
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
  ];
  const rows = (report.threat_events || []).map((e) => {
    const geo = geoByIp[e.ip] || {};
    return [
      e.line_number,
      e.timestamp_iso || e.timestamp || "",
      e.severity || "",
      e.type || "",
      e.risk_score ?? 0,
      e.ip || "",
      geo.country || "",
      geo.country_code || "",
      e.method || "",
      e.status_code || "",
      e.path || "",
      e.user_agent || "",
      (e.matched_signatures || []).join(";"),
    ]
      .map(csvEscape)
      .join(",");
  });
  return [header.join(","), ...rows].join("\n");
}

export default function App() {
  const fileInputRef = useRef(null);
  const pollTimerRef = useRef(null);

  const [report, setReport] = useState(null);
  const [activeJob, setActiveJob] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [isDragging, setIsDragging] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const autoDemo = params.get("demo");
    if (autoDemo === "demo" || autoDemo === "ecommerce") {
      submitAsyncJob(fetch(`/api/jobs?sample=${autoDemo}`, { method: "POST" }));
    }
    return () => {
      if (pollTimerRef.current) clearTimeout(pollTimerRef.current);
    };
  }, []);

  function stopPolling() {
    if (pollTimerRef.current) {
      clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }

  async function pollJob(jobId) {
    try {
      const statusRes = await fetch(`/api/jobs/${jobId}`);
      const statusData = await statusRes.json();
      if (!statusRes.ok) {
        throw new Error(statusData.error || "Failed to poll job status");
      }
      setActiveJob(statusData);

      if (statusData.status === "completed") {
        const reportRes = await fetch(`/api/jobs/${jobId}/report`);
        const reportData = await reportRes.json();
        if (!reportRes.ok) {
          throw new Error(reportData.error || "Failed to retrieve job report");
        }
        setReport(reportData);
        setLoading(false);
        return;
      }

      if (statusData.status === "failed") {
        setError(statusData.error || "Analysis job failed.");
        setLoading(false);
        return;
      }

      pollTimerRef.current = setTimeout(() => pollJob(jobId), 350);
    } catch (err) {
      setError(err.message || "Error polling analysis job.");
      setLoading(false);
    }
  }

  async function submitAsyncJob(fetchPromise) {
    stopPolling();
    setLoading(true);
    setError("");
    setActiveJob(null);

    try {
      const res = await fetchPromise;
      const job = await res.json();
      if (!res.ok) {
        throw new Error(job.error || `Upload failed with status ${res.status}`);
      }
      setActiveJob(job);
      pollTimerRef.current = setTimeout(() => pollJob(job.job_id), 200);
    } catch (err) {
      setError(err.message || "Unable to start analysis job. Is the Flask backend running on port 5000?");
      setLoading(false);
    }
  }

  function handleLoadDemo(sampleName = "demo") {
    submitAsyncJob(fetch(`/api/jobs?sample=${sampleName}`, { method: "POST" }));
  }

  function handleFileUpload(file) {
    if (!file) return;
    const formData = new FormData();
    formData.append("file", file);
    submitAsyncJob(
      fetch("/api/jobs", {
        method: "POST",
        body: formData,
      })
    );
  }

  function onFileInputChange(event) {
    const file = event.target.files?.[0];
    if (file) {
      handleFileUpload(file);
    }
    event.target.value = "";
  }

  function onDrop(event) {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      handleFileUpload(file);
    }
  }

  function handleExport(format) {
    if (!report) return;
    if (report.job_id) {
      window.location.href = `/api/jobs/${report.job_id}/export?format=${format}`;
      return;
    }
    if (format === "json") {
      downloadBlob(JSON.stringify(report, null, 2), "loglens-report.json", "application/json");
    } else {
      downloadBlob(buildClientCsv(report), "loglens-report.csv", "text/csv");
    }
  }

  const summary = report?.summary;
  const isJobRunning = activeJob && (activeJob.status === "queued" || activeJob.status === "processing");

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <h1>LogLens</h1>
            <p>Simplified Security Log Analysis Dashboard (SIEM-lite)</p>
          </div>
        </div>

        <div className="topbar-actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.access"
            className="file-input-hidden"
            onChange={onFileInputChange}
          />
          {report && (
            <>
              <button
                className="btn"
                onClick={() => handleExport("json")}
                title="Export full report as JSON"
              >
                <FileJson size={15} />
                Export JSON
              </button>
              <button
                className="btn"
                onClick={() => handleExport("csv")}
                title="Export threat events as CSV"
              >
                <FileSpreadsheet size={15} />
                Export CSV
              </button>
            </>
          )}
          <button
            className="btn btn-demo"
            onClick={() => handleLoadDemo("demo")}
            disabled={loading}
          >
            {loading ? <Loader2 size={15} className="spinner" /> : <Play size={15} />}
            Load Demo Log
          </button>
          <button
            className="btn btn-demo"
            onClick={() => handleLoadDemo("ecommerce")}
            disabled={loading}
            title="Load larger 24-hour e-commerce attack log (252 lines)"
          >
            <Play size={15} />
            Demo 2 (24h)
          </button>
          <button
            className="btn btn-primary"
            onClick={() => fileInputRef.current?.click()}
            disabled={loading}
          >
            <Upload size={15} />
            Upload .log File
          </button>
        </div>
      </header>

      {error && (
        <div className="error-banner" role="alert">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {isJobRunning && (
        <div className="job-progress-card">
          <div className="job-progress-top">
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Loader2 size={16} className="spinner" color="#38bdf8" />
              <span>
                Job <strong className="mono">{activeJob.job_id}</strong> —{" "}
                <strong>{activeJob.filename}</strong>
              </span>
              <span className="badge badge-low">{activeJob.status}</span>
            </div>
            <span className="mono" style={{ fontSize: "0.82rem", color: "#94a3b8" }}>
              {formatBytes(activeJob.bytes_processed)} / {formatBytes(activeJob.file_size_bytes)} (
              {activeJob.progress}%)
            </span>
          </div>
          <div className="job-progress-track">
            <div className="job-progress-fill" style={{ width: `${activeJob.progress}%` }} />
          </div>
        </div>
      )}

      {!report && !loading && (
        <div
          className={`empty-state ${isDragging ? "dragging" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={onDrop}
        >
          <div className="empty-icon">
            <ShieldAlert size={28} />
          </div>
          <h2>Drop an Apache or Nginx log file to analyze</h2>
          <p>
            LogLens uploads via an async job queue, streams Common &amp; Combined Log Format files
            in 64 KiB chunks, detects SQL Injection, XSS, Directory Traversal, Command Injection,
            Scanners, and 401 Brute-Force bursts, and maps attackers worldwide.
          </p>
          <div className="empty-actions">
            <button className="btn btn-demo" onClick={() => handleLoadDemo("demo")}>
              <Play size={15} />
              Load Demo Log
            </button>
            <button className="btn btn-demo" onClick={() => handleLoadDemo("ecommerce")}>
              <Play size={15} />
              Load Demo 2 (24h E-Commerce)
            </button>
            <button className="btn btn-primary" onClick={() => fileInputRef.current?.click()}>
              <Upload size={15} />
              Choose .log File
            </button>
          </div>
        </div>
      )}

      {report && summary && (
        <>
          <div className="status-bar">
            <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
              <span>
                <span className="dot-live" />
                Source: <strong>{report.source || "Uploaded Log"}</strong>
              </span>
              {report.job_id && (
                <span className="job-pill">
                  <Download size={12} />
                  Job ID: <strong className="mono">{report.job_id}</strong>
                </span>
              )}
            </div>
            <div className="status-meta">
              <span>
                Processed: <strong>{formatBytes(summary.raw_bytes_processed)}</strong>
              </span>
              <span>
                Chunk size: <strong>{formatBytes(summary.chunk_size_bytes)}</strong>
              </span>
              <span>
                Unparsed: <strong>{summary.failed_lines}</strong>
              </span>
              <span>
                Elapsed: <strong>{summary.elapsed_ms} ms</strong>
              </span>
            </div>
          </div>

          {summary.parsed_lines === 0 && summary.failed_lines > 0 && (
            <div className="error-banner" style={{ background: "rgba(234, 179, 8, 0.12)", borderColor: "rgba(234, 179, 8, 0.4)", color: "#fde68a" }}>
              <AlertTriangle size={18} />
              <span>
                No valid Apache/Nginx Common or Combined Log Format lines were found in{" "}
                <strong>{report.source}</strong> ({summary.failed_lines} unparsed line
                {summary.failed_lines !== 1 ? "s" : ""}). Upload a valid access log or click{" "}
                <strong>Load Demo Log</strong> to view sample attack analytics.
              </span>
            </div>
          )}

          <section className="kpi-grid">
            <div className="kpi-card kpi-accent">
              <div className="kpi-header">
                <span>Parsed Requests</span>
                <Zap size={15} />
              </div>
              <p className="kpi-value">{formatNumber(summary.parsed_lines)}</p>
              <div className="kpi-sub">
                {formatNumber(summary.unique_ips)} unique IPs · {formatBytes(summary.total_bytes_sent)} sent
              </div>
            </div>

            <div className="kpi-card kpi-critical">
              <div className="kpi-header">
                <span>Threat Lines</span>
                <ShieldAlert size={15} />
              </div>
              <p className="kpi-value">{formatNumber(summary.threat_lines)}</p>
              <div className="kpi-sub">
                {formatNumber(summary.total_threat_matches)} total signature matches
              </div>
            </div>

            <div className="kpi-card kpi-high">
              <div className="kpi-header">
                <span>Critical / High</span>
                <Flame size={15} />
              </div>
              <p className="kpi-value">
                {formatNumber((summary.severity_counts?.critical || 0) + (summary.severity_counts?.high || 0))}
              </p>
              <div className="kpi-sub">
                {summary.severity_counts?.critical || 0} critical · {summary.severity_counts?.high || 0} high
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-header">
                <span>Unique Attackers</span>
                <Users size={15} />
              </div>
              <p className="kpi-value">{formatNumber(summary.unique_attackers)}</p>
              <div className="kpi-sub">{report.geo_summary?.length || 0} countries mapped</div>
            </div>

            <div className="kpi-card kpi-emerald">
              <div className="kpi-header">
                <span>Brute-Force IPs</span>
                <Clock size={15} />
              </div>
              <p className="kpi-value">{formatNumber(summary.brute_force_ips)}</p>
              <div className="kpi-sub">Repeated 401 bursts detected</div>
            </div>
          </section>

          {report.brute_force_alerts?.length > 0 && (
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  <AlertTriangle size={17} color="#f97316" />
                  Active Brute-Force Alerts (401 Unauthorized Bursts)
                </h2>
              </div>
              <div className="bf-grid">
                {report.brute_force_alerts.map((alert) => (
                  <div key={alert.ip} className="bf-card">
                    <div>
                      <div className="mono" style={{ fontWeight: 700, color: "#fdba74" }}>
                        {alert.ip}
                      </div>
                      <div style={{ fontSize: "0.75rem", color: "#94a3b8", marginTop: 2 }}>
                        Last: {formatTimestamp(alert.last_seen)}
                      </div>
                    </div>
                    <div style={{ textAlign: "right" }}>
                      <div style={{ fontWeight: 700, fontSize: "1.1rem" }}>
                        {alert.status_401_count}× 401
                      </div>
                      <span className="badge badge-high">High</span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          <TimelineChart timeline={report.timeline} />

          <AttackCharts
            attackTypes={summary.attack_types}
            severityCounts={summary.severity_counts}
          />

          <GeoMap geoSummary={report.geo_summary} geoSource={report.geo_source} />

          <TopAttackersTable attackers={report.top_attackers} />

          <ThreatEventsTable events={report.threat_events} />
        </>
      )}
    </div>
  );
}
