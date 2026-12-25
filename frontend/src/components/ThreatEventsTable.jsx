import React, { useMemo, useState } from "react";
import { FileWarning } from "lucide-react";
import { formatTimestamp, formatType } from "../utils/format";

export default function ThreatEventsTable({ events = [] }) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");

  const availableTypes = useMemo(() => {
    const types = new Set(events.map((e) => e.type).filter(Boolean));
    return Array.from(types).sort();
  }, [events]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return events.filter((event) => {
      if (severityFilter !== "all" && event.severity !== severityFilter) return false;
      if (typeFilter !== "all" && event.type !== typeFilter) return false;
      if (!query) return true;
      return (
        event.ip?.toLowerCase().includes(query) ||
        event.path?.toLowerCase().includes(query) ||
        event.user_agent?.toLowerCase().includes(query) ||
        event.type?.toLowerCase().includes(query)
      );
    });
  }, [events, search, severityFilter, typeFilter]);

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <FileWarning size={17} color="#eab308" />
            Threat Events Inspector
          </h2>
          <div className="panel-subtitle">
            Showing {filtered.length} of {events.length} tagged log entries
          </div>
        </div>

        <div className="filters-row">
          <input
            type="search"
            className="filter-input"
            placeholder="Filter by IP, path, user-agent..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            className="filter-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            className="filter-select"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
          >
            <option value="all">All Attack Types</option>
            {availableTypes.map((type) => (
              <option key={type} value={type}>
                {formatType(type)}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>Line</th>
              <th>Timestamp</th>
              <th>Severity</th>
              <th>Type</th>
              <th>IP</th>
              <th>Status</th>
              <th>Request Path</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: "center", color: "#94a3b8", padding: 24 }}>
                  No threat events match your current filters.
                </td>
              </tr>
            ) : (
              filtered.slice(0, 100).map((event) => (
                <tr key={`${event.line_number}-${event.ip}`}>
                  <td className="mono" style={{ color: "#64748b" }}>
                    #{event.line_number}
                  </td>
                  <td className="mono" style={{ color: "#94a3b8", whiteSpace: "nowrap" }}>
                    {formatTimestamp(event.timestamp_iso || event.timestamp)}
                  </td>
                  <td>
                    <span className={`badge badge-${event.severity || "low"}`}>
                      {event.severity}
                    </span>
                  </td>
                  <td>
                    <span className="badge badge-type">{formatType(event.type)}</span>
                  </td>
                  <td className="mono">{event.ip}</td>
                  <td className="mono">{event.status_code}</td>
                  <td className="path-cell" title={event.path}>
                    <span style={{ color: "#38bdf8", marginRight: 6 }}>{event.method}</span>
                    {event.path}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
