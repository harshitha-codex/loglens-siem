import React, { useState } from "react";
import { ChevronDown, ChevronRight, Skull } from "lucide-react";
import { SEVERITY_COLORS, formatTimestamp, formatType } from "../utils/format";

export default function TopAttackersTable({ attackers = [] }) {
  const [expandedIp, setExpandedIp] = useState(null);

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <Skull size={17} color="#f97316" />
            Top Attackers
          </h2>
          <div className="panel-subtitle">
            Most malicious IPs ranked by attack count & risk score (click a row for sample payloads)
          </div>
        </div>
        <span className="panel-subtitle">{attackers.length} IPs</span>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 28 }}></th>
              <th>IP Address</th>
              <th>Location</th>
              <th>Attacks</th>
              <th>Severity</th>
              <th>Primary Type</th>
              <th>Risk Score</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {attackers.length === 0 ? (
              <tr>
                <td colSpan={8} style={{ textAlign: "center", color: "#94a3b8", padding: 24 }}>
                  No malicious IPs detected.
                </td>
              </tr>
            ) : (
              attackers.map((attacker) => {
                const isOpen = expandedIp === attacker.ip;
                const sevColor = SEVERITY_COLORS[attacker.severity] || "#38bdf8";
                return (
                  <React.Fragment key={attacker.ip}>
                    <tr
                      className="expandable"
                      onClick={() => setExpandedIp(isOpen ? null : attacker.ip)}
                    >
                      <td style={{ color: "#64748b" }}>
                        {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                      </td>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {attacker.ip}
                      </td>
                      <td>
                        {attacker.geo?.country ? (
                          <span>
                            <span className="geo-code" style={{ marginRight: 6 }}>
                              {attacker.geo.country_code}
                            </span>
                            {attacker.geo.country}
                          </span>
                        ) : (
                          <span className="panel-subtitle">Unknown</span>
                        )}
                      </td>
                      <td style={{ fontWeight: 700 }}>{attacker.attack_count}</td>
                      <td>
                        <span className={`badge badge-${attacker.severity || "low"}`}>
                          {attacker.severity || "low"}
                        </span>
                      </td>
                      <td>
                        <span className="badge badge-type">{formatType(attacker.top_type)}</span>
                      </td>
                      <td>
                        <div className="risk-meter">
                          <div className="risk-track">
                            <div
                              className="risk-fill"
                              style={{ width: `${attacker.risk_score}%`, background: sevColor }}
                            />
                          </div>
                          <span className="mono">{attacker.risk_score}</span>
                        </div>
                      </td>
                      <td className="mono" style={{ color: "#94a3b8" }}>
                        {formatTimestamp(attacker.last_seen)}
                      </td>
                    </tr>
                    {isOpen && (
                      <tr className="expanded-row">
                        <td colSpan={8}>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 20 }}>
                            <div style={{ flex: 2, minWidth: 260 }}>
                              <strong style={{ fontSize: "0.78rem", color: "#94a3b8" }}>
                                Sample Attack Paths
                              </strong>
                              <ul className="sample-paths-list">
                                {(attacker.sample_paths || []).map((path, idx) => (
                                  <li key={idx}>{path}</li>
                                ))}
                              </ul>
                            </div>
                            <div style={{ flex: 1, minWidth: 200 }}>
                              <strong style={{ fontSize: "0.78rem", color: "#94a3b8" }}>
                                Attack Breakdown
                              </strong>
                              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                                {Object.entries(attacker.attack_types || {}).map(([t, c]) => (
                                  <span key={t} className="badge badge-type">
                                    {formatType(t)}: {c}
                                  </span>
                                ))}
                              </div>
                              {attacker.user_agents?.length > 0 && (
                                <div style={{ marginTop: 10 }}>
                                  <strong style={{ fontSize: "0.75rem", color: "#64748b" }}>
                                    User-Agent:
                                  </strong>{" "}
                                  <span className="mono" style={{ fontSize: "0.73rem", color: "#cbd5e1" }}>
                                    {attacker.user_agents[0]}
                                  </span>
                                </div>
                              )}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
