import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BarChart3, ShieldAlert } from "lucide-react";
import { SEVERITY_COLORS, formatType } from "../utils/format";

const BAR_COLORS = ["#f43f5e", "#f97316", "#eab308", "#38bdf8", "#818cf8", "#34d399", "#c084fc"];

export default function AttackCharts({ attackTypes = {}, severityCounts = {} }) {
  const typeData = Object.entries(attackTypes).map(([type, count]) => ({
    name: formatType(type),
    count,
  }));

  const severityOrder = ["critical", "high", "medium", "low"];
  const severityData = severityOrder
    .filter((sev) => severityCounts[sev])
    .map((sev) => ({
      name: sev.charAt(0).toUpperCase() + sev.slice(1),
      key: sev,
      value: severityCounts[sev],
    }));

  return (
    <div className="panel-grid-equal">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <BarChart3 size={17} color="#818cf8" />
              Attack Vectors
            </h2>
            <div className="panel-subtitle">Signature & brute-force matches by attack type</div>
          </div>
        </div>
        <div style={{ width: "100%", height: 240 }}>
          {typeData.length === 0 ? (
            <div style={{ height: "100%", display: "grid", placeItems: "center" }}>
              <p className="panel-subtitle">No attack vectors detected.</p>
            </div>
          ) : (
            <ResponsiveContainer>
              <BarChart data={typeData} layout="vertical" margin={{ top: 4, right: 20, left: 6, bottom: 4 }}>
                <CartesianGrid stroke="#1e2d47" strokeDasharray="3 3" horizontal={false} />
                <XAxis type="number" stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <YAxis type="category" dataKey="name" stroke="#cbd5e1" fontSize={12} width={132} />
                <Tooltip
                  contentStyle={{
                    background: "#080d18",
                    border: "1px solid #2d4266",
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Matches" radius={[0, 6, 6, 0]} isAnimationActive={false}>
                  {typeData.map((entry, idx) => (
                    <Cell key={entry.name} fill={BAR_COLORS[idx % BAR_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <ShieldAlert size={17} color="#f43f5e" />
              Severity Distribution
            </h2>
            <div className="panel-subtitle">Flagged log lines grouped by highest severity</div>
          </div>
        </div>
        <div style={{ width: "100%", height: 240 }}>
          {severityData.length === 0 ? (
            <div style={{ height: "100%", display: "grid", placeItems: "center" }}>
              <p className="panel-subtitle">No threat severity data available.</p>
            </div>
          ) : (
            <ResponsiveContainer>
              <PieChart>
                <Pie
                  data={severityData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={58}
                  outerRadius={88}
                  paddingAngle={3}
                  isAnimationActive={false}
                >
                  {severityData.map((entry) => (
                    <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || "#38bdf8"} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: "#080d18",
                    border: "1px solid #2d4266",
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </section>
    </div>
  );
}
