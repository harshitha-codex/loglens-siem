import React from "react";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity } from "lucide-react";
import { formatHour } from "../utils/format";

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  const point = payload[0]?.payload;
  return (
    <div className="chart-tooltip">
      <p style={{ fontWeight: 600, marginBottom: 4 }}>{point?.hour || label}</p>
      {payload.map((entry) => (
        <p key={entry.dataKey} style={{ color: entry.color }}>
          {entry.name}: <strong>{entry.value}</strong>
        </p>
      ))}
    </div>
  );
}

export default function TimelineChart({ timeline = [] }) {
  const chartData = timeline.map((item) => ({
    ...item,
    label: formatHour(item.hour),
  }));

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <Activity size={17} color="#38bdf8" />
            Attacks per Hour
          </h2>
          <div className="panel-subtitle">Hourly threat volume vs total parsed HTTP requests</div>
        </div>
      </div>

      {chartData.length === 0 ? (
        <div style={{ height: 240, display: "grid", placeItems: "center" }}>
          <p className="panel-subtitle">No timeline data available.</p>
        </div>
      ) : (
        <div style={{ width: "100%", height: 290 }}>
          <ResponsiveContainer>
            <LineChart data={chartData} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
              <CartesianGrid stroke="#1e2d47" strokeDasharray="3 3" />
              <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip content={<CustomTooltip />} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Line
                type="monotone"
                dataKey="total_attacks"
                name="Attacks"
                stroke="#f43f5e"
                strokeWidth={2.5}
                dot={{ r: 4, fill: "#f43f5e" }}
                activeDot={{ r: 6 }}
                isAnimationActive={false}
              />
              <Line
                type="monotone"
                dataKey="total_requests"
                name="Total Requests"
                stroke="#38bdf8"
                strokeWidth={2}
                strokeDasharray="5 4"
                dot={{ r: 3, fill: "#38bdf8" }}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
