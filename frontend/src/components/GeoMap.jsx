import React, { useMemo, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import worldAtlas from "world-atlas/countries-110m.json";
import { Globe2 } from "lucide-react";
import { SEVERITY_COLORS, formatType } from "../utils/format";

const MAP_WIDTH = 760;
const MAP_HEIGHT = 360;

export default function GeoMap({ geoSummary = [], geoSource = "offline_cidr" }) {
  const [hovered, setHovered] = useState(null);

  const { countries, projection, pathGenerator } = useMemo(() => {
    const geojson = feature(worldAtlas, worldAtlas.objects.countries);
    const proj = geoNaturalEarth1().fitSize([MAP_WIDTH, MAP_HEIGHT], geojson);
    return {
      countries: geojson.features,
      projection: proj,
      pathGenerator: geoPath(proj),
    };
  }, []);

  const maxAttacks = useMemo(
    () => Math.max(1, ...geoSummary.map((item) => item.attack_count || 0)),
    [geoSummary]
  );

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <Globe2 size={17} color="#34d399" />
            Attacker Geo-Map
          </h2>
          <div className="panel-subtitle">
            Geographic origin of malicious IPs (source:{" "}
            <span className="mono">{geoSource === "maxmind_mmdb" ? "MaxMind GeoLite2" : "Offline GeoIP DB"}</span>)
          </div>
        </div>
        <span className="panel-subtitle">{geoSummary.length} countries detected</span>
      </div>

      <div className="geo-layout">
        <div className="geo-map-frame">
          <svg
            viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
            className="geo-map-svg"
            role="img"
            aria-label="World map showing attacker IP locations"
          >
            <rect width={MAP_WIDTH} height={MAP_HEIGHT} fill="#0b1220" />
            <g>
              {countries.map((country, idx) => (
                <path
                  key={country.id ?? idx}
                  d={pathGenerator(country) || ""}
                  fill="#17243c"
                  stroke="#24385b"
                  strokeWidth="0.6"
                />
              ))}
            </g>
            <g>
              {geoSummary.map((point) => {
                const coords = projection([point.lon, point.lat]);
                if (!coords) return null;
                const [cx, cy] = coords;
                const radius = 5 + (point.attack_count / maxAttacks) * 11;
                const color = SEVERITY_COLORS[point.top_severity] || "#f97316";
                const isSelected = hovered?.country_code === point.country_code;

                return (
                  <g
                    key={point.country_code}
                    style={{ cursor: "pointer" }}
                    onMouseEnter={() => setHovered({ ...point, cx, cy })}
                    onMouseLeave={() => setHovered(null)}
                  >
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius + 6}
                      fill={color}
                      opacity={isSelected ? 0.35 : 0.16}
                    />
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius}
                      fill={color}
                      fillOpacity={0.82}
                      stroke="#080d18"
                      strokeWidth={1.5}
                    />
                    <text
                      x={cx}
                      y={cy + radius + 11}
                      textAnchor="middle"
                      fontSize="9"
                      fill="#cbd5e1"
                      fontWeight="600"
                    >
                      {point.country_code}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {hovered && (
            <div
              className="geo-tooltip"
              style={{
                left: Math.min(Math.max(hovered.cx / MAP_WIDTH * 100, 12), 70) + "%",
                top: Math.max((hovered.cy / MAP_HEIGHT) * 100 - 22, 4) + "%",
              }}
            >
              <div className="geo-tooltip-title">
                {hovered.country} {hovered.city ? `(${hovered.city})` : ""}
              </div>
              <div className="geo-tooltip-row">
                <span>Attacks</span>
                <strong>{hovered.attack_count}</strong>
              </div>
              <div className="geo-tooltip-row">
                <span>Unique IPs</span>
                <strong>{hovered.unique_ips}</strong>
              </div>
              <div className="geo-tooltip-row">
                <span>Top Severity</span>
                <strong style={{ color: SEVERITY_COLORS[hovered.top_severity] }}>
                  {hovered.top_severity?.toUpperCase()}
                </strong>
              </div>
              {Object.keys(hovered.attack_types || {}).length > 0 && (
                <div className="geo-tooltip-row">
                  <span>Primary</span>
                  <strong>{formatType(Object.keys(hovered.attack_types)[0])}</strong>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="geo-country-list">
          {geoSummary.length === 0 ? (
            <p className="panel-subtitle">No external attacker locations mapped.</p>
          ) : (
            geoSummary.map((item) => {
              const color = SEVERITY_COLORS[item.top_severity] || "#f97316";
              const pct = Math.round((item.attack_count / maxAttacks) * 100);
              return (
                <div
                  key={item.country_code}
                  className="geo-country-item"
                  onMouseEnter={() => setHovered({ ...item, cx: MAP_WIDTH / 2, cy: MAP_HEIGHT / 2 })}
                  onMouseLeave={() => setHovered(null)}
                >
                  <div style={{ flex: 1 }}>
                    <div className="geo-country-name">
                      <span className="geo-code">{item.country_code}</span>
                      <span>{item.country}</span>
                    </div>
                    <div className="geo-bar-wrap">
                      <div className="geo-bar-fill" style={{ width: `${pct}%`, background: color }} />
                    </div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontWeight: 700 }}>{item.attack_count}</div>
                    <div style={{ fontSize: "0.7rem", color: "#64748b" }}>
                      {item.unique_ips} IP{item.unique_ips !== 1 ? "s" : ""}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
