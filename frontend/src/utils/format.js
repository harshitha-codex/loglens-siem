export const SEVERITY_COLORS = {
  critical: "#f43f5e",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
};

export const TYPE_LABELS = {
  sql_injection: "SQL Injection",
  xss: "XSS",
  directory_traversal: "Directory Traversal",
  brute_force: "Brute Force",
  command_injection: "Command Injection",
  reconnaissance: "Reconnaissance",
  scanner: "Scanner UA",
};

export function formatType(type) {
  if (!type) return "Unknown";
  return TYPE_LABELS[type] || type.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatHour(hourStr) {
  if (!hourStr || hourStr === "unknown") return "Unknown";
  // "2026-11-18 08:00" -> "08:00"
  const parts = hourStr.split(" ");
  return parts.length > 1 ? parts[1] : hourStr;
}

export function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let value = bytes;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 10 || idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatNumber(n) {
  return new Intl.NumberFormat().format(n ?? 0);
}

export function formatTimestamp(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace("+00:00", " UTC");
}
