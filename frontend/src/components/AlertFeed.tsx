import React, { useMemo, useState } from "react";
import type { AlertRecord, AlertStatus, Severity } from "../types";

export interface AlertFeedProps {
  alerts: AlertRecord[];
  onStatusChange?: (alertId: string, status: AlertStatus) => void;
}

const SEVERITY_BADGE: Record<Severity, { bg: string; fg: string }> = {
  critical: { bg: "#7f1d1d", fg: "#fecaca" },
  high: { bg: "#7c2d12", fg: "#fed7aa" },
  medium: { bg: "#78350f", fg: "#fde68a" },
  low: { bg: "#1e3a8a", fg: "#bfdbfe" },
};

export const AlertFeed: React.FC<AlertFeedProps> = ({ alerts, onStatusChange }) => {
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [query, setQuery] = useState<string>("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (severityFilter !== "all" && alert.severity !== severityFilter) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        alert.title.toLowerCase().includes(q) ||
        alert.description.toLowerCase().includes(q) ||
        (alert.mitre_technique ?? "").toLowerCase().includes(q) ||
        (alert.source_ip ?? "").toLowerCase().includes(q)
      );
    });
  }, [alerts, severityFilter, query]);

  return (
    <section
      aria-label="Alert Feed"
      style={{
        background: "#111827",
        border: "1px solid #1f2937",
        borderRadius: 8,
        padding: 16,
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 8,
          marginBottom: 12,
        }}
      >
        <h2 style={{ margin: 0, fontSize: 16, color: "#f9fafb" }}>
          Alert Feed ({filtered.length})
        </h2>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            type="search"
            aria-label="Search alerts"
            placeholder="Filter by title, IP, MITRE..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{
              background: "#0f172a",
              color: "#e5e7eb",
              border: "1px solid #374151",
              borderRadius: 6,
              padding: "6px 10px",
              fontSize: 13,
            }}
          />
          <select
            aria-label="Severity filter"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            style={{
              background: "#0f172a",
              color: "#e5e7eb",
              border: "1px solid #374151",
              borderRadius: 6,
              padding: "6px 8px",
              fontSize: 13,
            }}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </header>

      {filtered.length === 0 ? (
        <p style={{ color: "#9ca3af", fontSize: 13 }}>No alerts match the active filters.</p>
      ) : (
        <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gap: 10 }}>
          {filtered.map((alert) => {
            const badge = SEVERITY_BADGE[alert.severity];
            return (
              <li
                key={alert.id}
                style={{
                  background: "#0f172a",
                  border: "1px solid #1f2937",
                  borderRadius: 6,
                  padding: 12,
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span
                      style={{
                        background: badge.bg,
                        color: badge.fg,
                        fontSize: 11,
                        fontWeight: 700,
                        textTransform: "uppercase",
                        padding: "2px 7px",
                        borderRadius: 4,
                      }}
                    >
                      {alert.severity}
                    </span>
                    <strong style={{ color: "#f3f4f6", fontSize: 14 }}>{alert.title}</strong>
                  </div>
                  {onStatusChange ? (
                    <select
                      aria-label={`Status for ${alert.id}`}
                      value={alert.status}
                      onChange={(e) => onStatusChange(alert.id, e.target.value as AlertStatus)}
                      style={{
                        background: "#1f2937",
                        color: "#e5e7eb",
                        border: "1px solid #374151",
                        borderRadius: 4,
                        fontSize: 12,
                        padding: "2px 6px",
                      }}
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  ) : (
                    <span style={{ fontSize: 12, color: "#9ca3af" }}>{alert.status}</span>
                  )}
                </div>
                <p style={{ margin: "6px 0", color: "#9ca3af", fontSize: 13 }}>
                  {alert.description}
                </p>
                <div style={{ fontSize: 12, color: "#6b7280", display: "flex", gap: 12 }}>
                  <span>Source: {alert.source}</span>
                  {alert.source_ip && <span>Src IP: {alert.source_ip}</span>}
                  {alert.mitre_technique && <span>MITRE: {alert.mitre_technique}</span>}
                  <span>Confidence: {Math.round(alert.confidence * 100)}%</span>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
};
