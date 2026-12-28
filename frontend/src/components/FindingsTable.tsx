import React, { useMemo, useState } from "react";
import type { AppSecFinding, FindingStatus } from "../types";

export interface FindingsTableProps {
  findings: AppSecFinding[];
  onStatusChange?: (findingId: string, status: FindingStatus) => void;
}

export const FindingsTable: React.FC<FindingsTableProps> = ({ findings, onStatusChange }) => {
  const [statusFilter, setStatusFilter] = useState<string>("all");

  const visible = useMemo(
    () => findings.filter((f) => statusFilter === "all" || f.status === statusFilter),
    [findings, statusFilter],
  );

  return (
    <section
      aria-label="AppSec Findings"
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
          marginBottom: 12,
        }}
      >
        <h2 style={{ margin: 0, fontSize: 16, color: "#f9fafb" }}>
          AppSec Findings ({visible.length})
        </h2>
        <select
          aria-label="Finding status filter"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          style={{
            background: "#0f172a",
            color: "#e5e7eb",
            border: "1px solid #374151",
            borderRadius: 6,
            padding: "5px 8px",
            fontSize: 12,
          }}
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="remediated">Remediated</option>
          <option value="accepted_risk">Accepted Risk</option>
        </select>
      </header>

      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
        <thead>
          <tr style={{ color: "#9ca3af", textAlign: "left", borderBottom: "1px solid #1f2937" }}>
            <th style={{ padding: "6px 8px" }}>Severity</th>
            <th style={{ padding: "6px 8px" }}>Finding</th>
            <th style={{ padding: "6px 8px" }}>Asset</th>
            <th style={{ padding: "6px 8px" }}>CWE</th>
            <th style={{ padding: "6px 8px" }}>Status</th>
          </tr>
        </thead>
        <tbody>
          {visible.map((finding) => (
            <tr key={finding.id} style={{ borderBottom: "1px solid #1f2937", color: "#e5e7eb" }}>
              <td style={{ padding: "8px", textTransform: "uppercase", fontWeight: 600 }}>
                {finding.severity}
              </td>
              <td style={{ padding: "8px" }}>
                <div>{finding.title}</div>
                {finding.file_path && (
                  <small style={{ color: "#6b7280", fontFamily: "monospace" }}>
                    {finding.file_path}
                    {finding.line !== null ? `:${finding.line}` : ""}
                  </small>
                )}
              </td>
              <td style={{ padding: "8px", color: "#9ca3af" }}>{finding.asset}</td>
              <td style={{ padding: "8px", fontFamily: "monospace" }}>{finding.cwe ?? "—"}</td>
              <td style={{ padding: "8px" }}>
                {onStatusChange ? (
                  <select
                    aria-label={`Status for finding ${finding.id}`}
                    value={finding.status}
                    onChange={(e) => onStatusChange(finding.id, e.target.value as FindingStatus)}
                    style={{
                      background: "#0f172a",
                      color: "#e5e7eb",
                      border: "1px solid #374151",
                      borderRadius: 4,
                      fontSize: 12,
                      padding: "2px 6px",
                    }}
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="remediated">Remediated</option>
                    <option value="accepted_risk">Accepted Risk</option>
                  </select>
                ) : (
                  finding.status
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
};
