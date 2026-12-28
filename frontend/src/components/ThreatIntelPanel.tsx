import React, { useMemo, useState } from "react";
import type { IOCRecord } from "../types";

export interface ThreatIntelPanelProps {
  iocs: IOCRecord[];
  onLookup?: (indicator: string) => void;
}

export const ThreatIntelPanel: React.FC<ThreatIntelPanelProps> = ({ iocs, onLookup }) => {
  const [lookupValue, setLookupValue] = useState<string>("");
  const [typeFilter, setTypeFilter] = useState<string>("all");

  const visibleIocs = useMemo(() => {
    return iocs.filter((ioc) => typeFilter === "all" || ioc.ioc_type === typeFilter);
  }, [iocs, typeFilter]);

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const cleaned = lookupValue.trim();
    if (cleaned && onLookup) {
      onLookup(cleaned);
    }
  };

  return (
    <section
      aria-label="Threat Intelligence Panel"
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
          Threat Intelligence IOCs ({visibleIocs.length})
        </h2>
        <select
          aria-label="IOC type filter"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          style={{
            background: "#0f172a",
            color: "#e5e7eb",
            border: "1px solid #374151",
            borderRadius: 6,
            padding: "5px 8px",
            fontSize: 12,
          }}
        >
          <option value="all">All Types</option>
          <option value="ipv4">IPv4</option>
          <option value="domain">Domain</option>
          <option value="sha256">SHA-256</option>
          <option value="url">URL</option>
          <option value="email">Email</option>
        </select>
      </header>

      <form onSubmit={handleSubmit} style={{ display: "flex", gap: 8, marginBottom: 12 }}>
        <input
          type="text"
          aria-label="IOC lookup value"
          placeholder="Look up IP, domain, or SHA-256..."
          value={lookupValue}
          onChange={(e) => setLookupValue(e.target.value)}
          style={{
            flex: 1,
            background: "#0f172a",
            color: "#e5e7eb",
            border: "1px solid #374151",
            borderRadius: 6,
            padding: "6px 10px",
            fontSize: 13,
          }}
        />
        <button
          type="submit"
          style={{
            background: "#2563eb",
            color: "#f9fafb",
            border: "none",
            borderRadius: 6,
            padding: "6px 12px",
            fontSize: 13,
            cursor: "pointer",
          }}
        >
          Lookup
        </button>
      </form>

      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
        <thead>
          <tr style={{ color: "#9ca3af", textAlign: "left", borderBottom: "1px solid #1f2937" }}>
            <th style={{ padding: "6px 8px" }}>Type</th>
            <th style={{ padding: "6px 8px" }}>Indicator</th>
            <th style={{ padding: "6px 8px" }}>Confidence</th>
            <th style={{ padding: "6px 8px" }}>Source</th>
          </tr>
        </thead>
        <tbody>
          {visibleIocs.map((ioc) => (
            <tr key={ioc.id} style={{ borderBottom: "1px solid #1f2937", color: "#e5e7eb" }}>
              <td style={{ padding: "8px", textTransform: "uppercase", fontSize: 11 }}>
                {ioc.ioc_type}
              </td>
              <td style={{ padding: "8px", fontFamily: "monospace" }}>{ioc.value}</td>
              <td style={{ padding: "8px" }}>{Math.round(ioc.confidence * 100)}%</td>
              <td style={{ padding: "8px", color: "#9ca3af" }}>{ioc.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
};
