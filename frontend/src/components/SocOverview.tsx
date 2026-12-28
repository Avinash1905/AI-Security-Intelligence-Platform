import React from "react";
import type { AlertSummary } from "../types";

export interface SocOverviewProps {
  summary: AlertSummary;
  activeIocCount: number;
  openFindingCount: number;
  averageComplianceScore: number;
}

interface KpiCardProps {
  label: string;
  value: string | number;
  hint: string;
  accent?: "neutral" | "danger" | "warning" | "ok";
}

const ACCENT_COLORS: Record<NonNullable<KpiCardProps["accent"]>, string> = {
  neutral: "#38bdf8",
  danger: "#f87171",
  warning: "#fbbf24",
  ok: "#34d399",
};

const KpiCard: React.FC<KpiCardProps> = ({ label, value, hint, accent = "neutral" }) => (
  <article
    style={{
      background: "#111827",
      border: "1px solid #1f2937",
      borderTop: `3px solid ${ACCENT_COLORS[accent]}`,
      borderRadius: 8,
      padding: "16px 18px",
      minWidth: 180,
      flex: "1 1 200px",
    }}
  >
    <div style={{ fontSize: 12, color: "#9ca3af", textTransform: "uppercase", letterSpacing: 0.6 }}>
      {label}
    </div>
    <div style={{ fontSize: 28, fontWeight: 700, color: "#f9fafb", margin: "6px 0" }}>{value}</div>
    <div style={{ fontSize: 12, color: "#6b7280" }}>{hint}</div>
  </article>
);

export const SocOverview: React.FC<SocOverviewProps> = ({
  summary,
  activeIocCount,
  openFindingCount,
  averageComplianceScore,
}) => {
  const complianceAccent =
    averageComplianceScore >= 85 ? "ok" : averageComplianceScore >= 70 ? "warning" : "danger";

  return (
    <section aria-label="SOC Overview">
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
        <KpiCard
          label="Total Alerts"
          value={summary.total}
          hint={`${summary.by_status.open ?? 0} open · ${summary.by_status.investigating ?? 0} investigating`}
          accent="neutral"
        />
        <KpiCard
          label="Critical Open"
          value={summary.open_critical}
          hint="Immediate triage required"
          accent={summary.open_critical > 0 ? "danger" : "ok"}
        />
        <KpiCard
          label="Active IOCs"
          value={activeIocCount}
          hint="Indicators correlated against telemetry"
          accent="warning"
        />
        <KpiCard
          label="Open AppSec Findings"
          value={openFindingCount}
          hint="Tracked across services & repos"
          accent={openFindingCount > 5 ? "danger" : "warning"}
        />
        <KpiCard
          label="Compliance Posture"
          value={`${averageComplianceScore.toFixed(1)}%`}
          hint="Mean across assessed frameworks"
          accent={complianceAccent}
        />
      </div>
    </section>
  );
};
