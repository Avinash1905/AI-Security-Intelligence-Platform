import React, { useMemo, useState } from "react";
import { AlertFeed } from "./components/AlertFeed";
import { ComplianceBoard } from "./components/ComplianceBoard";
import { FindingsTable } from "./components/FindingsTable";
import { SocOverview } from "./components/SocOverview";
import { ThreatIntelPanel } from "./components/ThreatIntelPanel";
import type {
  AlertRecord,
  AlertStatus,
  AlertSummary,
  AppSecFinding,
  ComplianceScorecard,
  FindingStatus,
  IOCRecord,
} from "./types";

type TabKey = "overview" | "alerts" | "intel" | "appsec" | "compliance";

const INITIAL_ALERTS: AlertRecord[] = [
  {
    id: "alt-001",
    title: "Repeated SSH brute-force attempts detected",
    description: "42 failed SSH logins from 198.51.100.24 targeting bastion-01.",
    severity: "high",
    status: "open",
    source: "syslog",
    source_ip: "198.51.100.24",
    dest_ip: "10.0.1.15",
    mitre_technique: "T1110.001",
    confidence: 0.92,
    tags: ["ssh", "brute-force"],
    created_at: "2026-12-28T05:00:00Z",
    updated_at: "2026-12-28T05:00:00Z",
  },
  {
    id: "alt-002",
    title: "Impossible travel login anomaly",
    description: "User authenticated from US-East and DE-Frankfurt 12 minutes apart.",
    severity: "critical",
    status: "investigating",
    source: "identity",
    source_ip: "203.0.113.77",
    dest_ip: null,
    mitre_technique: "T1078",
    confidence: 0.89,
    tags: ["identity", "sso"],
    created_at: "2026-12-28T05:10:00Z",
    updated_at: "2026-12-28T05:10:00Z",
  },
];

const INITIAL_IOCS: IOCRecord[] = [
  {
    id: "ioc-001",
    ioc_type: "ipv4",
    value: "198.51.100.24",
    confidence: 0.94,
    severity: "high",
    source: "internal-honeypot",
    tags: ["scanner", "ssh"],
    description: "Repeated brute-force source",
    first_seen: "2026-12-27T00:00:00Z",
    last_seen: "2026-12-28T05:00:00Z",
  },
];

const INITIAL_FINDINGS: AppSecFinding[] = [
  {
    id: "fnd-001",
    title: "Missing Content-Security-Policy header on legacy endpoint",
    severity: "medium",
    status: "open",
    cwe: "CWE-693",
    asset: "portal-web",
    file_path: "src/web/headers.py",
    line: 42,
    remediation: "Apply strict default-src 'self' CSP policy.",
    detected_at: "2026-12-28T04:00:00Z",
  },
];

const INITIAL_SCORECARDS: ComplianceScorecard[] = [
  {
    framework: "SOC2",
    score_percentage: 88.5,
    passing: 10,
    partial: 1,
    failing: 1,
    controls: [],
  },
  {
    framework: "ISO27001",
    score_percentage: 84.0,
    passing: 9,
    partial: 2,
    failing: 1,
    controls: [],
  },
];

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [alerts, setAlerts] = useState<AlertRecord[]>(INITIAL_ALERTS);
  const [findings, setFindings] = useState<AppSecFinding[]>(INITIAL_FINDINGS);
  const [lookupBanner, setLookupBanner] = useState<string | null>(null);

  const summary: AlertSummary = useMemo(() => {
    const bySeverity: Record<string, number> = {};
    const byStatus: Record<string, number> = {};
    let openCritical = 0;
    for (const alert of alerts) {
      bySeverity[alert.severity] = (bySeverity[alert.severity] ?? 0) + 1;
      byStatus[alert.status] = (byStatus[alert.status] ?? 0) + 1;
      if (alert.severity === "critical" && alert.status !== "resolved") {
        openCritical += 1;
      }
    }
    return { total: alerts.length, by_severity: bySeverity, by_status: byStatus, open_critical: openCritical };
  }, [alerts]);

  const meanCompliance = useMemo(() => {
    if (INITIAL_SCORECARDS.length === 0) return 100;
    return (
      INITIAL_SCORECARDS.reduce((acc, card) => acc + card.score_percentage, 0) /
      INITIAL_SCORECARDS.length
    );
  }, []);

  const handleAlertStatus = (alertId: string, status: AlertStatus) => {
    setAlerts((prev) =>
      prev.map((item) => (item.id === alertId ? { ...item, status, updated_at: new Date().toISOString() } : item)),
    );
  };

  const handleFindingStatus = (findingId: string, status: FindingStatus) => {
    setFindings((prev) =>
      prev.map((item) => (item.id === findingId ? { ...item, status } : item)),
    );
  };

  const handleIocLookup = (value: string) => {
    const hit = INITIAL_IOCS.find((ioc) => ioc.value.toLowerCase() === value.toLowerCase());
    setLookupBanner(hit ? `Matched IOC ${hit.value} (${Math.round(hit.confidence * 100)}% confidence)` : `No IOC match found for ${value}`);
  };

  return (
    <div style={{ minHeight: "100vh", background: "#030712", color: "#f9fafb", fontFamily: "system-ui, sans-serif", padding: 24 }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12, marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22 }}>AISIP Security Intelligence Console</h1>
          <p style={{ margin: "4px 0 0 0", color: "#9ca3af", fontSize: 13 }}>
            Unified SOC telemetry, threat intelligence, AppSec triage, and compliance posture
          </p>
        </div>
        <nav aria-label="Primary" style={{ display: "flex", gap: 6 }}>
          {(["overview", "alerts", "intel", "appsec", "compliance"] as TabKey[]).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setActiveTab(tab)}
              style={{
                background: activeTab === tab ? "#2563eb" : "#1f2937",
                color: "#f9fafb",
                border: "none",
                borderRadius: 6,
                padding: "7px 12px",
                fontSize: 13,
                textTransform: "capitalize",
                cursor: "pointer",
              }}
            >
              {tab}
            </button>
          ))}
        </nav>
      </header>

      <main style={{ display: "grid", gap: 16 }}>
        <SocOverview
          summary={summary}
          activeIocCount={INITIAL_IOCS.length}
          openFindingCount={findings.filter((f) => f.status === "open").length}
          averageComplianceScore={meanCompliance}
        />
        {lookupBanner && (
          <div role="status" style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: 6, padding: "8px 12px", fontSize: 13 }}>
            {lookupBanner}
          </div>
        )}
        {(activeTab === "overview" || activeTab === "alerts") && (
          <AlertFeed alerts={alerts} onStatusChange={handleAlertStatus} />
        )}
        {(activeTab === "overview" || activeTab === "intel") && (
          <ThreatIntelPanel iocs={INITIAL_IOCS} onLookup={handleIocLookup} />
        )}
        {(activeTab === "overview" || activeTab === "appsec") && (
          <FindingsTable findings={findings} onStatusChange={handleFindingStatus} />
        )}
        {(activeTab === "overview" || activeTab === "compliance") && (
          <ComplianceBoard scorecards={INITIAL_SCORECARDS} />
        )}
      </main>
    </div>
  );
};

export default App;
