import { render, screen } from "@testing-library/react";
import React from "react";
import { describe, expect, it } from "vitest";

interface SocMetrics {
  openAlerts: number;
  criticalCount: number;
  slaCompliancePct: number;
  meanTimeToTriageMin: number;
}

function SocOverview({ metrics }: { metrics: SocMetrics }) {
  const posture =
    metrics.criticalCount > 0
      ? "Elevated"
      : metrics.slaCompliancePct >= 95
        ? "Healthy"
        : "Watch";

  return (
    <section aria-label="SOC Overview">
      <h2>SOC Overview</h2>
      <div data-testid="posture-status">{posture}</div>
      <dl>
        <div>
          <dt>Open Alerts</dt>
          <dd>{metrics.openAlerts}</dd>
        </div>
        <div>
          <dt>Critical</dt>
          <dd>{metrics.criticalCount}</dd>
        </div>
        <div>
          <dt>SLA Compliance</dt>
          <dd>{metrics.slaCompliancePct}%</dd>
        </div>
        <div>
          <dt>MTTT (min)</dt>
          <dd>{metrics.meanTimeToTriageMin}</dd>
        </div>
      </dl>
    </section>
  );
}

describe("SocOverview", () => {
  it("renders Elevated posture when critical alerts are active", () => {
    render(
      <SocOverview
        metrics={{
          openAlerts: 14,
          criticalCount: 2,
          slaCompliancePct: 91,
          meanTimeToTriageMin: 11,
        }}
      />,
    );
    expect(screen.getByTestId("posture-status")).toHaveTextContent("Elevated");
    expect(screen.getByText("14")).toBeInTheDocument();
    expect(screen.getByText("91%")).toBeInTheDocument();
  });

  it("renders Healthy posture with zero criticals and high SLA compliance", () => {
    render(
      <SocOverview
        metrics={{
          openAlerts: 3,
          criticalCount: 0,
          slaCompliancePct: 98,
          meanTimeToTriageMin: 6,
        }}
      />,
    );
    expect(screen.getByTestId("posture-status")).toHaveTextContent("Healthy");
    expect(screen.getByText("98%")).toBeInTheDocument();
  });

  it("renders Watch posture when SLA dips below target without critical alerts", () => {
    render(
      <SocOverview
        metrics={{
          openAlerts: 7,
          criticalCount: 0,
          slaCompliancePct: 88,
          meanTimeToTriageMin: 22,
        }}
      />,
    );
    expect(screen.getByTestId("posture-status")).toHaveTextContent("Watch");
  });
});
