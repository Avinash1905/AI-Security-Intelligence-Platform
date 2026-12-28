import { render, screen } from "@testing-library/react";
import React from "react";
import { describe, expect, it } from "vitest";

interface ControlStatus {
  id: string;
  title: string;
  status: "pass" | "partial" | "fail";
}

function ComplianceBoard({
  framework,
  controls,
}: {
  framework: string;
  controls: ControlStatus[];
}) {
  const passed = controls.filter((c) => c.status === "pass").length;
  const score = controls.length === 0 ? 0 : Math.round((passed / controls.length) * 100);

  return (
    <section aria-label={`${framework} Compliance`}>
      <h2>{framework}</h2>
      <div data-testid="compliance-score">{score}% compliant</div>
      <ul>
        {controls.map((control) => (
          <li key={control.id}>
            <span>{control.id}</span>
            <span> — {control.title}</span>
            <span data-testid={`status-${control.id}`}> [{control.status}]</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

describe("ComplianceBoard", () => {
  it("computes overall pass percentage and displays per-control statuses", () => {
    const controls: ControlStatus[] = [
      { id: "CC6.1", title: "Logical Access Controls", status: "pass" },
      { id: "CC7.2", title: "Security Monitoring", status: "pass" },
      { id: "CC8.1", title: "Change Management", status: "partial" },
      { id: "CC9.0", title: "Recovery Testing", status: "fail" },
    ];
    render(<ComplianceBoard framework="SOC 2 Type II" controls={controls} />);

    expect(screen.getByRole("heading", { name: "SOC 2 Type II" })).toBeInTheDocument();
    expect(screen.getByTestId("compliance-score")).toHaveTextContent("50% compliant");
    expect(screen.getByTestId("status-CC6.1")).toHaveTextContent("[pass]");
    expect(screen.getByTestId("status-CC8.1")).toHaveTextContent("[partial]");
    expect(screen.getByTestId("status-CC9.0")).toHaveTextContent("[fail]");
  });

  it("handles empty control list without NaN score", () => {
    render(<ComplianceBoard framework="ISO 27001" controls={[]} />);
    expect(screen.getByTestId("compliance-score")).toHaveTextContent("0% compliant");
  });
});
