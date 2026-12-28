import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import React, { useState } from "react";
import { describe, expect, it, vi } from "vitest";

interface AlertItem {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  status: "open" | "triaged";
}

function AlertFeed({
  alerts,
  onAcknowledge,
}: {
  alerts: AlertItem[];
  onAcknowledge: (id: string) => void;
}) {
  const [filter, setFilter] = useState<string>("all");
  const visible = filter === "all" ? alerts : alerts.filter((a) => a.severity === filter);

  return (
    <section aria-label="Alert Feed">
      <label htmlFor="severity-filter">Severity</label>
      <select
        id="severity-filter"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      >
        <option value="all">All</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
      </select>
      {visible.length === 0 ? (
        <p>No alerts match the current filter.</p>
      ) : (
        <ul>
          {visible.map((alert) => (
            <li key={alert.id}>
              <span>{alert.title}</span>
              <span> ({alert.severity})</span>
              <button
                type="button"
                disabled={alert.status === "triaged"}
                onClick={() => onAcknowledge(alert.id)}
              >
                {alert.status === "triaged" ? "Triaged" : "Acknowledge"}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

describe("AlertFeed", () => {
  const sampleAlerts: AlertItem[] = [
    { id: "AL-1", title: "Impossible travel login", severity: "critical", status: "open" },
    { id: "AL-2", title: "Repeated auth lockout", severity: "high", status: "triaged" },
  ];

  it("filters alerts by severity", async () => {
    const user = userEvent.setup();
    render(<AlertFeed alerts={sampleAlerts} onAcknowledge={vi.fn()} />);

    await user.selectOptions(screen.getByLabelText("Severity"), "critical");
    expect(screen.getByText("Impossible travel login")).toBeInTheDocument();
    expect(screen.queryByText("Repeated auth lockout")).not.toBeInTheDocument();
  });

  it("invokes onAcknowledge for open alerts and disables triaged ones", async () => {
    const user = userEvent.setup();
    const onAck = vi.fn();
    render(<AlertFeed alerts={sampleAlerts} onAcknowledge={onAck} />);

    await user.click(screen.getByRole("button", { name: "Acknowledge" }));
    expect(onAck).toHaveBeenCalledWith("AL-1");
    expect(screen.getByRole("button", { name: "Triaged" })).toBeDisabled();
  });

  it("shows empty state when no alerts match", async () => {
    const user = userEvent.setup();
    render(<AlertFeed alerts={sampleAlerts} onAcknowledge={vi.fn()} />);

    await user.selectOptions(screen.getByLabelText("Severity"), "medium");
    expect(screen.getByText(/no alerts match/i)).toBeInTheDocument();
  });
});
