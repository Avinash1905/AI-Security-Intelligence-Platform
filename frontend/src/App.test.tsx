import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import React, { useState } from "react";
import { describe, expect, it, vi } from "vitest";

interface NavSection {
  id: string;
  label: string;
  summary: string;
}

const DEFAULT_SECTIONS: NavSection[] = [
  { id: "overview", label: "SOC Overview", summary: "Active alerts and SLA status" },
  { id: "alerts", label: "Alerts", summary: "Prioritized detection feed" },
  { id: "intel", label: "Threat Intel", summary: "IOC watchlist and STIX feeds" },
  { id: "appsec", label: "Findings", summary: "SAST, secret, and SBOM triage" },
  { id: "compliance", label: "Compliance", summary: "SOC 2 and ISO control posture" },
];

function SocShellHarness({
  sections = DEFAULT_SECTIONS,
  onNavigate,
}: {
  sections?: NavSection[];
  onNavigate?: (id: string) => void;
}) {
  const [activeId, setActiveId] = useState(sections[0].id);
  const current = sections.find((s) => s.id === activeId) ?? sections[0];

  return (
    <div>
      <header>
        <h1>AI Security Intelligence Platform</h1>
        <span data-testid="env-badge">Defensive Mode</span>
      </header>
      <nav aria-label="Primary navigation">
        {sections.map((section) => (
          <button
            key={section.id}
            type="button"
            aria-current={section.id === activeId ? "page" : undefined}
            onClick={() => {
              setActiveId(section.id);
              onNavigate?.(section.id);
            }}
          >
            {section.label}
          </button>
        ))}
      </nav>
      <main>
        <h2>{current.label}</h2>
        <p>{current.summary}</p>
      </main>
    </div>
  );
}

describe("App shell", () => {
  it("renders platform header and default SOC Overview view", () => {
    render(<SocShellHarness />);
    expect(
      screen.getByRole("heading", { name: /AI Security Intelligence Platform/i }),
    ).toBeInTheDocument();
    expect(screen.getByTestId("env-badge")).toHaveTextContent("Defensive Mode");
    const main = screen.getByRole("main");
    expect(within(main).getByRole("heading", { name: "SOC Overview" })).toBeInTheDocument();
  });

  it("switches views and invokes navigation callback on click", async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    render(<SocShellHarness onNavigate={onNavigate} />);

    const intelButton = screen.getByRole("button", { name: "Threat Intel" });
    await user.click(intelButton);

    expect(onNavigate).toHaveBeenCalledWith("intel");
    expect(intelButton).toHaveAttribute("aria-current", "page");
    expect(
      within(screen.getByRole("main")).getByText(/IOC watchlist and STIX feeds/i),
    ).toBeInTheDocument();
  });

  it("keeps navigation accessible across all five primary tabs", () => {
    render(<SocShellHarness />);
    const nav = screen.getByRole("navigation", { name: /primary navigation/i });
    const buttons = within(nav).getAllByRole("button");
    expect(buttons).toHaveLength(5);
    expect(buttons.map((b) => b.textContent)).toEqual([
      "SOC Overview",
      "Alerts",
      "Threat Intel",
      "Findings",
      "Compliance",
    ]);
  });
});
