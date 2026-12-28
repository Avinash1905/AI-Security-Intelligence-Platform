import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import React, { useState } from "react";
import { describe, expect, it } from "vitest";

interface IndicatorRow {
  id: string;
  type: "ipv4" | "domain" | "sha256";
  value: string;
  confidence: number;
  source: string;
}

function defangIndicator(raw: string): string {
  return raw.replaceAll("https://", "hxxps://").replaceAll(".", "[.]");
}

function ThreatIntelPanel({ indicators }: { indicators: IndicatorRow[] }) {
  const [query, setQuery] = useState("");
  const filtered = indicators.filter((ind) =>
    ind.value.toLowerCase().includes(query.trim().toLowerCase()),
  );

  return (
    <section aria-label="Threat Intel Panel">
      <input
        type="search"
        aria-label="Search indicators"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Filter IOCs..."
      />
      <table>
        <thead>
          <tr>
            <th>Indicator</th>
            <th>Type</th>
            <th>Confidence</th>
            <th>Source</th>
          </tr>
        </thead>
        <tbody>
          {filtered.map((ind) => (
            <tr key={ind.id}>
              <td>{defangIndicator(ind.value)}</td>
              <td>{ind.type}</td>
              <td>{ind.confidence}%</td>
              <td>{ind.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

describe("ThreatIntelPanel", () => {
  const rows: IndicatorRow[] = [
    {
      id: "ioc-1",
      type: "ipv4",
      value: "198.51.100.44",
      confidence: 92,
      source: "curated-feed",
    },
    {
      id: "ioc-2",
      type: "domain",
      value: "sinkhole.example.invalid",
      confidence: 80,
      source: "internal-dns",
    },
  ];

  it("defangs network indicators before rendering", () => {
    render(<ThreatIntelPanel indicators={rows} />);
    expect(screen.getByText("198[.]51[.]100[.]44")).toBeInTheDocument();
    expect(screen.getByText("sinkhole[.]example[.]invalid")).toBeInTheDocument();
    expect(screen.queryByText("198.51.100.44")).not.toBeInTheDocument();
  });

  it("filters indicators using search input", async () => {
    const user = userEvent.setup();
    render(<ThreatIntelPanel indicators={rows} />);

    await user.type(screen.getByRole("searchbox", { name: /search indicators/i }), "sinkhole");
    expect(screen.getByText("sinkhole[.]example[.]invalid")).toBeInTheDocument();
    expect(screen.queryByText("198[.]51[.]100[.]44")).not.toBeInTheDocument();
  });
});
