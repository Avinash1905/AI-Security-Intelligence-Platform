import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import React, { useState } from "react";
import { describe, expect, it } from "vitest";

interface Finding {
  id: string;
  rule: string;
  path: string;
  cvss: number;
}

function FindingsTable({ findings }: { findings: Finding[] }) {
  const [sortDesc, setSortDesc] = useState(true);
  const sorted = [...findings].sort((a, b) => (sortDesc ? b.cvss - a.cvss : a.cvss - b.cvss));

  return (
    <section aria-label="AppSec Findings">
      <button type="button" onClick={() => setSortDesc((prev) => !prev)}>
        Sort CVSS ({sortDesc ? "desc" : "asc"})
      </button>
      <table>
        <thead>
          <tr>
            <th>Rule</th>
            <th>Path</th>
            <th>CVSS</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((item) => (
            <tr key={item.id}>
              <td>{item.rule}</td>
              <td>{item.path}</td>
              <td>{item.cvss.toFixed(1)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

describe("FindingsTable", () => {
  const findings: Finding[] = [
    { id: "f1", rule: "PY-TIMEOUT", path: "src/client.py", cvss: 4.3 },
    { id: "f2", rule: "PY-PICKLE", path: "src/worker.py", cvss: 9.8 },
    { id: "f3", rule: "DEP-LICENSE", path: "requirements.txt", cvss: 6.5 },
  ];

  it("orders findings by CVSS descending by default", () => {
    render(<FindingsTable findings={findings} />);
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0]).getByText("PY-PICKLE")).toBeInTheDocument();
    expect(within(rows[2]).getByText("PY-TIMEOUT")).toBeInTheDocument();
  });

  it("toggles sort order when clicking Sort CVSS button", async () => {
    const user = userEvent.setup();
    render(<FindingsTable findings={findings} />);

    await user.click(screen.getByRole("button", { name: /sort cvss/i }));
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0]).getByText("PY-TIMEOUT")).toBeInTheDocument();
    expect(within(rows[2]).getByText("PY-PICKLE")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /sort cvss \(asc\)/i })).toBeInTheDocument();
  });
});
