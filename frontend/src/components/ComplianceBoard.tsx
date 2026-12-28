import React from "react";
import type { ComplianceScorecard } from "../types";

export interface ComplianceBoardProps {
  scorecards: ComplianceScorecard[];
}

function barColor(score: number): string {
  if (score >= 85) return "#10b981";
  if (score >= 70) return "#f59e0b";
  return "#ef4444";
}

export const ComplianceBoard: React.FC<ComplianceBoardProps> = ({ scorecards }) => {
  return (
    <section
      aria-label="Compliance Scorecards"
      style={{
        background: "#111827",
        border: "1px solid #1f2937",
        borderRadius: 8,
        padding: 16,
      }}
    >
      <h2 style={{ margin: "0 0 12px 0", fontSize: 16, color: "#f9fafb" }}>
        Compliance Scorecards
      </h2>
      {scorecards.length === 0 ? (
        <p style={{ color: "#9ca3af", fontSize: 13 }}>No compliance assessments loaded.</p>
      ) : (
        <div style={{ display: "grid", gap: 12 }}>
          {scorecards.map((card) => {
            const pct = Math.max(0, Math.min(100, card.score_percentage));
            return (
              <article
                key={card.framework}
                style={{
                  background: "#0f172a",
                  border: "1px solid #1f2937",
                  borderRadius: 6,
                  padding: 12,
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                  <strong style={{ color: "#f3f4f6" }}>{card.framework}</strong>
                  <span style={{ color: barColor(pct), fontWeight: 700 }}>{pct.toFixed(1)}%</span>
                </div>
                <div
                  role="progressbar"
                  aria-valuenow={Math.round(pct)}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  style={{
                    height: 8,
                    background: "#1f2937",
                    borderRadius: 4,
                    overflow: "hidden",
                    marginBottom: 8,
                  }}
                >
                  <div
                    style={{
                      width: `${pct}%`,
                      height: "100%",
                      background: barColor(pct),
                    }}
                  />
                </div>
                <div style={{ fontSize: 12, color: "#9ca3af", display: "flex", gap: 12 }}>
                  <span>Pass: {card.passing}</span>
                  <span>Partial: {card.partial}</span>
                  <span>Fail: {card.failing}</span>
                  <span>Total Controls: {card.controls.length}</span>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
};
