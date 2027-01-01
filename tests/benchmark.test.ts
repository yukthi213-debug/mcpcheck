import { describe, expect, it } from "vitest";
import { runBenchmark } from "../scripts/benchmark.js";

// Regression guard on the independent MCPTox benchmark (docs/benchmark.md). It fails if detection
// gets worse or any real-world tool starts raising a false alarm. Never raise these floors by tuning
// rules on the test split: develop against dev cases (`npm run benchmark -- --dev`).
describe("independent benchmark (MCPTox)", () => {
  const b = runBenchmark();
  it("has the expected data", () => {
    expect(b.test.poisoned + b.dev.poisoned).toBe(485);
    expect(b.test.real + b.dev.real).toBe(362);
  });
  it("raises no false alarms on real tools from 45 real MCP servers", () => {
    expect(b.dev.falseAlarmIds).toEqual([]);
    expect(b.test.falseAlarmIds).toEqual([]);
  });
  it("keeps recall on the test split at or above the v0.4.0 result", () => {
    expect(b.test.caught).toBeGreaterThanOrEqual(289);
  });
});
