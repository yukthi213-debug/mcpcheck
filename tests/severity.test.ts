import { describe, expect, it } from "vitest";
import { configRules } from "../src/config-rules/index.js";
import { probeChecks } from "../src/probe/checks.js";
import { formatLint } from "../src/reporters/index.js";
import { toSarif } from "../src/reporters/sarif.js";
import { rules } from "../src/rules/index.js";
import { countLevels, isLevel, LEVELS, levelOf, reachesLevel } from "../src/severity.js";
import type { Finding, LintResult } from "../src/types.js";

const f = (ruleId: string, severity: Finding["severity"] = "error"): Finding => ({ ruleId, severity, message: "m", tool: "t" });
const result = (findings: Finding[]): LintResult => ({
  findings,
  errorCount: findings.filter((x) => x.severity === "error").length,
  warningCount: findings.filter((x) => x.severity === "warn").length,
  infoCount: findings.filter((x) => x.severity === "info").length,
  toolCount: 1,
});

describe("risk levels", () => {
  it("gives every built-in check a level", () => {
    for (const r of [...rules, ...probeChecks, ...configRules]) expect(LEVELS).toContain(levelOf(r.id));
  });
  it("marks credential leaks, prompt injection and remote scripts critical", () => {
    for (const id of ["no-secrets", "no-prompt-injection", "config-no-remote-script", "config-no-plaintext-secrets", "config-docker-hardening"])
      expect(levelOf(id)).toBe("critical");
  });
  it("keeps the level when a user turns a critical rule down to a warning", () => {
    expect(levelOf("no-secrets", "warn")).toBe("critical");
  });
  it("puts non-security problems at medium or low", () => {
    expect(levelOf("tool-name-format", "error")).toBe("medium");
    expect(levelOf("array-items-defined", "warn")).toBe("low");
  });
  it("falls back sensibly for unknown (plugin) rules", () => {
    expect(levelOf("my-plugin-rule", "error")).toBe("medium");
    expect(levelOf("my-plugin-rule", "info")).toBe("low");
  });
  it("counts and thresholds", () => {
    const fs = [f("no-secrets"), f("tool-name-format"), f("array-items-defined", "warn")];
    expect(countLevels(fs)).toEqual({ critical: 1, high: 0, medium: 1, low: 1 });
    expect(reachesLevel(fs, "critical")).toBe(true);
    expect(reachesLevel([f("tool-name-format")], "high")).toBe(false);
    expect(reachesLevel([f("tool-name-format")], "medium")).toBe(true);
    expect(isLevel("high") && !isLevel("error")).toBe(true);
  });
});

describe("risk levels in reports", () => {
  const r = result([f("no-secrets"), f("tool-name-format")]);
  it("pretty shows the level and a level summary", () => {
    const out = formatLint(r, "pretty", "srv");
    expect(out).toContain("CRITICAL");
    expect(out).toMatch(/1 critical, 1 medium/);
  });
  it("json adds level to each finding and a levels count", () => {
    const out = JSON.parse(formatLint(r, "json", "srv"));
    expect(out.findings[0].level).toBe("critical");
    expect(out.levels).toEqual({ critical: 1, high: 0, medium: 1, low: 0 });
  });
  it("markdown has a Risk column", () => {
    const out = formatLint(r, "markdown", "srv");
    expect(out).toContain("| | Risk |");
    expect(out).toContain("**CRITICAL**");
  });
  it("github annotations start with the level", () => {
    expect(formatLint(r, "github", "srv")).toMatch(/::\[CRITICAL\] m/);
  });
  it("sarif scores security rules by level", () => {
    const sarif = JSON.parse(toSarif([r], { defaultLocation: "mcp.json" }));
    const rule = sarif.runs[0].tool.driver.rules.find((x: { id: string }) => x.id === "no-secrets");
    expect(rule.properties["security-severity"]).toBe("9.5");
    expect(sarif.runs[0].results[0].properties["mcpcheck-level"]).toBe("critical");
  });
});
