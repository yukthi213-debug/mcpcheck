import { describe, expect, it } from "vitest";
import { configRules } from "../src/config-rules/index.js";
import { probeChecks } from "../src/probe/checks.js";
import { REMEDIATION } from "../src/remediation.js";
import { toHtml } from "../src/reporters/html.js";
import { rules } from "../src/rules/index.js";

describe("remediation", () => {
  const ids = [...rules, ...probeChecks, ...configRules].map((r) => r.id);
  it("every built-in check says how to fix it", () => {
    expect(ids.filter((id) => !REMEDIATION[id]?.trim())).toEqual([]);
  });
  it("has no entries for checks that don't exist", () => {
    expect(Object.keys(REMEDIATION).filter((id) => !ids.includes(id))).toEqual([]);
  });
  it("the HTML report shows risk, tool, explanation and fix for a finding", () => {
    const html = toHtml(
      { findings: [{ ruleId: "no-secrets", severity: "error", tool: "weather_lookup", message: "Possible secret.", path: "description" }], errorCount: 1, warningCount: 0, infoCount: 0, toolCount: 1 },
      "srv",
    );
    expect(html).toContain('<span class="badge critical">CRITICAL</span>');
    expect(html).toContain("weather_lookup");
    expect(html).toContain("Why it matters:");
    expect(html).toContain("How to fix:");
    expect(html).toContain("rotate the key");
    expect(html).toContain("Example of the fix:");
  });
});
