import { describe, expect, it } from "vitest";
import { escapeHtml, toHtml } from "../src/reporters/html.js";
import { formatLint } from "../src/reporters/index.js";
import type { LintResult } from "../src/types.js";

const hostile: LintResult = {
  findings: [
    { ruleId: "no-prompt-injection", severity: "error", tool: "<img src=x onerror=alert(1)>", message: 'Possible prompt injection ("<script>steal()</script>").', path: "description" },
    { ruleId: "tool-name-format", severity: "error", tool: "a&b", message: "Bad name." },
    { ruleId: "array-items-defined", severity: "warn", tool: "list", message: "No items." },
  ],
  errorCount: 2, warningCount: 1, infoCount: 0, toolCount: 3,
  server: { name: "evil\"server", version: "1.0" },
};
const at = new Date("2027-01-01T10:00:00Z");

describe("html report", () => {
  const html = toHtml(hostile, "node server.js", { version: "9.9.9", generatedAt: at });

  it("escapes everything the server controls", () => {
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;script&gt;steal()&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain("evil&quot;server");
    expect(html).toContain("a&amp;b");
    expect(escapeHtml(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
  });
  it("is self-contained and locked down", () => {
    expect(html.startsWith("<!DOCTYPE html>")).toBe(true);
    expect(html).toContain("default-src 'none'");
    expect(html).not.toMatch(/<script|<link|src="http|url\(http/i);
  });
  it("leads with the worst risk and counts every level", () => {
    expect(html).toContain("Highest risk: CRITICAL");
    expect(html).toMatch(/<b class="">1<\/b><span class="badge critical">/);
    expect(html).toMatch(/<b class="muted">0<\/b><span class="badge high">/);
    expect(html).toContain("2027-01-01 10:00 UTC");
    expect(html).toContain("mcpcheck 9.9.9");
  });
  it("lists findings worst first and explains each rule", () => {
    expect(html.indexOf("no-prompt-injection")).toBeLessThan(html.indexOf("tool-name-format"));
    expect(html.indexOf("tool-name-format")).toBeLessThan(html.indexOf("array-items-defined"));
    expect(html).toContain("Why it matters:");
  });
  it("says so when there is nothing to report", () => {
    const clean = toHtml({ findings: [], errorCount: 0, warningCount: 0, infoCount: 0, toolCount: 2 }, "x", { generatedAt: at });
    expect(clean).toContain("No problems found.");
    expect(clean).not.toContain("All findings");
  });
  it("is available as a format with rule links", () => {
    const out = formatLint(hostile, "html", "srv", { kind: "probe" });
    expect(out).toContain("mcpcheck probe");
    expect(out).toContain('href="https://github.com/yukthi213-debug/mcpcheck/blob/main/docs/rules.md#no-prompt-injection"');
  });
});
