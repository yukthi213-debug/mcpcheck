/**
 * SARIF 2.1.0 output, the format GitHub code scanning, GitLab and most security dashboards ingest.
 * Upload with github/codeql-action/upload-sarif to see findings in the repo's Security tab.
 */
import { createHash } from "node:crypto";
import { configRules } from "../config-rules/index.js";
import { probeChecks } from "../probe/checks.js";
import { rules } from "../rules/index.js";
import type { CheckMeta, Finding, LintResult } from "../types.js";
import { fixFor } from "../remediation.js";
import { levelOf, SECURITY_SCORE } from "../severity.js";

export const VERSION = "0.4.0";
const INFO_URI = "https://github.com/yukthi213-debug/mcpcheck";
const allMeta = (): Map<string, CheckMeta> => new Map<string, CheckMeta>([...rules, ...probeChecks, ...configRules].map((r) => [r.id, r]));

const LEVEL = { error: "error", warn: "warning", info: "note" } as const;

function docsAnchor(id: string) {
  return `${INFO_URI}/blob/main/docs/rules.md#${id}`;
}

export interface SarifOptions {
  /** File to attach findings that have no file of their own (server-level lint/probe findings). */
  defaultLocation: string;
  /** Logical name of the scanned server, shown next to tool names. */
  serverName?: string;
}

export function toSarif(results: LintResult[], opts: SarifOptions): string {
  const meta = allMeta();
  const findings: Finding[] = results.flatMap((r) => r.findings);
  const usedIds = [...new Set(findings.map((f) => f.ruleId))].sort();
  const ruleIndex = new Map(usedIds.map((id, i) => [id, i]));

  const sarifRules = usedIds.map((id) => {
    const m = meta.get(id);
    const security = m?.category === "security";
    return {
      id,
      name: id.replace(/(^|-)([a-z])/g, (_x, _d, c: string) => c.toUpperCase()),
      shortDescription: { text: m?.description ?? id },
      fullDescription: { text: m?.rationale ?? m?.description ?? id },
      helpUri: docsAnchor(id),
      help: (() => {
        const fix = fixFor(id) ? `\n\nHow to fix: ${fixFor(id)}` : "";
        const fixMd = fixFor(id) ? `\n\n**How to fix:** ${fixFor(id)}` : "";
        return {
          text: `${m?.rationale ?? ""}${fix}${m?.examples ? `\n\nBad: ${m.examples.bad}\nGood: ${m.examples.good}` : ""}`,
          markdown: `${m?.rationale ?? ""}${fixMd}${m?.examples ? `\n\n**Bad**\n\`\`\`\n${m.examples.bad}\n\`\`\`\n**Good**\n\`\`\`\n${m.examples.good}\n\`\`\`` : ""}`,
        };
      })(),
      defaultConfiguration: { level: m && m.defaultSeverity !== "off" ? LEVEL[m.defaultSeverity] : "warning" },
      properties: {
        tags: ["mcp", m?.category ?? "quality", ...(security ? ["security"] : [])],
        // GitHub ranks security alerts by this score (critical >= 9, high >= 7, medium >= 4).
        ...(security ? { "security-severity": SECURITY_SCORE[levelOf(id)] } : {}),
        "mcpcheck-level": levelOf(id),
      },
    };
  });

  const sarifResults = findings.map((f) => {
    const where = f.tool ? `${opts.serverName ? `${opts.serverName}/` : ""}${f.tool}` : opts.serverName ?? "server";
    const fingerprint = createHash("sha256").update([f.ruleId, f.file ?? "", where, f.path ?? "", f.message.replace(/\d+(\.\d+)?/g, "#")].join("|")).digest("hex").slice(0, 32);
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndex.get(f.ruleId),
      level: LEVEL[f.severity],
      message: { text: f.tool && !f.file ? `${f.tool}: ${f.message}` : f.tool ? `${f.tool}: ${f.message}` : f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: (f.file ?? opts.defaultLocation).replace(/\\/g, "/") },
            region: { startLine: f.line ?? 1 },
          },
          logicalLocations: [{ name: f.tool ?? "server", fullyQualifiedName: f.path ? `${where}#${f.path}` : where, kind: f.file ? "member" : "function" }],
        },
      ],
      partialFingerprints: { "mcpcheck/v1": fingerprint },
      properties: { severity: f.severity, "mcpcheck-level": levelOf(f.ruleId, f.severity), ...(f.path ? { path: f.path } : {}) },
    };
  });

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "mcpcheck", version: VERSION, informationUri: INFO_URI, rules: sarifRules } }, results: sarifResults }],
    },
    null,
    2,
  );
}
