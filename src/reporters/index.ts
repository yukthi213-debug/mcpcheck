import { configRules } from "../config-rules/index.js";
import type { DiffResult } from "../diff.js";
import { probeChecks } from "../probe/checks.js";
import { ruleMap } from "../rules/index.js";
import { toHtml } from "./html.js";
import { toSarif, VERSION, type SarifOptions } from "./sarif.js";
import { countLevels, LEVELS, levelOf, type Level } from "../severity.js";
import type { Finding, LintResult, Severity } from "../types.js";

export const FORMATS = ["pretty", "json", "markdown", "github", "sarif", "html"] as const;
export type Format = (typeof FORMATS)[number];

const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== "dumb";
const paint = (code: number) => (s: string) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = paint(31);
const yellow = paint(33);
const blue = paint(36);
const dim = paint(2);
const bold = paint(1);
const green = paint(32);
const magenta = paint(35);

const levelPaint: Record<Level, (s: string) => string> = { critical: (s) => bold(magenta(s)), high: red, medium: yellow, low: dim };
const levelTag = (f: Finding) => levelOf(f.ruleId, f.severity).toUpperCase();
/** "2 critical, 3 high, 1 medium" (zeros left out), or "" when there are no findings. */
function levelSummary(findings: Finding[], color = false): string {
  const c = countLevels(findings);
  return LEVELS.filter((l) => c[l]).map((l) => (color ? levelPaint[l] : (x: string) => x)(`${c[l]} ${l}`)).join(", ");
}

const sevLabel: Record<Severity, string> = { error: "error", warn: "warning", info: "info" };
const sevPaint: Record<Severity, (s: string) => string> = { error: red, warn: yellow, info: blue };
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

export interface FormatOptions {
  /** Heading word: "lint", "probe" or "config". */
  kind?: string;
  sarif?: Partial<SarifOptions>;
}

export function formatLint(result: LintResult, format: Format, target: string, opts: FormatOptions = {}): string {
  switch (format) {
    case "sarif":
      return toSarif([result], { defaultLocation: opts.sarif?.defaultLocation ?? target, serverName: opts.sarif?.serverName ?? result.server?.name });
    case "json":
      return JSON.stringify({ target, kind: opts.kind ?? "lint", ...result, levels: countLevels(result.findings), findings: result.findings.map((f) => ({ ...f, level: levelOf(f.ruleId, f.severity) })) }, null, 2);
    case "html":
      return toHtml(result, target, { kind: opts.kind, version: VERSION, docsUrl });
    case "markdown":
      return lintMarkdown(result, target, opts.kind);
    case "github":
      return lintGithub(result, target, opts.kind);
    default:
      return lintPretty(result, target, opts.kind);
  }
}

const groupKey = (f: Finding) => `${f.file ? `${f.file} › ` : ""}${f.tool ?? (f.file ? "permissions" : "(server)")}`;

function lintPretty(r: LintResult, target: string, kind = "lint"): string {
  const lines: string[] = [];
  const server = r.server?.name ? ` ${dim(`(${r.server.name}${r.server.version ? ` ${r.server.version}` : ""})`)}` : "";
  const noun = kind === "config" ? "server" : "tool";
  const what = kind === "probe" ? `${plural(r.toolCount, "tool")} called` : plural(r.toolCount, noun);
  lines.push(`${kind === "lint" ? "" : `${bold(kind)} `}${bold(target)}${server}  ${dim(what)}`);
  let current: string | null = null;
  for (const f of r.findings) {
    const key = groupKey(f);
    if (key !== current) {
      current = key;
      lines.push("", `  ${bold(key)}`);
    }
    const loc = f.line ? dim(` (line ${f.line})`) : f.path ? dim(` @ ${f.path}`) : "";
    const lvl = levelOf(f.ruleId, f.severity);
    lines.push(`    ${sevPaint[f.severity](sevLabel[f.severity].padEnd(7))} ${levelPaint[lvl](levelTag(f).padEnd(8))} ${f.message}  ${dim(f.ruleId)}${loc}`);
  }
  lines.push("");
  const total = r.errorCount + r.warningCount + r.infoCount;
  if (total === 0) {
    lines.push(green("✓ No problems found."));
  } else {
    const parts = [r.errorCount && red(plural(r.errorCount, "error")), r.warningCount && yellow(plural(r.warningCount, "warning")), r.infoCount && blue(`${r.infoCount} info`)].filter(Boolean);
    lines.push(`${r.errorCount ? red("✖") : yellow("!")} ${parts.join(", ")}  ${dim("·")}  ${levelSummary(r.findings, true)}`);
  }
  return lines.join("\n");
}

function lintMarkdown(r: LintResult, target: string, kind = "lint"): string {
  const icon: Record<Severity, string> = { error: "🔴", warn: "🟡", info: "🔵" };
  const noun = kind === "config" ? "server" : "tool";
  const lines = [
    `### mcpcheck ${kind}: \`${target}\``,
    "",
    `${plural(r.toolCount, noun)} ${kind === "probe" ? "called" : "checked"} · **${plural(r.errorCount, "error")}**, ${plural(r.warningCount, "warning")}, ${r.infoCount} info${r.findings.length ? ` · risk: ${levelSummary(r.findings)}` : ""}`,
    "",
  ];
  if (r.findings.length) {
    const withFile = r.findings.some((f) => f.file);
    lines.push(withFile ? "| | Risk | Where | Problem | Rule |" : `| | Risk | ${kind === "config" ? "Server" : "Tool"} | Problem | Rule |`, "|---|---|---|---|---|");
    for (const f of r.findings) {
      const where = withFile ? `\`${f.file}${f.line ? `:${f.line}` : ""}\`${f.tool ? ` ${f.tool}` : ""}` : f.tool ? `\`${f.tool}\`` : "_server_";
      lines.push(`| ${icon[f.severity]} | **${levelTag(f)}** | ${where} | ${esc(f.message)} | [\`${f.ruleId}\`](${docsUrl(f.ruleId)}) |`);
    }
  } else {
    lines.push("✅ No problems found.");
  }
  return lines.join("\n");
}

function lintGithub(r: LintResult, target: string, kind = "lint"): string {
  // GitHub workflow commands become annotations; with file+line they attach to that line in the PR diff.
  const level: Record<Severity, string> = { error: "error", warn: "warning", info: "notice" };
  const lines = r.findings.map((f: Finding) => {
    const loc = f.file ? `file=${ghProp(f.file)}${f.line ? `,line=${f.line}` : ""},` : "";
    return `::${level[f.severity]} ${loc}title=${ghProp(`mcpcheck ${f.ruleId}${f.tool ? ` (${f.tool})` : ""}`)}::${ghEsc(`[${levelTag(f)}] ${f.message}`)}`;
  });
  lines.push(`mcpcheck ${kind}: ${target}: ${plural(r.errorCount, "error")}, ${plural(r.warningCount, "warning")}, ${r.infoCount} info`);
  return lines.join("\n");
}

export function formatDiff(d: DiffResult, format: Format, label: string): string {
  if (format === "html") throw new Error("diff does not support --format html; use markdown, json or github");
  if (format === "json") return JSON.stringify({ target: label, ...d }, null, 2);
  if (format === "markdown") {
    const icon = { breaking: "🔴 breaking", risky: "🟡 risky", safe: "🟢 safe" };
    const lines = [`### mcpcheck diff: ${label}`, "", `**${d.breaking} breaking**, ${d.risky} risky, ${d.safe} safe`, ""];
    if (d.changes.length) {
      lines.push("| | Tool | Change |", "|---|---|---|");
      for (const c of d.changes) lines.push(`| ${icon[c.level]} | \`${c.tool}\` | ${esc(c.message)} |`);
    } else lines.push("No changes to tools.");
    return lines.join("\n");
  }
  if (format === "github") {
    const lvl = { breaking: "error", risky: "warning", safe: "notice" };
    return [...d.changes.map((c) => `::${lvl[c.level]} title=mcpcheck diff (${c.tool})::${ghEsc(c.message)}`), `mcpcheck diff: ${d.breaking} breaking, ${d.risky} risky, ${d.safe} safe`].join("\n");
  }
  const colour = { breaking: red, risky: yellow, safe: green };
  const lines = [bold(label), ""];
  for (const c of d.changes) lines.push(`  ${colour[c.level](c.level.padEnd(8))} ${bold(c.tool)}  ${c.message}  ${dim(c.kind)}`);
  if (!d.changes.length) lines.push(green("  No changes to tools."));
  lines.push("", `${d.breaking ? red("✖") : green("✓")} ${d.breaking} breaking, ${d.risky} risky, ${d.safe} safe`);
  return lines.join("\n");
}

export function docsUrl(ruleId: string): string {
  return `https://github.com/yukthi213-debug/mcpcheck/blob/main/docs/rules.md#${ruleId}`;
}

export function formatRuleList(): string {
  const lines: string[] = [];
  const section = (title: string, list: Array<{ id: string; category: string; defaultSeverity: string; description: string }>) => {
    lines.push("", bold(title));
    for (const r of [...list].sort((a, b) => a.category.localeCompare(b.category) || a.id.localeCompare(b.id))) {
      lines.push(`  ${r.id.padEnd(34)} ${r.category.padEnd(14)} ${String(r.defaultSeverity).padEnd(6)} ${r.description}`);
    }
  };
  section(`Lint rules (mcpcheck lint): ${ruleMap.size}`, [...ruleMap.values()]);
  section(`Runtime checks (mcpcheck probe): ${probeChecks.length}`, probeChecks);
  section(`Config rules (mcpcheck config): ${configRules.length}`, configRules);
  return lines.join("\n").trimStart();
}

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
const ghEsc = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const ghProp = (s: string) => ghEsc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
