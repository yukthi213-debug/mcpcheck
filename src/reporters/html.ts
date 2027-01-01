/**
 * A self-contained HTML security report: one file, no scripts, no external resources, safe to attach
 * to a ticket or open from an email. Everything taken from the scanned server (tool names, messages)
 * is escaped, because a hostile server controls that text.
 */
import { fixFor } from "../remediation.js";
import { countLevels, LEVELS, levelOf, rank, ruleMeta, type Level } from "../severity.js";
import type { Finding, LintResult, Severity } from "../types.js";

export interface HtmlOptions {
  kind?: string;
  /** Tool version shown in the footer. */
  version?: string;
  /** Fixed timestamp (tests); defaults to now. */
  generatedAt?: Date;
  docsUrl?: (ruleId: string) => string;
}

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => ESC[c]);
const e = (s: unknown) => escapeHtml(String(s ?? ""));

const SEV_LABEL: Record<Severity, string> = { error: "error", warn: "warning", info: "info" };
const LEVEL_NOTE: Record<Level, string> = {
  critical: "Fix before this server is used: credentials, the agent, or the machine are directly at risk.",
  high: "Serious weakness that an attacker can build on. Fix soon.",
  medium: "Worth fixing; lowers safety or reliability.",
  low: "Minor quality issue.",
};

const CSS = `
:root{--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa;
--critical:#8a1538;--critical-bg:#fbe9ee;--high:#b42318;--high-bg:#fdecea;--medium:#8a5a00;--medium-bg:#fff5d6;--low:#475467;--low-bg:#eef1f4;--ok:#1a7f37}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--card:#161b22;
--critical:#ff8fb1;--critical-bg:#3b1121;--high:#ff9b8f;--high-bg:#3a1512;--medium:#f0c04a;--medium-bg:#342705;--low:#b1bac4;--low-bg:#21262d;--ok:#3fb950}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 48px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.muted{color:var(--muted)}code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:20px 0}
.tile{border:1px solid var(--line);border-radius:8px;padding:12px 14px;background:var(--card)}
.tile b{display:block;font-size:28px;line-height:1.1}.tile span{color:var(--muted);font-size:13px}
.verdict{border-radius:8px;padding:12px 16px;margin:16px 0;font-weight:600}
.badge{display:inline-block;min-width:72px;text-align:center;border-radius:999px;padding:1px 8px;font-size:12px;font-weight:700;letter-spacing:.03em}
.critical{color:var(--critical);background:var(--critical-bg)}.high{color:var(--high);background:var(--high-bg)}
.medium{color:var(--medium);background:var(--medium-bg)}.low{color:var(--low);background:var(--low-bg)}.ok{color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line)}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
details{border:1px solid var(--line);border-radius:8px;margin:10px 0;background:var(--bg)}summary{cursor:pointer;padding:10px 14px;font-weight:600}
details>div{padding:0 14px 12px}.why{color:var(--muted);font-size:13px;margin:4px 0 0}
.fix{border-left:3px solid var(--ok);padding:6px 10px;background:var(--card);border-radius:0 6px 6px 0;font-size:14px}
pre{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px 10px;overflow-x:auto;white-space:pre-wrap;margin:4px 0 8px}
td.where{min-width:150px}td.where code{overflow-wrap:normal;word-break:normal;white-space:nowrap}
footer{margin-top:40px;color:var(--muted);font-size:13px;border-top:1px solid var(--line);padding-top:12px}
@media print{details{break-inside:avoid}summary{list-style:none}}
`;

const where = (f: Finding) => [f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : "", f.tool ?? (f.file ? "" : "(server)")].filter(Boolean).join(" › ");

export function toHtml(r: LintResult, target: string, opts: HtmlOptions = {}): string {
  const kind = opts.kind ?? "lint";
  const counts = countLevels(r.findings);
  const sorted = [...r.findings].sort((a, b) => rank(levelOf(a.ruleId, a.severity)) - rank(levelOf(b.ruleId, b.severity)));
  const worst = sorted.length ? levelOf(sorted[0].ruleId, sorted[0].severity) : undefined;
  const noun = kind === "config" ? "servers" : kind === "probe" ? "tools called" : "tools";
  const when = (opts.generatedAt ?? new Date()).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  const server = r.server?.name ? `${r.server.name}${r.server.version ? ` ${r.server.version}` : ""}` : "";

  const verdict = !worst
    ? `<div class="verdict ok" style="border:1px solid var(--line)">No problems found.</div>`
    : `<div class="verdict ${worst}">Highest risk: ${worst.toUpperCase()}. ${e(LEVEL_NOTE[worst])}</div>`;

  const tiles = LEVELS.map((l) => `<div class="tile"><b class="${counts[l] ? "" : "muted"}">${counts[l]}</b><span class="badge ${l}">${l.toUpperCase()}</span></div>`).join("");

  const table = sorted.length
    ? `<h2>All findings</h2><table><thead><tr><th>Risk</th><th>Tool / location</th><th>Problem and fix</th><th>Rule</th></tr></thead><tbody>${sorted
        .map((f) => {
          const l = levelOf(f.ruleId, f.severity);
          const rule = opts.docsUrl ? `<a href="${e(opts.docsUrl(f.ruleId))}"><code>${e(f.ruleId)}</code></a>` : `<code>${e(f.ruleId)}</code>`;
          return `<tr><td><span class="badge ${l}">${l.toUpperCase()}</span></td><td class="where"><code>${e(where(f))}</code></td><td>${e(f.message)}${f.path ? `<div class="why"><code>${e(f.path)}</code></div>` : ""}${fixFor(f.ruleId) ? `<div class="why"><b>Fix:</b> ${e(fixFor(f.ruleId))}</div>` : ""}</td><td>${rule}<div class="why">${SEV_LABEL[f.severity]}</div></td></tr>`;
        })
        .join("")}</tbody></table>`
    : "";

  // One section per rule, worst first, with the reason the rule exists: the part a reader can act on.
  const byRule = new Map<string, Finding[]>();
  for (const f of sorted) byRule.set(f.ruleId, [...(byRule.get(f.ruleId) ?? []), f]);
  const rules = [...byRule]
    .map(([id, fs]) => {
      const m = ruleMeta(id);
      const l = levelOf(id, fs[0].severity);
      return `<details${rank(l) <= 1 ? " open" : ""}><summary><span class="badge ${l}">${l.toUpperCase()}</span> <code>${e(id)}</code> · ${fs.length} finding${fs.length === 1 ? "" : "s"}</summary><div>${
        m ? `<p>${e(m.description)}</p><p class="why"><b>Why it matters:</b> ${e(m.rationale)}</p>` : ""
      }${fixFor(id) ? `<p class="fix"><b>How to fix:</b> ${e(fixFor(id))}</p>` : ""}${
        m?.examples?.good ? `<p class="why"><b>Example of the fix:</b></p><pre><code>${e(m.examples.good)}</code></pre>` : ""
      }<ul>${fs.map((f) => `<li><code>${e(where(f))}</code>: ${e(f.message)}</li>`).join("")}</ul></div></details>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>mcpcheck ${e(kind)} report: ${e(target)}</title><style>${CSS}</style></head>
<body><main>
<h1>MCP security report</h1>
<div class="muted">mcpcheck ${e(kind)} · <code>${e(target)}</code>${server ? ` · server <b>${e(server)}</b>` : ""} · ${r.toolCount} ${noun} · ${e(when)}</div>
${verdict}
<div class="tiles">${tiles}</div>
<div class="muted">${r.errorCount} error${r.errorCount === 1 ? "" : "s"}, ${r.warningCount} warning${r.warningCount === 1 ? "" : "s"}, ${r.infoCount} info. Risk says how dangerous a problem is; error/warning says whether it fails the run under your config.</div>
${rules ? `<h2>By rule</h2>${rules}` : ""}
${table}
<footer>Generated by mcpcheck${opts.version ? ` ${e(opts.version)}` : ""} · https://github.com/yukthi213-debug/mcpcheck · Static analysis and safe probing can miss problems; a clean report is not proof a server is safe.</footer>
</main></body></html>`;
}
