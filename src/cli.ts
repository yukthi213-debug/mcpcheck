#!/usr/bin/env node
import { isLevel, reachesLevel, type Level } from "./severity.js";
import { readFile, writeFile } from "node:fs/promises";
import { relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import type { ConfigRule } from "./config-rules/util.js";
import { discover } from "./config-scan/discover.js";
import { buildConfigSnapshot } from "./config-scan/parse.js";
import { scanConfig } from "./config-scan/scan.js";
import { diffSnapshots } from "./diff.js";
import { lint, loadConfig, loadPlugins } from "./lint.js";
import { probe } from "./probe/run.js";
import { FORMATS, formatDiff, formatLint, formatRuleList, type Format } from "./reporters/index.js";
import { toSarif } from "./reporters/sarif.js";
import { DEFAULT_SANDBOX_IMAGE } from "./sandbox.js";
import { loadSnapshot, openSession, resolveTarget, type Target } from "./snapshot.js";
import type { LintResult, Rule, SeveritySetting } from "./types.js";

const VERSION = "0.4.0";

const HELP = `mcpcheck ${VERSION}: lint, probe and secure MCP servers

Usage
  mcpcheck [lint] <target> [--probe]        Check a server's tool definitions (and, with --probe, its behaviour)
  mcpcheck probe <target>                   Call the server's read-only tools and test how they behave
  mcpcheck config [files...] [--global]     Scan MCP client configs (.cursor/mcp.json, .vscode/mcp.json, ...)
  mcpcheck snapshot -o tools.json <target>  Save a server's tools to a JSON file
  mcpcheck diff <before> <after>            Find breaking changes between two versions
  mcpcheck rules                            List every rule and check

Targets
  https://example.com/mcp                   Streamable HTTP server
  tools.json                                Snapshot or tools/list JSON file (lint only)
  -- node server.js                         Start a stdio server (everything after --, so put
                                            mcpcheck's own options before the --)

Options
  -c, --config <file>       Config file (default: mcpcheck.config.json or .mcpcheckrc.json)
  -f, --format <format>     pretty | json | markdown | github | sarif | html (default: pretty)
  -o, --output <file>       Write the report (or snapshot) to a file
  -e, --env <NAME[=value]>  Pass an environment variable to a stdio server (repeatable). By default the
                            server only gets PATH, HOME and similar, never your tokens or secrets.
  -H, --header <header>     HTTP header, e.g. -H "Authorization: Bearer \${MCP_TOKEN}" (repeatable;
                            \${VAR} is read from the environment)
  -r, --rule <id=severity>  Override a rule: off | info | warn | error (repeatable)
      --max-warnings <n>    Fail if there are more than n warnings
      --fail-level <level>  Fail only on findings at this risk level or worse:
                            critical | high | medium | low (replaces the error rule)
      --timeout <seconds>   Connection timeout (default 30)

  probe
      --allow <tool>        Also call this non-read-only tool (repeatable, * wildcards). Test servers only!
      --call-timeout <s>    Per-call timeout (default 15)
      --concurrency <n>     Tools probed in parallel (default 4)
      --max-calls <n>       Stop after n tool calls (default 5000)
      --budget <seconds>    Stop after this long in total (default 300)

  isolation (stdio servers)
      --sandbox docker      Run the server in a locked-down container: no network, read-only
                            filesystem, no capabilities, non-root, project mounted read-only at /work
      --sandbox-image <img> Image for --sandbox docker (default node:22-alpine; pin a digest in CI)
      --sandbox-network <n> Docker network for the sandbox (default none)
                            Without --sandbox, servers still get a minimal environment and their whole
                            process tree is killed when the scan ends.

  config
      --global              Also scan this computer's user-level configs (Claude Desktop, Cursor, VS Code)

  diff
      --fail-on <level>     breaking (default) | risky | none

  sarif
      --sarif-location <f>  File to attach server-level findings to (default: the target)

  output
      --also <fmt>=<file>   Also write another format from the same run (repeatable), e.g.
                            --also sarif=mcpcheck.sarif --also html=report.html

  -v, --version             Print the version
  -h, --help                Show this help

Exit codes: 0 = ok, 1 = problems found, 2 = could not run

Examples
  npx @yukthi_213/mcpcheck -- node dist/server.js
  npx @yukthi_213/mcpcheck probe -- node dist/server.js
  npx @yukthi_213/mcpcheck https://mcp.example.com/mcp -H "Authorization: Bearer \${TOKEN}" --probe
  npx @yukthi_213/mcpcheck config
  npx @yukthi_213/mcpcheck config --global
  npx @yukthi_213/mcpcheck -f sarif -o mcpcheck.sarif -- node dist/server.js
  npx @yukthi_213/mcpcheck diff main-tools.json mcp-tools.json --format markdown
`;

class UsageError extends Error {}

function merge(a: LintResult, b: LintResult): LintResult {
  return {
    findings: [...a.findings, ...b.findings],
    errorCount: a.errorCount + b.errorCount,
    warningCount: a.warningCount + b.warningCount,
    infoCount: a.infoCount + b.infoCount,
    toolCount: a.toolCount,
    server: a.server ?? b.server,
  };
}

async function main(argv: string[]): Promise<number> {
  const dashdash = argv.indexOf("--");
  const own = dashdash === -1 ? argv : argv.slice(0, dashdash);
  const stdioCommand = dashdash === -1 ? undefined : argv.slice(dashdash + 1);

  const { values, positionals } = parseArgs({
    args: own,
    allowPositionals: true,
    options: {
      config: { type: "string", short: "c" },
      format: { type: "string", short: "f", default: "pretty" },
      output: { type: "string", short: "o" },
      header: { type: "string", short: "H", multiple: true },
      rule: { type: "string", short: "r", multiple: true },
      "max-warnings": { type: "string" },
      "fail-level": { type: "string" },
      "fail-on": { type: "string", default: "breaking" },
      timeout: { type: "string", default: "30" },
      probe: { type: "boolean" },
      allow: { type: "string", multiple: true },
      "call-timeout": { type: "string", default: "15" },
      global: { type: "boolean" },
      "sarif-location": { type: "string" },
      also: { type: "string", multiple: true },
      env: { type: "string", short: "e", multiple: true },
      sandbox: { type: "string" },
      "sandbox-image": { type: "string" },
      "sandbox-network": { type: "string", default: "none" },
      concurrency: { type: "string", default: "4" },
      "max-calls": { type: "string", default: "5000" },
      budget: { type: "string", default: "300" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help) return await print(HELP), 0;
  if (values.version) return await print(VERSION), 0;

  const format = values.format as Format;
  if (!FORMATS.includes(format)) throw new UsageError(`--format must be one of ${FORMATS.join(", ")}`);
  const seconds = (v: string | undefined, name: string) => {
    const n = Number(v) * 1000;
    if (!Number.isFinite(n) || n <= 0) throw new UsageError(`--${name} must be a positive number of seconds`);
    return n;
  };
  const also = (values.also ?? []).map((a) => {
    const i = a.indexOf("=");
    const fmt = a.slice(0, i) as Format;
    if (i <= 0 || !FORMATS.includes(fmt) || !a.slice(i + 1)) throw new UsageError(`--also expects <format>=<file>, e.g. sarif=mcpcheck.sarif (got "${a}")`);
    return { fmt, file: a.slice(i + 1) };
  });
  /** Write the main report plus every --also output from one result. */
  const publish = async (render: (fmt: Format) => string) => {
    await emit(render(format), values.output);
    for (const a of also) await writeFile(a.file, `${render(a.fmt)}\n`);
  };
  const timeoutMs = seconds(values.timeout, "timeout");
  const callTimeoutMs = seconds(values["call-timeout"], "call-timeout");
  const maxWarnings = values["max-warnings"] !== undefined ? Number(values["max-warnings"]) : Infinity;
  const failLevel = values["fail-level"];
  if (failLevel !== undefined && !isLevel(failLevel)) throw new UsageError("--fail-level must be critical, high, medium or low");
  const exitFor = (r: LintResult) =>
    failLevel !== undefined ? (reachesLevel(r.findings, failLevel as Level) ? 1 : 0) : r.errorCount > 0 || r.warningCount > maxWarnings ? 1 : 0;

  const commands = ["lint", "diff", "snapshot", "rules", "probe", "config"];
  const command = commands.includes(positionals[0]) ? positionals.shift()! : "lint";

  if (command === "rules") return await print(formatRuleList()), 0;

  if (command === "diff") {
    if (positionals.length !== 2) throw new UsageError("diff needs two targets: mcpcheck diff <before> <after>");
    const [before, after] = await Promise.all(positionals.map((p) => loadSnapshot(resolveTarget(p, { headers: values.header }), { timeoutMs })));
    const result = diffSnapshots(before, after);
    if (format === "sarif" || format === "html") throw new UsageError(`diff does not support --format ${format}; use markdown, json or github`);
    await emit(formatDiff(result, format, `${positionals[0]} → ${positionals[1]}`), values.output);
    const failOn = values["fail-on"];
    if (!["breaking", "risky", "none"].includes(failOn!)) throw new UsageError("--fail-on must be breaking, risky or none");
    if (failOn === "none") return 0;
    return result.breaking > 0 || (failOn === "risky" && result.risky > 0) ? 1 : 0;
  }

  // Shared config: rule overrides apply to lint rules, probe checks and config rules alike.
  const config = await loadConfig(values.config);
  for (const r of values.rule ?? []) {
    const [id, sev] = r.split("=");
    if (!id || !sev) throw new UsageError(`--rule expects id=severity, got "${r}"`);
    config.rules = { ...config.rules, [id]: sev as SeveritySetting };
  }
  const plugins = await loadPlugins(config);
  const lintPlugins = plugins.filter((p) => (p as { target?: string }).target !== "config") as Rule<any>[];
  const configPlugins = plugins.filter((p) => (p as { target?: string }).target === "config") as unknown as ConfigRule<any>[];

  if (command === "config") {
    const files = positionals.length ? positionals.map((p) => resolve(p)) : discover(process.cwd(), Boolean(values.global));
    if (!files.length) {
      process.stderr.write("mcpcheck: no MCP config files found. Pass file paths, or use --global to scan this computer's configs.\n");
      return 0;
    }
    // Forward slashes everywhere: GitHub annotations only attach to files given as a/b/c.json, even on Windows.
    const display = (f: string) => {
      const rel = relative(process.cwd(), f);
      return (rel.startsWith("..") ? f : rel).replace(/\\/g, "/");
    };
    const loaded = await Promise.all(files.map(async (f) => ({ file: display(f), text: await readFile(f, "utf8") })));
    const result = scanConfig(buildConfigSnapshot(loaded), config, configPlugins);
    const label = loaded.map((l) => l.file).join(", ");
    await publish((f) => formatLint(result, f, label, { kind: "config", sarif: { defaultLocation: loaded[0].file } }));
    return exitFor(result);
  }

  const target: Target = resolveTarget(positionals[0], { headers: values.header, stdioCommand, env: values.env });
  if (values.sandbox !== undefined) {
    if (values.sandbox !== "docker") throw new UsageError('--sandbox supports "docker"');
    if (target.kind !== "stdio") throw new UsageError("--sandbox applies to servers started with -- <command>");
    target.sandbox = { kind: "docker", image: values["sandbox-image"] ?? DEFAULT_SANDBOX_IMAGE, network: values["sandbox-network"]!, mount: process.cwd(), memory: "512m", cpus: "1" };
  }
  const positiveInt = (v: string | undefined, name: string) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n <= 0) throw new UsageError(`--${name} must be a positive whole number`);
    return n;
  };
  const probeLimits = {
    concurrency: positiveInt(values.concurrency, "concurrency"),
    maxCalls: positiveInt(values["max-calls"], "max-calls"),
    budgetMs: seconds(values.budget, "budget"),
  };
  const label = target.kind === "stdio" ? `${target.command} ${target.args.join(" ")}`.trim() : target.kind === "http" ? target.url : target.path;
  const sarifOpts = { defaultLocation: values["sarif-location"] ?? (target.kind === "file" ? target.path : "mcpcheck.config.json") };

  if (command === "probe" || values.probe) {
    if (target.kind === "file") throw new UsageError("probe needs a live server (a URL or -- <command>), not a JSON file");
    const session = await openSession(target, { timeoutMs });
    try {
      const nonReadOnly = (values.allow ?? []).length ? session.snapshot.tools.filter((t) => t.annotations?.readOnlyHint !== true && (values.allow ?? []).some((g) => new RegExp(`^${g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`).test(t.name))) : [];
      if (nonReadOnly.length) process.stderr.write(`mcpcheck: WARNING: calling non-read-only tools: ${nonReadOnly.map((t) => t.name).join(", ")}. Only do this against a test environment.\n`);
      const tty = process.stderr.isTTY && format === "pretty";
      const probed = await probe(session.client, session.snapshot, {
        allow: values.allow,
        config,
        callTimeoutMs,
        ...probeLimits,
        http: target.kind === "http" ? { url: target.url, headers: target.headers ?? {} } : undefined,
        onCall: tty ? (tool, what) => process.stderr.write(`\r\x1b[2K  probing ${tool}: ${what}`) : undefined,
      });
      if (tty) process.stderr.write("\r\x1b[2K");
      if (command === "probe") {
        await publish((f) => formatLint(probed, f, label, { kind: "probe", sarif: sarifOpts }));
        if (format === "pretty") process.stderr.write(`${probed.calls.length} calls to ${probed.toolCount} tools; ${probed.skipped.length} skipped (not read-only).\n`);
        return exitFor(probed);
      }
      const linted = lint(session.snapshot, config, lintPlugins);
      const combined = merge(linted, probed);
      await publish((f) => (f === "sarif" ? toSarif([linted, probed], { ...sarifOpts, serverName: session.snapshot.server?.name }) : formatLint(combined, f, label, { kind: "lint", sarif: sarifOpts })));
      return exitFor(combined);
    } finally {
      await session.close();
    }
  }

  const snapshot = await loadSnapshot(target, { timeoutMs });
  if (command === "snapshot") {
    const json = `${JSON.stringify({ mcpcheck: 1, ...snapshot }, null, 2)}\n`;
    if (values.output) {
      await writeFile(values.output, json);
      process.stderr.write(`Saved ${snapshot.tools.length} tools to ${values.output}\n`);
    } else await print(json.trimEnd());
    return 0;
  }

  const result = lint(snapshot, config, lintPlugins);
  await publish((f) => formatLint(result, f, label, { kind: "lint", sarif: sarifOpts }));
  return exitFor(result);
}

/**
 * Write to stdout and wait until it is flushed. On macOS and Windows, writes to a pipe are asynchronous,
 * so exiting right after a large write (a SARIF report piped to another program) could truncate it.
 */
function print(s: string): Promise<void> {
  return new Promise((resolve) => process.stdout.write(`${s}\n`, () => resolve()));
}

async function emit(report: string, output?: string) {
  if (output) await writeFile(output, `${report}\n`);
  else await print(report);
}

/** Exit only after stdout and stderr have been flushed (pipes are asynchronous on macOS and Windows). */
async function flushAndExit(code: number): Promise<never> {
  await new Promise<void>((r) => process.stdout.write("", () => r()));
  await new Promise<void>((r) => process.stderr.write("", () => r()));
  process.exit(code);
}

main(process.argv.slice(2)).then(
  (code) => flushAndExit(code),
  (err: Error) => {
    process.stderr.write(`mcpcheck: ${err.message}\n`);
    if (err instanceof UsageError) process.stderr.write("Run mcpcheck --help for usage.\n");
    return flushAndExit(2);
  },
);
