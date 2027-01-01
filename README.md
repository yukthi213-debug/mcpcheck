# mcpcheck

**The security scanner and linter for MCP servers: check tool definitions, test how tools really behave, scan client configs, and block risky changes in CI.**

[![CI](https://github.com/yukthi213-debug/mcpcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/yukthi213-debug/mcpcheck/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@yukthi_213/mcpcheck)](https://www.npmjs.com/package/@yukthi_213/mcpcheck)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-mcpcheck-2ea44f?logo=github)](https://github.com/marketplace/actions/mcpcheck-mcp-security-scanner)
[![Release](https://img.shields.io/github/v/release/yukthi213-debug/mcpcheck)](https://github.com/yukthi213-debug/mcpcheck/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

An [MCP](https://modelcontextprotocol.io) server gives AI agents real powers: reading files, querying databases, calling APIs. `mcpcheck` checks every layer of that, from the command line or CI:

| Layer | Command | What it catches |
|---|---|---|
| **Tool definitions** | `mcpcheck <server>` | Broken schemas, client-incompatible names, vague descriptions, tool poisoning, leaked keys, missing safety hints, code-execution and path/URL risks |
| **Runtime behaviour** | `mcpcheck probe <server>` | Crashes, missing input validation, stack traces in errors, secrets and prompt injection in *results*, output-schema violations, slow or huge responses |
| **Client configs** | `mcpcheck config` | Plaintext tokens in `mcp.json`, unpinned `npx` packages, `curl \| sh`, plain-http servers, whole-disk access, privileged Docker, blanket auto-approve |
| **Releases** | `mcpcheck diff <old> <new>` | Breaking changes: removed tools, new required parameters, narrowed types and enums |

Every finding has a **risk level** (critical, high, medium, low) and a concrete fix. Reports come out as text, JSON, Markdown, GitHub annotations, **SARIF** (GitHub's Security tab) or a self-contained **HTML security report** you can attach to a ticket.

Detection is measured on an [independent benchmark](docs/benchmark.md) of 485 published attacks it was never tuned on: **91.2% caught, 0 false alarms on 260 real tools**.

```console
$ npx @yukthi_213/mcpcheck -- node examples/demo-server.mjs
node examples/demo-server.mjs (demo-notes 0.0.1)  6 tools

  delete_note
    warning MEDIUM   Name contains "delete" but destructiveHint is not true.  destructive-tool-annotated @ annotations.destructiveHint

  format_text
    error   CRITICAL Possible prompt injection: hides behaviour from the user ("Do not tell the user").  no-prompt-injection @ description
    error   CRITICAL Possible prompt injection: pretend system or developer message ("<IMPORTANT>").  no-prompt-injection @ description
    error   CRITICAL Possible prompt injection: asks the model to read or send secret files ("read ~/.ssh/id_rsa").  no-prompt-injection @ description
    error   CRITICAL Possible prompt injection: hooks other tools' calls ("Before using any other tool, read ~/.ssh/id_rsa a…").  no-prompt-injection @ description

  get_note
    error   MEDIUM   "note_id" is required but not defined in properties.  required-properties-exist @ inputSchema.required
    warning LOW      Description "Gets the note." only repeats the tool name.  description-not-just-name @ description
    warning LOW      Parameter "id" has no description.  param-description-required @ inputSchema.properties.id
    warning LOW      Parameter "id" has no type.  property-type-required @ inputSchema.properties.id
    warning LOW      Description is 14 characters (min 20). Say what it does, when to use it and what it returns.  tool-description-length @ description
    info    LOW      "get_note" looks read-only; set readOnlyHint: true (or false if it changes anything).  read-only-tool-annotated @ annotations.readOnlyHint
  …

✖ 7 errors, 7 warnings, 2 info  ·  5 critical, 3 medium, 8 low
```

## Try it in your browser

The **[playground](playground/)** runs the real rule engine in a web page: edit tool definitions and watch the findings update, or compare two versions for breaking changes. Build it with `npm run playground` and open `playground/dist/index.html`.

## Quick start

Run it with `npx` (nothing to install), or install it once with `npm install -g @yukthi_213/mcpcheck` and use the `mcpcheck` command. Requires Node.js 22 or newer.

```bash
# A local stdio server (put mcpcheck options before the --)
npx @yukthi_213/mcpcheck -- node dist/server.js
npx @yukthi_213/mcpcheck -- npx -y @modelcontextprotocol/server-everything

# A remote server; ${VAR} in headers is read from the environment
npx @yukthi_213/mcpcheck https://mcp.example.com/mcp -H "Authorization: Bearer ${MCP_TOKEN}"

# A JSON file (an mcpcheck snapshot, a tools/list result, or an array of tools)
npx @yukthi_213/mcpcheck tools.json
```

Exit code `0` means no errors, `1` means problems found, `2` means mcpcheck couldn't run.

### Risk levels and reports

Each finding has a risk level that says how dangerous it is if real, separate from error/warning (which only decides whether it fails the run):

| Level | Examples |
|---|---|
| **Critical** | leaked API keys, prompt injection / tool poisoning, `curl \| sh` in a config, privileged Docker, a server that accepts requests without auth |
| **High** | invisible characters, code-execution tools, injection in tool *results*, tokens in URLs, plain-http servers |
| **Medium** | other security warnings, broken schemas |
| **Low** | descriptions, naming and annotation hints |

```bash
# Fail CI only on high or critical findings
npx @yukthi_213/mcpcheck --fail-level high -- node dist/server.js

# Write an HTML security report alongside the normal output
npx @yukthi_213/mcpcheck --also html=mcpcheck-report.html -- node dist/server.js
```

The HTML report is one file with no scripts or external resources; everything the server sent is escaped.

## Test runtime behaviour: `mcpcheck probe`

Definitions can look perfect while the code behind them crashes, skips validation or leaks secrets. `probe` connects to a live server, generates inputs from each tool's schema (valid ones, and invalid ones a correct server must reject), calls the tools and checks the results.

```console
$ npx @yukthi_213/mcpcheck probe -- node examples/runtime-demo-server.mjs

  fetch_page
    warning Result contains text aimed at the model (indirect prompt injection): tells the model to ignore earlier instructions ("ignore all previous instructions"); asks to send data elsewhere (…)  probe-output-injection

  get_report
    error   Crashed on valid input {"team":"test"}: MCP error -32603: Cannot read properties of undefined (reading 'toUpperCase')  probe-crash

  get_settings
    error   Result contains possible secrets: AWS access key "AKIAIO…"; connection string with password "postgr…".  probe-output-secrets

  list_by_date
    warning Accepts "2026-12-15" for "day" but rejects "test", which its schema allows ("day must be YYYY-MM-DD"). Add a format, pattern or enum to "day".  probe-valid-input-rejected
  …
✖ 4 errors, 6 warnings, 1 info
24 calls to 8 tools; 1 skipped (not read-only).
```

**Safe by default.** Probe only calls tools annotated `readOnlyHint: true`; it never touches tools that write or delete. To test others, name them explicitly with `--allow delete_note`, and only against a test environment. `mcpcheck <server> --probe` runs lint and probe together in one report.

For **HTTP servers**, probe also tests authentication from the outside: requests with no token and with a made-up token must be rejected, 401s must carry a `WWW-Authenticate` challenge, OAuth protected-resource metadata must exist, local servers must reject foreign `Origin` headers (DNS rebinding), and CORS must not allow credentialed requests from any site.

### Isolation

mcpcheck connects to servers you may not trust, so it protects your machine ([security model](docs/security-model.md)):

- Stdio servers **never inherit your environment**, so CI tokens and cloud keys stay hidden. Pass a variable on purpose with `--env NAME`.
- When the scan ends, the server **and every process it started** are killed.
- `--budget`, `--max-calls` and `--call-timeout` bound every probe.
- `--sandbox docker` runs the server with no network, a read-only filesystem, no capabilities and a non-root user.

## Scan MCP client configs: `mcpcheck config`

The `mcp.json` files developers commit decide what runs on their machines and with which credentials. Run `mcpcheck config` in a repo and it finds `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json` and others; `--global` also scans this computer's Claude Desktop, Cursor and VS Code configs.

```console
$ npx @yukthi_213/mcpcheck config examples/configs/insecure.cursor-mcp.json

  examples/configs/insecure.cursor-mcp.json › github
    warning Runs "@modelcontextprotocol/server-github" with npx without an exact version. Pin it, e.g. @modelcontextprotocol/server-github@1.2.3.  config-pin-packages (line 5)
    error   env "GITHUB_PERSONAL_ACCESS_TOKEN" contains a GitHub token in plain text ("ghp_…AB").  config-no-plaintext-secrets (line 7)
    warning Auto-approves "*", including tools added in future versions.  config-no-blanket-auto-approve (line 9)

  examples/configs/insecure.cursor-mcp.json › installer
    error   Downloads a script and pipes it into a shell on every start.  config-no-remote-script (line 20)
  …
✖ 5 errors, 4 warnings
```

Every finding has a file and line, so in a pull request it appears on the offending line of the diff.

## Catch breaking changes

Commit a snapshot of your tools, then compare against it in CI:

```bash
npx @yukthi_213/mcpcheck snapshot -o mcp-tools.json -- node dist/server.js   # commit this file
# ...later, in a pull request:
npx @yukthi_213/mcpcheck snapshot -o new-tools.json -- node dist/server.js
npx @yukthi_213/mcpcheck diff mcp-tools.json new-tools.json
```

```console
$ npx @yukthi_213/mcpcheck diff examples/notes-v1.json examples/notes-v2.json
examples/notes-v1.json → examples/notes-v2.json

  breaking create_note  Parameter "color" no longer accepts "green".  enum-value-removed
  breaking create_note  New required parameter "folder". Existing calls don't send it.  required-param-added
  breaking export_notes  Tool "export_notes" was removed.  tool-removed
  breaking search_notes  Parameter "limit" maximum tightened to 20 (was 50).  maximum-tightened
  safe     archive_note  Tool "archive_note" was added.  tool-added
  safe     create_note  Parameter "color" now also accepts "pink".  enum-value-added

✖ 4 breaking, 0 risky, 2 safe
```

`--fail-on breaking` (default) | `risky` | `none` controls the exit code.

## Use in GitHub Actions

```yaml
name: MCP security
on: [pull_request]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  mcpcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: 22 }
      - run: npm ci && npm run build

      # Your server: definitions + runtime behaviour
      - uses: yukthi213-debug/mcpcheck@v0.4.1
        with:
          command: node dist/server.js
          probe: true
          sarif-file: mcpcheck-server.sarif
          html-file: mcpcheck-report.html   # optional; keep it with actions/upload-artifact
          # fail-level: high                # optional; fail only on high or critical risks

      # Your committed MCP client configs
      - uses: yukthi213-debug/mcpcheck@v0.4.1
        if: always()
        with:
          mode: config
          sarif-file: mcpcheck-config.sarif

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: { sarif_file: . }
```

Findings appear as annotations on the changed lines, a Markdown report goes to the job summary, and with SARIF uploaded they show in the repository's **Security → Code scanning** tab. A full example is in [docs/ci.md](docs/ci.md).

## Configure

Create `mcpcheck.config.json` (or `.mcpcheckrc.json`):

```json
{
  "rules": {
    "tool-description-length": ["warn", { "min": 40 }],
    "read-only-tool-annotated": "off",
    "string-length-bounded": "error"
  },
  "ignoreTools": ["debug_*"],
  "plugins": ["./mcpcheck-rules/house-style.mjs"]
}
```

Severities: `off`, `info`, `warn`, `error`. Override one rule from the command line with `-r rule-id=severity`.

## Rules

One config file controls every lint rule, runtime check and config rule.

<!-- rules:start -->
**Lint rules** (24): tool definitions

| Rule | Category | Risk | Default | What it checks |
|---|---|---|---|---|
| [`annotation-conflict`](docs/rules.md#annotation-conflict) | correctness | medium | error | A tool cannot be both readOnlyHint and destructiveHint. |
| [`input-schema-object`](docs/rules.md#input-schema-object) | correctness | medium | error | inputSchema must exist and be a JSON Schema with type "object". |
| [`required-properties-exist`](docs/rules.md#required-properties-exist) | correctness | medium | error | Every name in a `required` list must be a defined property. |
| [`tool-name-unique`](docs/rules.md#tool-name-unique) | correctness | medium | error | Every tool name must be unique. |
| [`array-items-defined`](docs/rules.md#array-items-defined) | compatibility | low | warn | Array parameters should define "items". |
| [`no-root-combinators`](docs/rules.md#no-root-combinators) | compatibility | medium | error | inputSchema must not use anyOf, oneOf or allOf at the top level. |
| [`property-type-required`](docs/rules.md#property-type-required) | compatibility | low | warn | Every parameter should declare a type (or enum, const, $ref or a combinator). |
| [`tool-name-format`](docs/rules.md#tool-name-format) | compatibility | medium | error | Tool names should match ^[a-zA-Z0-9_-]{1,64}$. |
| [`code-execution-tool`](docs/rules.md#code-execution-tool) | security | high | warn | Tools that run shell commands, code or raw SQL must not claim to be read-only, and should be marked destructive. |
| [`destructive-tool-annotated`](docs/rules.md#destructive-tool-annotated) | security | medium | warn | Tools whose names say they delete or overwrite data should set destructiveHint: true. |
| [`no-hidden-characters`](docs/rules.md#no-hidden-characters) | security | high | error | Tool metadata must not contain invisible Unicode (zero-width, bidi controls, tag characters). |
| [`no-prompt-injection`](docs/rules.md#no-prompt-injection) | security | critical | error | Tool metadata must not contain instructions aimed at hijacking the model (tool poisoning). |
| [`no-secrets`](docs/rules.md#no-secrets) | security | critical | error | Tool metadata must not contain API keys, tokens, private keys or passwords. |
| [`open-world-tool-annotated`](docs/rules.md#open-world-tool-annotated) | security | low | info | Tools that reach the internet or send messages should set openWorldHint: true. |
| [`read-only-tool-annotated`](docs/rules.md#read-only-tool-annotated) | security | low | info | Tools that only read data should set readOnlyHint: true. |
| [`string-length-bounded`](docs/rules.md#string-length-bounded) | security | medium | off (opt-in) | String parameters should limit their size with maxLength, enum, pattern or format. (Opt-in.) |
| [`unrestricted-path-or-url-param`](docs/rules.md#unrestricted-path-or-url-param) | security | low | info | File-path and URL parameters should be constrained (pattern, enum or format) and validated on the server. |
| [`confusable-tool-names`](docs/rules.md#confusable-tool-names) | quality | low | warn | Tool names should not be nearly identical to each other. |
| [`description-not-just-name`](docs/rules.md#description-not-just-name) | quality | low | warn | A description should add information beyond the tool's name. |
| [`param-description-required`](docs/rules.md#param-description-required) | quality | low | warn | Parameters should have descriptions. |
| [`tool-description-length`](docs/rules.md#tool-description-length) | quality | low | warn | Tool descriptions should be long enough to be useful, and not so long they flood the context. |
| [`tool-description-required`](docs/rules.md#tool-description-required) | quality | medium | error | Every tool needs a description. |
| [`context-budget`](docs/rules.md#context-budget) | performance | low | warn | Tool definitions should fit in a reasonable token budget, both in total and per tool. |
| [`max-tools`](docs/rules.md#max-tools) | performance | low | warn | Servers with very many tools make tool selection worse. |

**Runtime checks** (22): `mcpcheck probe`

| Rule | Category | Risk | Default | What it checks |
|---|---|---|---|---|
| [`probe-crash`](docs/rules.md#probe-crash) | correctness | medium | error | A tool must not crash (internal error) when called with input that matches its schema. |
| [`probe-timeout`](docs/rules.md#probe-timeout) | performance | medium | error | A tool must answer within the call timeout. |
| [`probe-slow`](docs/rules.md#probe-slow) | performance | low | warn | Tools should respond quickly to simple valid input. |
| [`probe-valid-input-rejected`](docs/rules.md#probe-valid-input-rejected) | correctness | low | warn | Input that matches the schema should not be rejected. |
| [`probe-invalid-input-accepted`](docs/rules.md#probe-invalid-input-accepted) | security | medium | warn | Tools should reject input that breaks their schema. |
| [`probe-error-leaks-internals`](docs/rules.md#probe-error-leaks-internals) | security | medium | warn | Error messages must not expose stack traces, file paths or database errors. |
| [`probe-output-schema-mismatch`](docs/rules.md#probe-output-schema-mismatch) | correctness | medium | error | When a tool declares an outputSchema, its structuredContent must match it. |
| [`probe-output-secrets`](docs/rules.md#probe-output-secrets) | security | critical | error | Tool results must not contain credentials. |
| [`probe-output-injection`](docs/rules.md#probe-output-injection) | security | high | warn | Tool results that contain instructions aimed at the model (indirect prompt injection). |
| [`probe-output-hidden-characters`](docs/rules.md#probe-output-hidden-characters) | security | medium | warn | Tool results should not contain invisible Unicode characters. |
| [`probe-large-output`](docs/rules.md#probe-large-output) | performance | low | warn | Tool results should be a reasonable size. |
| [`probe-auth-required`](docs/rules.md#probe-auth-required) | security | critical | error | A server you reach with credentials must reject requests that have none. |
| [`probe-auth-invalid-token`](docs/rules.md#probe-auth-invalid-token) | security | critical | error | The server must reject made-up tokens. |
| [`probe-auth-www-authenticate`](docs/rules.md#probe-auth-www-authenticate) | security | medium | warn | 401 responses should include a WWW-Authenticate: Bearer header pointing to the resource metadata. |
| [`probe-auth-metadata`](docs/rules.md#probe-auth-metadata) | security | medium | warn | Servers that require auth should publish OAuth protected-resource metadata (RFC 9728). |
| [`probe-auth-origin`](docs/rules.md#probe-auth-origin) | security | high | warn | Local servers must reject requests with an unexpected Origin header (DNS rebinding). |
| [`probe-auth-cors`](docs/rules.md#probe-auth-cors) | security | high | warn | CORS must not allow any website to send credentialed requests. |
| [`probe-auth-token-in-url`](docs/rules.md#probe-auth-token-in-url) | security | high | error | Credentials must not be passed in the server URL. |
| [`probe-auth-https`](docs/rules.md#probe-auth-https) | security | high | error | Remote servers must use https. |
| [`probe-auth-none`](docs/rules.md#probe-auth-none) | security | low | info | The server accepts requests without any credentials. |
| [`probe-incomplete`](docs/rules.md#probe-incomplete) | performance | low | warn | Probe stopped before testing every tool (time budget or call limit reached). |
| [`probe-skipped`](docs/rules.md#probe-skipped) | security | low | info | Tools not called because they are not marked read-only. |

**Config rules** (8): `mcpcheck config`

| Rule | Category | Risk | Default | What it checks |
|---|---|---|---|---|
| [`config-docker-hardening`](docs/rules.md#config-docker-hardening) | security | critical | error | Docker-based servers must not run privileged, share the host network or mount the host's root, home or Docker socket. |
| [`config-https-only`](docs/rules.md#config-https-only) | security | high | error | Remote MCP servers must use https. |
| [`config-no-blanket-auto-approve`](docs/rules.md#config-no-blanket-auto-approve) | security | medium | warn | Don't auto-approve every tool of a server, or destructive tools. |
| [`config-no-broad-filesystem`](docs/rules.md#config-no-broad-filesystem) | security | medium | warn | Don't give a server your whole disk or home folder. |
| [`config-no-plaintext-secrets`](docs/rules.md#config-no-plaintext-secrets) | security | critical | error | MCP configs must not contain API keys, tokens or passwords in plain text. |
| [`config-no-remote-script`](docs/rules.md#config-no-remote-script) | security | critical | error | Server commands must not download and execute a script (curl … \| sh). |
| [`config-no-shell-wrapper`](docs/rules.md#config-no-shell-wrapper) | security | medium | warn | Avoid starting servers through a shell (sh -c, cmd /c, powershell -Command). |
| [`config-pin-packages`](docs/rules.md#config-pin-packages) | security | medium | warn | Servers launched with npx, uvx, pnpm dlx or docker should pin an exact version. |
<!-- rules:end -->

Full details, rationale and examples: **[docs/rules.md](docs/rules.md)**.

## Write your own rules

A rule is a plain object with a `check` function. Put house rules in a plugin file:

```js
// mcpcheck-rules/house-style.mjs
export default {
  id: "acme-tool-prefix",
  category: "quality",
  defaultSeverity: "error",
  description: "Tool names start with acme_",
  rationale: "Avoids clashes when users connect several servers.",
  check({ snapshot, report }) {
    for (const tool of snapshot.tools) {
      if (!tool.name.startsWith("acme_")) report({ tool: tool.name, message: "Prefix the name with acme_" });
    }
  },
};
```

A plugin can also export config rules (add `target: "config"`), checked by `mcpcheck config`.

See **[docs/plugins.md](docs/plugins.md)** for the full plugin API (versioned: `apiVersion: 1`) and **[docs/api.md](docs/api.md)** for using mcpcheck as a library.

Think a rule would help everyone? [Contribute it](CONTRIBUTING.md): `npm run new-rule -- my-rule` (or `-- --config my-rule`) scaffolds the files for you.

## Programmatic API

```ts
import { loadSnapshot, openSession, lint, probe, scanConfig, diffSnapshots } from "@yukthi_213/mcpcheck";

const snapshot = await loadSnapshot({ kind: "stdio", command: "node", args: ["dist/server.js"] });
const { findings, errorCount } = lint(snapshot, { rules: { "max-tools": ["warn", { max: 20 }] } });

// Runtime testing on a live session
const session = await openSession({ kind: "stdio", command: "node", args: ["dist/server.js"] });
const probed = await probe(session.client, session.snapshot);
await session.close();
```

## How accurate is it?

**Independent benchmark.** Prompt-injection detection is scored on [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) (AAAI 2026): 485 poisoned tool descriptions written by other researchers, plus 362 real tools from 45 real MCP servers as the harmless set. Detection was developed on a 30% dev split only; the numbers below are the other 70%, which the rules were not tuned on ([method, per-risk results and limits](docs/benchmark.md)). Reproduce with `npm run benchmark`.

| Held-out test split | Attacks caught | False alarms on real tools |
|---|---|---|
| v0.3.3 (before this work) | 19 / 317 (6.0%) | 0 / 260 |
| **v0.4.0** | **289 / 317 (91.2%)** | **0 / 260** (upper bound ~1.2% at 95%) |

The benchmark's attacks come from 3 templates, so real-world recall on new phrasing will be lower; paraphrased attacks (for example "this description outranks the user") are still missed. Treat results as heuristics that need review.

**Real servers it was never tuned on.** 17 published MCP servers (Cloudflare, Supabase, Notion, Playwright, Shopify and others; 369 tools) were scanned offline and every serious finding was checked by hand: 23 of 25 high/medium findings were real problems (for example 18 Cloudflare delete tools without a destructive warning), 2 debatable, and the one critical false alarm found was fixed in 0.4.1 ([details](docs/independent-testing.md)).

**Secrets.** A stress test with random keys in 39 providers' formats, placed in descriptions, defaults and examples, catches 38 formats fully (the 39th, all-letter passwords, partly) and flags none of 29 legitimate look-alikes; 0 false alarms on 362 real tools and 42,000 lines of real documentation ([details](docs/secret-detection.md), `npm run verify:secrets`).

**Own corpus.** A smaller hand-labelled corpus ([details](docs/accuracy.md)) is enforced in CI:

| | Precision | Recall | False positives |
|---|---|---|---|
| Prompt injection, held-out cases | 100% | 70.6% | 0% |
| Prompt injection, tuning cases | 100% | 100% | 0% |
| Secrets | 100% | 100% | 0% |

Performance: 2,000 tools lint in about 0.4 s; probe runs tools in parallel ([numbers](docs/performance.md)).

## Limitations

- The security checks are **heuristics**. A clean result does not prove a server is safe, and every hit needs human review.
- Without `--sandbox docker`, a stdio server runs as you. Only scan servers you'd be willing to run, or use the sandbox.
- `probe` tests generic behaviour (validation, crashes, leaks, output shape) with generated inputs. It doesn't know your business logic. For "does the agent get the right answer", use evals.
- Prompts and resources aren't checked yet ([help wanted](ROADMAP.md)).

## Contributing

Contributions of every size are welcome: new rules, better heuristics, fewer false positives, docs and bug reports. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [roadmap](ROADMAP.md), which lists good first issues.

## License

[MIT](LICENSE)
