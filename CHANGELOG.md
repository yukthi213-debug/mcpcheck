# Changelog

All notable changes are documented here. This project follows [Semantic Versioning](https://semver.org/).

## 0.3.3: published on npm

- Published to npm as `@yukthi_213/mcpcheck` (npm blocks the unscoped name `mcpcheck` as too similar to an existing package). Run it with `npx @yukthi_213/mcpcheck`, or install it with `npm install -g @yukthi_213/mcpcheck` and use the `mcpcheck` command.
- Release workflow: staged publishing for new packages and trusted publishing (OIDC, no stored token) for later versions.

## 0.3.2: GitHub Marketplace listing

- Action listed on GitHub Marketplace as "mcpcheck MCP Security Scanner" (usage is unchanged: `uses: yukthi213-debug/mcpcheck@v0.3.2`).
- Dependencies: actions/checkout and actions/setup-node v7, TypeScript 7.

## 0.3.1: cross-platform fixes and a self-tested Action

- GitHub Action builds mcpcheck from the pinned action ref by default (`version` input now opt-in for npm).
- Config reports use forward-slash paths on every platform, so GitHub annotations attach on Windows.
- Output is flushed before exit (no truncated reports through pipes on macOS/Windows).
- Requires Node.js 22+; CI tests Node 22 and 24 on Linux, macOS and Windows; ready for TypeScript 7.
- New "Action self-test" workflow runs the Action against the example configs and demo server.

## 0.3.0: hardening

### Security
- **Fixed: stdio servers inherited mcpcheck's entire environment**, so a malicious server could read CI tokens and cloud keys. They now get only the MCP SDK's minimal set (`PATH`, `HOME`, …); pass more with `--env NAME`. Regression-tested with a canary secret.
- Process-tree cleanup: a supervisor (Unix) or `taskkill /T` (Windows) kills the server and everything it spawned when the scan ends, including if mcpcheck crashes.
- `--sandbox docker`: no network, read-only filesystem, no capabilities, non-root, resource limits.

### Added
- Auth testing for HTTP servers (9 checks): no-credential and made-up-token acceptance, `WWW-Authenticate`, OAuth protected-resource metadata, Origin validation (DNS rebinding), credentialed CORS, tokens in URLs, plain http.
- Probe limits: `--concurrency` (parallel tools), `--max-calls`, `--budget`; `probe-incomplete` when a limit is hit.
- Detection-accuracy corpus (145 labelled cases, including a held-out set), `npm run accuracy`, `docs/accuracy.md`, CI gates on zero false positives and recall floors.
- Coverage thresholds in CI (statements 90%, branches 80%, functions 85%, lines 90%).
- Plugin API versioning (`apiVersion`, `PLUGIN_API_VERSION`).
- Docs: security model, plugin API, library API, performance.

### Changed
- `confusable-tool-names` is about 14× faster on large servers (SymSpell indexing) and reports one finding per tool listing its look-alikes.
- `no-prompt-injection`: mentioning a sensitive file is no longer flagged, only instructions to read or send one; new patterns for tool shadowing, fake platform authority, whole-conversation requests and image-based exfiltration. False-positive rate on the corpus fell from 10% to 0%.
- `no-secrets`: Hugging Face, Twilio and Azure storage keys.
- Default `--max-calls` is 5,000.

## 0.2.0: MCP security scanner

### Added
- **`mcpcheck probe`**: runtime testing. Generates valid and invalid inputs from each tool's schema, calls read-only tools on a live server and checks for crashes, missing validation, stack traces and internal paths in errors, secrets and indirect prompt injection in results, outputSchema violations, schemas looser than the code, slow calls and oversized results (12 checks). Safe by default: only `readOnlyHint: true` tools are called; others need `--allow`.
- **`mcpcheck config`**: scans MCP client configs (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Cline/Roo, Zed) for plaintext secrets, unpinned packages, `curl | sh`, plain-http servers, whole-disk/home access, shell wrappers, privileged Docker and blanket auto-approval (8 rules, with file and line numbers). `--global` scans this computer's user-level configs.
- **`--probe`** on lint: definitions and behaviour in one report.
- Permission-risk lint rules: `code-execution-tool`, `unrestricted-path-or-url-param`, `open-world-tool-annotated` (24 lint rules in total).
- **SARIF 2.1.0** output (`-f sarif`) with stable fingerprints and GitHub security-severity scores.
- `--also <format>=<file>`: write several report formats from one run.
- GitHub Action: `mode: config`, `probe`, `allow`, `sarif-file`; annotations attach to the exact file and line.
- Config plugins (`target: "config"`), `npm run new-rule -- --config <id>`.
- Browser playground (`npm run playground`), using the same rule engine as the CLI.
- Programmatic API: `openSession`, `probe`, `scanConfig`, `toSarif`, `validate`, `validInput`.

### Fixed
- End-to-end tests failed when the project folder path contained spaces (common on Windows).

## 0.1.0

First release.

- `mcpcheck lint` with 21 rules for correctness, compatibility, security, quality and performance
- `mcpcheck diff`: breaking-change detection between two snapshots
- `mcpcheck snapshot`: save a server's tools to JSON
- stdio, Streamable HTTP and JSON-file targets; `${ENV}` expansion in headers
- pretty, JSON, Markdown and GitHub-annotation output
- config file, per-rule options, ignored tools and plugin rules
- GitHub Action
