# mcpcheck in CI

## GitHub Actions: complete workflow

Copy to `.github/workflows/mcp-security.yml`. It:

1. lints your server's tool definitions and **probes** its read-only tools,
2. scans committed MCP client configs (`.cursor/mcp.json`, `.vscode/mcp.json`, ...),
3. fails the PR on breaking tool changes against a committed snapshot,
4. uploads everything to **Security → Code scanning** as SARIF.

```yaml
name: MCP security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  mcpcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
          cache: npm
      - run: npm ci && npm run build

      - name: Lint + probe the server
        uses: yukthi213-debug/mcpcheck@v0.4.1
        with:
          command: node dist/server.js
          probe: true
          fail-level: high           # fail on high or critical risks only
          sarif-file: mcpcheck-server.sarif
          html-file: mcpcheck-report.html

      - name: Scan MCP client configs
        if: always()
        uses: yukthi213-debug/mcpcheck@v0.4.1
        with:
          mode: config
          sarif-file: mcpcheck-config.sarif

      - name: No breaking tool changes
        if: github.event_name == 'pull_request'
        run: |
          npx @yukthi_213/mcpcheck snapshot -o new-tools.json -- node dist/server.js
          npx @yukthi_213/mcpcheck diff mcp-tools.json new-tools.json --format markdown >> "$GITHUB_STEP_SUMMARY"
          npx @yukthi_213/mcpcheck diff mcp-tools.json new-tools.json --format github

      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: .

      - name: Keep the HTML security report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: mcpcheck-report
          path: mcpcheck-report.html
```

`fail-level` (critical, high, medium or low) fails the job only on findings at that risk level or worse, instead of on every error. `html-file` writes a self-contained report you can download from the run's Artifacts. Both need mcpcheck 0.4.0 or newer; if you set `version:` to an older npm release, leave them out.

Commit `mcp-tools.json` once (`npx @yukthi_213/mcpcheck snapshot -o mcp-tools.json -- node dist/server.js`) and update it in the PR whenever a change is intentional.

### Which mcpcheck version the Action runs

By default the Action builds and runs the mcpcheck source of the ref you pinned (`@v0.4.1` or a commit SHA), so the Action and the scanner can never drift apart. To run a release from npm instead, set `version: 0.4.0` (or `latest`).

## Remote / staging servers

```yaml
      - uses: yukthi213-debug/mcpcheck@v0.4.1
        env:
          MCP_TOKEN: ${{ secrets.STAGING_MCP_TOKEN }}
        with:
          target: https://staging.example.com/mcp
          headers: |
            Authorization: Bearer ${MCP_TOKEN}
          probe: true
```

`${MCP_TOKEN}` is expanded by mcpcheck from the environment, so the token never appears in logs.

## Other CI systems

Any CI that runs Node 22+ works:

```bash
npx @yukthi_213/mcpcheck --probe -f sarif -o mcpcheck.sarif --also markdown=mcpcheck.md -- node dist/server.js
npx @yukthi_213/mcpcheck config -f sarif -o mcpcheck-config.sarif
```

GitLab, Azure DevOps, SonarQube and DefectDojo all import SARIF. Exit codes: `0` ok, `1` problems found, `2` mcpcheck could not run.
