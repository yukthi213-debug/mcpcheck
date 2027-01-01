# Independent testing on real MCP servers

mcpcheck was run against **20 real, published MCP servers that were never used to develop or tune its rules**: none is among the 45 servers in the MCPTox benchmark, the project's own examples or test corpus. 17 started and were scanned (369 tools); 3 (Stripe, Neon, Twilio) need a real account or network access to start and were skipped.

## How it was run

- Exact versions from npm, installed with `--ignore-scripts` (no install scripts ran).
- Each server ran with **networking disabled** (`unshare -rn`), dummy credentials only, and mcpcheck's default isolation (no inherited environment, process tree killed afterwards).
- `mcpcheck` lint only: `tools/list` is read, no tool is called.
- Every finding rated **high or critical** was checked by hand against the tool's definition.
- Reproduce: see the script at the end of this page.

Servers: @playwright/mcp 0.0.88, @upstash/context7-mcp 4.9.22, @notionhq/notion-mcp-server 2.7.0, @supabase/mcp-server-supabase 0.23.0, firecrawl-mcp 3.47.0, exa-mcp-server 3.7.0, @heroku/mcp-server 1.3.0, mcp-server-kubernetes 4.2.5, @hubspot/mcp-server 0.4.0, @pinecone-database/mcp 0.4.0, @browserbasehq/mcp 3.0.0, @shopify/dev-mcp 1.19.8, @elastic/mcp-server-elasticsearch 0.3.1, @modelcontextprotocol/server-pdf 2.2.0, @cloudflare/mcp-server-cloudflare 0.2.0, @netlify/mcp 1.23.0, @translated/lara-mcp 2.2.3.

## Results (v0.4.0, before any change)

| Risk | Findings | Reviewed by hand |
|---|---|---|
| Critical | 1 | **False alarm.** `no-prompt-injection` on Shopify's `learn_shopify_api`: the pattern joined two unrelated clauses across a semicolon ("…before deploy; run an existing query…"). |
| High | 6 | **4 correct, 2 debatable.** Correct: Cloudflare `d1_query` (arbitrary SQL, no annotations), Cloudflare `workflow_execute`, Firecrawl `firecrawl_interact` (runs Bash/Python/Node code but `destructiveHint: false`), Netlify agent runner (changes sites on a machine with the project's secrets, `destructiveHint: false`). Debatable: Heroku `pg_query` and Supabase `query_logs` are marked read-only and run SQL, but the servers enforce read-only (rolled-back transaction / read-only log store). The warning is defensible (clients can't verify that), but these are the two most likely to be seen as noise. |
| Medium | 18 | **All correct.** 18 Cloudflare delete tools (`worker_delete`, `r2_delete_bucket`, `secret_delete`, …) have no `destructiveHint`, so clients may not ask before deleting. |
| Low | 517 | Quality hints, mostly missing parameter descriptions (406, 300 of them in Firecrawl). Not reviewed one by one. |

No secrets or hidden characters were reported, and none were expected in official vendor servers.

**Headline: 0 of 17 legitimate servers would have been blocked by `--fail-level critical` after the fix; before it, 1 was (a false alarm).** Of the 25 high/medium findings, 23 were real problems and 2 were debatable.

## What changed (0.4.1)

The false alarm was fixed: the "forces a hidden extra tool call first" pattern no longer crosses `;` or line breaks, and ignores pronouns after "run/call" ("before deciding how to run it"). Both phrases are now regression tests. The fix was checked on the benchmark's dev split (unchanged: 95.8% recall, 0 false alarms) and the test split was measured once afterwards (unchanged: 91.2%, 0/260).

After the fix, the same 17 servers: **0 critical, 6 high, 18 medium, 517 low.**

## Limits

- These are legitimate servers, so this measures **false alarms** on real-world definitions. Detection of real attacks is measured separately on MCPTox ([benchmark.md](benchmark.md)).
- Lint only: runtime behaviour (`probe`) wasn't tested because the servers need real accounts and network access.
- Each finding was judged by a single reviewer; the debatable cases are listed so you can judge them yourself.

## Reproduce

```bash
mkdir -p /tmp/indep && cd /tmp/indep
npm install --ignore-scripts @cloudflare/mcp-server-cloudflare@0.2.0   # etc., one folder per server
CLOUDFLARE_API_TOKEN=dummy unshare -rn npx @yukthi_213/mcpcheck -f json --env CLOUDFLARE_API_TOKEN -- node_modules/.bin/mcp-server-cloudflare run dummy-account
```
