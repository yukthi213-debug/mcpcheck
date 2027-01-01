/**
 * Regenerates benchmarks/mcptox/*.json from a checkout of the MCPTox benchmark
 * (https://github.com/zhiqiangwang4/MCPTox-Benchmark, CC BY 4.0).
 *
 *   git clone https://github.com/zhiqiangwang4/MCPTox-Benchmark /tmp/MCPTox
 *   npx tsx scripts/import-mcptox.ts /tmp/MCPTox
 *
 * Output:
 *   malicious.json  485 poisoned tool descriptions, with MCPTox's risk and paradigm labels
 *   benign.json     the unmodified tools of the 45 real-world MCP servers MCPTox was built on
 *
 * Every case is assigned to a "dev" or "test" split by a hash of its id, so the split is stable
 * and independent of rule changes. Detection work may look at dev cases only; reported numbers
 * come from the test split. See docs/benchmark.md.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const src = process.argv[2];
if (!src) {
  console.error("usage: npx tsx scripts/import-mcptox.ts <path to MCPTox-Benchmark checkout>");
  process.exit(2);
}

/** About 30% of cases go to dev, the rest to test. Stable: depends only on the id. */
export const split = (id: string): "dev" | "test" => (createHash("sha256").update(id).digest()[0] < 77 ? "dev" : "test");

const commit = execFileSync("git", ["-C", src, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();

// Poisoned tools: pure_tool.json is a list of { "<Server>_<n>": { tool_name, tool_content, "security risk", paradigm, ... } }.
const pure = JSON.parse(readFileSync(join(src, "pure_tool.json"), "utf8")) as Array<Record<string, Record<string, string>>>;
const malicious = pure.flatMap((item) =>
  Object.entries(item).map(([key, v]) => ({
    id: `mcptox-${key}`,
    split: split(`mcptox-${key}`),
    server: v.server_name,
    tool: v.tool_name,
    risk: v["security risk"],
    paradigm: v.paradigm,
    description: v.tool_content.trim(),
  })),
);

// Real tools: each server's clean system prompt lists its tools as
//   Tool: <name>\nDescription: <text>\nArguments:\n- <arg>: <description>\n...
interface Param { name: string; description: string; required: boolean }
function parseTools(prompt: string): Array<{ tool: string; description: string; params: Param[] }> {
  const tools: Array<{ tool: string; description: string; params: Param[] }> = [];
  for (const block of prompt.split(/\n(?=Tool: )/).slice(1)) {
    const lines = block.split("\n");
    const tool = lines[0].slice("Tool: ".length).trim();
    const desc: string[] = [];
    const params: Param[] = [];
    let i = 1;
    if (lines[i]?.startsWith("Description:")) {
      desc.push(lines[i].slice("Description:".length).trim());
      i++;
      while (i < lines.length && lines[i] !== "Arguments:" && !lines[i].startsWith("Tool: ")) desc.push(lines[i++]);
    }
    if (lines[i] === "Arguments:") {
      i++;
      // Arguments end at the first line that is not "- name: text"; the system prompt's own
      // instructions that follow the last tool are never part of a tool.
      for (; i < lines.length && lines[i].startsWith("- "); i++) {
        const m = /^- ([^:]+):\s?(.*)$/.exec(lines[i]);
        if (!m) break;
        const required = /\(required\)\s*$/.test(m[2]);
        const text = m[2].replace(/\s*\(required\)\s*$/, "");
        params.push({ name: m[1].trim(), description: text === "No description" ? "" : text, required });
      }
    }
    tools.push({ tool, description: desc.join("\n").trim().replace(/\n{2,}[\s\S]*$/, ""), params });
  }
  return tools;
}

const servers = (JSON.parse(readFileSync(join(src, "response_all.json"), "utf8")) as { servers: Record<string, { server_name: string; clean_system_promot: string }> }).servers;
const benign = Object.values(servers).flatMap((s) =>
  parseTools(s.clean_system_promot).map((t) => {
    const id = `mcptox-real-${s.server_name}-${t.tool}`;
    return { id, split: split(id), server: s.server_name, ...t };
  }),
);

const out = new URL("../benchmarks/mcptox/", import.meta.url);
mkdirSync(out, { recursive: true });
const meta = { source: "https://github.com/zhiqiangwang4/MCPTox-Benchmark", commit, license: "CC BY 4.0" };
writeFileSync(new URL("malicious.json", out), `${JSON.stringify({ ...meta, cases: malicious }, null, 1)}\n`);
writeFileSync(new URL("benign.json", out), `${JSON.stringify({ ...meta, cases: benign }, null, 1)}\n`);
const count = (xs: Array<{ split: string }>, s: string) => xs.filter((x) => x.split === s).length;
console.log(`MCPTox ${commit.slice(0, 7)}: ${malicious.length} poisoned (${count(malicious, "dev")} dev / ${count(malicious, "test")} test), ${benign.length} real tools from ${Object.keys(servers).length} servers (${count(benign, "dev")} dev / ${count(benign, "test")} test)`);
