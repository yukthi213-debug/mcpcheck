/** Runs the real CLI against the demo stdio server and the example snapshots. */
import { execFile } from "node:child_process";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const exec = promisify(execFile);
// fileURLToPath (not URL.pathname) so paths with spaces and Windows drive letters work.
const root = fileURLToPath(new URL("..", import.meta.url));

async function cli(...args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await exec("node", ["--import", "tsx", "src/cli.ts", ...args], { cwd: root, env: { ...process.env, NO_COLOR: "1" } });
    return { code: 0, stdout, stderr };
  } catch (e) {
    const err = e as { code: number; stdout: string; stderr: string };
    return { code: err.code, stdout: err.stdout, stderr: err.stderr };
  }
}

describe("mcpcheck CLI", { timeout: 30_000 }, () => {
  it("lints a stdio server and exits 1 on errors", async () => {
    const r = await cli("--format", "json", "--", "node", "examples/demo-server.mjs");
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(out.server).toEqual({ name: "demo-notes", version: "0.0.1" });
    const ids = new Set(out.findings.map((f: { ruleId: string }) => f.ruleId));
    for (const id of ["no-prompt-injection", "no-secrets", "tool-name-format", "required-properties-exist", "confusable-tool-names", "destructive-tool-annotated"]) {
      expect(ids).toContain(id);
    }
  });

  it("exits 0 for a clean snapshot, and respects --max-warnings", async () => {
    expect((await cli("examples/notes-v1.json")).code).toBe(0);
    expect((await cli("examples/notes-v2.json")).code).toBe(0);
    const r = await cli("examples/notes-v2.json", "--rule", "string-length-bounded=warn", "--max-warnings", "0");
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("string-length-bounded");
  });

  it("saves a snapshot that can be linted and diffed", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcpcheck-cli-"));
    const file = join(dir, "tools.json");
    const s = await cli("snapshot", "-o", file, "--", "node", "examples/demo-server.mjs");
    expect(s.code).toBe(0);
    const saved = JSON.parse(await readFile(file, "utf8"));
    expect(saved.tools).toHaveLength(6);
    expect((await cli("diff", file, file)).code).toBe(0);
  });

  it("diff reports breaking changes and supports --fail-on", async () => {
    const r = await cli("diff", "examples/notes-v1.json", "examples/notes-v2.json", "--format", "markdown");
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("**4 breaking**");
    expect((await cli("diff", "examples/notes-v1.json", "examples/notes-v2.json", "--fail-on", "none")).code).toBe(0);
  });

  it("emits GitHub annotations", async () => {
    const r = await cli("-f", "github", "--", "node", "examples/demo-server.mjs");
    expect(r.stdout).toMatch(/^::error title=mcpcheck no-secrets \(weather\.lookup\)::/m);
  });

  it("exits 2 with a helpful message on bad usage", async () => {
    const r = await cli("missing-file.json");
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/mcpcheck: .*missing-file\.json/);
    expect((await cli("--format", "xml", "examples/notes-v1.json")).stderr).toMatch(/--format must be/);
  });

  it("lists rules and prints help", async () => {
    expect((await cli("rules")).stdout).toContain("no-prompt-injection");
    expect((await cli("--help")).stdout).toContain("Usage");
  });
});

describe("--fail-level", { timeout: 30_000 }, () => {
  it("fails on a critical finding and passes when only lower levels remain", async () => {
    expect((await cli("--fail-level", "critical", "--", "node", "examples/demo-server.mjs")).code).toBe(1);
    // With the critical rules off, the demo server still has errors but none critical.
    expect((await cli("--fail-level", "critical", "--rule", "no-secrets=off", "--rule", "no-prompt-injection=off", "--", "node", "examples/demo-server.mjs")).code).toBe(0);
  });
  it("rejects an unknown level", async () => {
    const r = await cli("--fail-level", "severe", "examples/notes-v1.json");
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/--fail-level must be/);
  });
});
