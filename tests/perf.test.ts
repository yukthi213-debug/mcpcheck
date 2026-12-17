/**
 * Performance regression tests. Thresholds are ~5x the measured time on a 2-core CI runner,
 * so they catch accidental O(n²) regressions without being flaky.
 */
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildConfigSnapshot } from "../src/config-scan/parse.js";
import { scanConfig } from "../src/config-scan/scan.js";
import { diffSnapshots } from "../src/diff.js";
import { lint } from "../src/lint.js";
import { probe } from "../src/probe/run.js";
import { openSession } from "../src/snapshot.js";
import { largeConfig, largeSnapshot } from "./fixtures/large.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const time = async <T>(fn: () => T | Promise<T>) => {
  const s = performance.now();
  const value = await fn();
  return { ms: performance.now() - s, value };
};

describe("performance", { timeout: 60_000 }, () => {
  it("lints 2,000 tools in under 2.5 s", async () => {
    const { ms, value } = await time(() => lint(largeSnapshot(2000)));
    expect(value.toolCount).toBe(2000);
    expect(ms).toBeLessThan(2500);
  });

  it("scales roughly linearly (2,000 tools take well under 16x as long as 500)", async () => {
    // Best of 3 per size: a single sample on a busy CI runner (with coverage on) is too noisy.
    const best = async (n: number) => {
      const snap = largeSnapshot(n);
      let min = Infinity;
      for (let i = 0; i < 3; i++) min = Math.min(min, (await time(() => lint(snap))).ms);
      return min;
    };
    lint(largeSnapshot(200)); // warm up
    const small = await best(500);
    const big = await best(2000);
    // Linear would be 4x and quadratic 16x; allow generous noise but still fail on quadratic growth.
    expect(big / Math.max(small, 1)).toBeLessThan(10);
  });

  it("diffs and config-scans large inputs quickly", async () => {
    const a = largeSnapshot(2000);
    const b = largeSnapshot(2000);
    b.tools.pop();
    expect((await time(() => diffSnapshots(a, b))).ms).toBeLessThan(1000);
    const cfg = largeConfig(1000);
    const { ms, value } = await time(() => scanConfig(buildConfigSnapshot([{ file: "mcp.json", text: cfg }])));
    expect(value.serverCount).toBe(1000);
    expect(ms).toBeLessThan(1500);
  });

  it("probes 100 tools in parallel within budget, with no false positives", async () => {
    const s = await openSession({ kind: "stdio", command: "node", args: ["tests/fixtures/large-server.mjs"], cwd: root, env: { TOOL_COUNT: "100", TOOL_MS: "10" } });
    try {
      const { ms, value } = await time(() => probe(s.client, s.snapshot, { concurrency: 8 }));
      expect(value.toolCount).toBe(100);
      expect(value.findings).toEqual([]);
      expect(ms).toBeLessThan(15_000);
    } finally {
      await s.close();
    }
  });
});
