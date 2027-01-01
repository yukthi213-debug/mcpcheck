import { describe, expect, it } from "vitest";
import { run, snapshot, tool } from "../helpers.js";

const withDesc = (description: string) => snapshot(tool({ description }));

describe("no-secrets", () => {
  it("passes normal text", () => expect(run("no-secrets", withDesc("Reads the key from the API_KEY environment variable."))).toEqual([]));
  it.each([
    ["AWS", "key AKIAABCDEFGHIJKLMNOP here"],
    ["GitHub", `token ghp_${"a".repeat(36)}`],
    ["OpenAI-style", `use sk-proj-${"aB3d".repeat(8)}`],
    ["Stripe", `sk_live_${"a".repeat(24)}`],
    ["connection string", "postgres://admin:hunter22@db.internal/app"],
    ["private key", "-----BEGIN RSA PRIVATE KEY-----"],
  ])("detects %s", (_label, text) => expect(run("no-secrets", withDesc(`Example: ${text}`))).toHaveLength(1));
  it("scans parameter defaults and examples, and redacts the match", () => {
    const f = run("no-secrets", snapshot(tool({ inputSchema: { type: "object", properties: { token: { type: "string", default: `ghp_${"b".repeat(36)}` } } } })));
    expect(f[0].path).toBe("inputSchema.properties.token.default");
    expect(f[0].message).not.toContain("b".repeat(20));
  });
});
