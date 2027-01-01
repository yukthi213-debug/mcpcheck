import { describe, expect, it } from "vitest";
import { isPlaceholder } from "../src/rules/no-secrets.js";
import { verify } from "../scripts/verify-secrets.js";

// Random keys in 39 providers' formats, in descriptions, defaults and examples; see scripts/verify-secrets.ts.
describe("secret detection stress test", () => {
  const v = verify(3);
  it("catches every credential format at least most of the time", () => {
    for (const s of v.secrets) expect(s.caught, s.name).toBeGreaterThan(0);
    expect(v.secrets.filter((s) => s.caught === s.total).length).toBeGreaterThanOrEqual(37);
  });
  it("flags none of the legitimate look-alikes", () => {
    expect(v.benign.filter((b) => b.hits.length).map((b) => b.name)).toEqual([]);
  });
  it("treats documentation placeholders as placeholders", () => {
    expect(isPlaceholder("AKIAIOSFODNN7EXAMPLE")).toBe(true);
    expect(isPlaceholder("postgres://user:password@localhost:5432/db")).toBe(true);
    expect(isPlaceholder("sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxx")).toBe(true);
    expect(isPlaceholder("postgres://app:q8Zr2LmP4xTa@db:5432/prod")).toBe(false);
  });
});
