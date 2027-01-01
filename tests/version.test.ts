import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const read = (rel: string) => readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), "utf8");

describe("version", () => {
  const pkg = JSON.parse(read("package.json")).version as string;

  it.each(["src/cli.ts", "src/reporters/sarif.ts", "src/snapshot.ts"])("%s matches package.json", (file) => {
    expect(read(file)).toMatch(new RegExp(`const VERSION = "${pkg.replace(/\./g, "\\.")}";`));
  });

  it("has a CHANGELOG entry", () => {
    expect(read("CHANGELOG.md")).toContain(`## ${pkg}`);
  });
});
