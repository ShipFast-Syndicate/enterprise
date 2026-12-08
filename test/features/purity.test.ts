import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

describe("features purity", () => {
  it("src/features imports only relative modules", () => {
    const dir = fileURLToPath(new URL("../../src/features", import.meta.url));
    const files = readdirSync(dir).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThanOrEqual(3);
    for (const file of files) {
      const text = readFileSync(join(dir, file), "utf8");
      for (const match of text.matchAll(
        /(?:from\s+|import\s+|import\(\s*|require\(\s*)["']([^"']+)["']/g,
      ))
        expect(match[1], `${file} imports ${match[1]}`).toMatch(/^\.\//);
    }
  });
});
