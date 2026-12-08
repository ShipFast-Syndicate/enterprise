import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as server from "../../src/server";

const root = new URL("../../", import.meta.url);
const read = (path: string): string => readFileSync(new URL(path, root), "utf8");

describe("@alphabros/enterprise/features package surface", () => {
  it("exports ./features next to the unchanged entries", () => {
    const pkg = JSON.parse(read("package.json")) as { exports: Record<string, unknown> };
    expect(pkg.exports["./features"]).toEqual({
      types: "./dist/features/index.d.ts",
      import: "./dist/features/index.js",
    });
    expect(Object.keys(pkg.exports)).toEqual([
      "./server",
      "./schema",
      "./schema/pg",
      "./client",
      "./portal",
      "./features",
      "./package.json",
    ]);
  });

  it("tsup builds the features entry", () => {
    expect(read("tsup.config.ts")).toContain('"features/index": "src/features/index.ts"');
  });

  it("the entitlement Feature list is untouched and /server does not export the resolver", () => {
    expect(server.FEATURES).toEqual([
      "sso",
      "scim",
      "audit_log",
      "enforce_2fa",
      "api_keys",
      "teams",
    ]);
    expect("resolveFeature" in server).toBe(false);
    expect("PROFILE_TYPES" in server).toBe(false);
  });
});
