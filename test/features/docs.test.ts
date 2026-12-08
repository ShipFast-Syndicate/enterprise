import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string): string =>
  readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");

describe("product features documentation", () => {
  const readme = read("README.md");

  it("README has a Product features section between Entitlements and Quick start — client", () => {
    const entitlements = readme.indexOf("\n## Entitlements");
    const features = readme.indexOf("\n## Product features");
    const client = readme.indexOf("\n## Quick start — client");
    expect(entitlements).toBeGreaterThan(-1);
    expect(features).toBeGreaterThan(entitlements);
    expect(client).toBeGreaterThan(features);
  });

  it("README documents the entry point, the resolver, the tables and the flags", () => {
    for (const text of [
      "@alphabros/enterprise/features",
      "resolveFeature",
      "isWorkspaceAvailable",
      "feature_workspace_setting",
      "--product-features",
      "--from 0005",
      "productFeatureSchema",
      "docs/upgrading-to-1.4.md",
    ])
      expect(readme, text).toContain(text);
  });

  it("the Package layout table lists the features entry", () => {
    const row = readme
      .split("\n")
      .find((line) => /^\|.*@alphabros\/enterprise\/features/.test(line));
    expect(row).toBeDefined();
  });

  it("docs/upgrading-to-1.4.md exists and names the three commands", () => {
    const guide = read("docs/upgrading-to-1.4.md");
    for (const text of [
      "--from 0005",
      "--dialect pg --product-features",
      "verify --product-features",
    ])
      expect(guide, text).toContain(text);
  });
});
