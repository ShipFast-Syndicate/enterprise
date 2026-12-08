import { describe, expect, expectTypeOf, it } from "vitest";
import {
  isWorkspaceAvailable,
  resolveAllFeatures,
  resolveFeature,
  type FeatureCatalogue,
  type FeatureDecision,
  type FeatureSettings,
} from "../../src/features";

const catalogue = {
  "demo.ai": {
    group: "Writing",
    workspaceDefault: true,
    profileDefaults: { member: true, studio: true, guest: false },
  },
  "demo.queue": {
    group: "Publishing",
    workspaceDefault: true,
    profileDefaults: { member: true, studio: true, guest: true },
  },
  "demo.replies": {
    group: "Publishing",
    workspaceDefault: false,
    profileDefaults: { member: true, studio: true, guest: false },
  },
} satisfies FeatureCatalogue<"demo.ai" | "demo.queue" | "demo.replies">;
const wide: FeatureCatalogue<string> = catalogue;

type Key = keyof typeof catalogue;
const none: FeatureSettings<Key> = { workspace: {}, profile: {}, user: {} };
const noneWide: FeatureSettings<string> = { workspace: {}, profile: {}, user: {} };
const settings = (s: Partial<FeatureSettings<Key>>): FeatureSettings<Key> => ({ ...none, ...s });

const decision = (
  enabled: boolean,
  source: FeatureDecision["source"],
  inactiveOverride = false,
): FeatureDecision => ({ enabled, source, inactiveOverride });

describe("resolveFeature", () => {
  it("default: the profile default decides when no row exists", () => {
    expect(resolveFeature(catalogue, none, "member", "demo.ai")).toEqual(decision(true, "default"));
    expect(resolveFeature(catalogue, none, "guest", "demo.ai")).toEqual(decision(false, "default"));
  });

  it("a workspace row of false switches a default-on feature off for everyone", () => {
    const s = settings({ workspace: { "demo.ai": false } });
    expect(resolveFeature(catalogue, s, "member", "demo.ai")).toEqual(decision(false, "workspace"));
  });

  it("a workspace row of true makes a default-off feature available", () => {
    const s = settings({ workspace: { "demo.replies": true } });
    expect(resolveFeature(catalogue, s, "member", "demo.replies")).toEqual(
      decision(true, "default"),
    );
    expect(resolveFeature(catalogue, s, "guest", "demo.replies")).toEqual(
      decision(false, "default"),
    );
  });

  it("the workspace cap: unavailable stays off whatever the profile row and the user row say", () => {
    const on = settings({ profile: { "demo.replies": true }, user: { "demo.replies": true } });
    expect(resolveFeature(catalogue, on, "member", "demo.replies")).toEqual(
      decision(false, "workspace", true),
    );
    const off = settings({ profile: { "demo.replies": true }, user: { "demo.replies": false } });
    expect(resolveFeature(catalogue, off, "member", "demo.replies")).toEqual(
      decision(false, "workspace", false),
    );
    const noUser = settings({ profile: { "demo.replies": true }, user: {} });
    expect(resolveFeature(catalogue, noUser, "member", "demo.replies")).toEqual(
      decision(false, "workspace", false),
    );
  });

  it("a profile row beats the profile default, both ways", () => {
    expect(
      resolveFeature(catalogue, settings({ profile: { "demo.ai": true } }), "guest", "demo.ai"),
    ).toEqual(decision(true, "workspace-profile"));
    expect(
      resolveFeature(catalogue, settings({ profile: { "demo.ai": false } }), "member", "demo.ai"),
    ).toEqual(decision(false, "workspace-profile"));
  });

  it("a user override beats the profile row and the default, both ways", () => {
    expect(
      resolveFeature(catalogue, settings({ user: { "demo.ai": true } }), "guest", "demo.ai"),
    ).toEqual(decision(true, "user"));
    expect(
      resolveFeature(
        catalogue,
        settings({ profile: { "demo.ai": true }, user: { "demo.ai": false } }),
        "member",
        "demo.ai",
      ),
    ).toEqual(decision(false, "user"));
  });

  it("false is a value, not an absence (Review Focus 2)", () => {
    expect(
      resolveFeature(catalogue, settings({ workspace: { "demo.ai": false } }), "member", "demo.ai"),
    ).toEqual(decision(false, "workspace"));
    expect(
      resolveFeature(catalogue, settings({ profile: { "demo.ai": false } }), "member", "demo.ai"),
    ).toEqual(decision(false, "workspace-profile"));
    expect(
      resolveFeature(catalogue, settings({ user: { "demo.ai": false } }), "member", "demo.ai"),
    ).toEqual(decision(false, "user"));
    const undef = settings({ user: { "demo.ai": undefined }, profile: { "demo.ai": undefined } });
    expect(resolveFeature(catalogue, undef, "guest", "demo.ai")).toEqual(
      decision(false, "default"),
    );
  });

  it("an unknown key throws an Error naming the key, prototype names included (Review Focus 1)", () => {
    for (const key of ["demo.nope", "constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(() => resolveFeature(wide, noneWide, "member", key)).toThrow(key);
      expect(() => isWorkspaceAvailable(wide, {}, key)).toThrow(key);
    }
  });
});

describe("resolveAllFeatures", () => {
  it("rollout rule: a catalogue with every default on resolves everything on, from the default, for every profile", () => {
    const allOn = {
      a: {
        group: "g",
        workspaceDefault: true,
        profileDefaults: { member: true, studio: true, guest: true },
      },
      b: {
        group: "g",
        workspaceDefault: true,
        profileDefaults: { member: true, studio: true, guest: true },
      },
    } satisfies FeatureCatalogue<"a" | "b">;
    const empty: FeatureSettings<"a" | "b"> = { workspace: {}, profile: {}, user: {} };
    for (const p of ["member", "studio", "guest"] as const)
      expect(resolveAllFeatures(allOn, empty, p)).toEqual({
        a: decision(true, "default"),
        b: decision(true, "default"),
      });
  });

  it("returns exactly the catalogue keys, each equal to resolveFeature, and ignores stale rows (Review Focus 3)", () => {
    const stale: FeatureSettings<string> = {
      workspace: { "demo.removed": true },
      profile: {},
      user: { "demo.gone": true },
    };
    for (const p of ["member", "studio", "guest"] as const) {
      const result = resolveAllFeatures(wide, stale, p);
      expect(Object.keys(result)).toEqual(["demo.ai", "demo.queue", "demo.replies"]);
      for (const k of Object.keys(result))
        expect(result[k]).toEqual(resolveFeature(wide, stale, p, k));
    }
    expect(resolveAllFeatures({}, noneWide, "member")).toEqual({});
  });

  it("is typed by the catalogue keys", () => {
    expectTypeOf(resolveAllFeatures(catalogue, none, "member")).toEqualTypeOf<
      Record<"demo.ai" | "demo.queue" | "demo.replies", FeatureDecision>
    >();
  });
});

describe("isWorkspaceAvailable", () => {
  it("looks at level 1 only", () => {
    expect(isWorkspaceAvailable(catalogue, {}, "demo.ai")).toBe(true);
    expect(isWorkspaceAvailable(catalogue, {}, "demo.replies")).toBe(false);
    expect(isWorkspaceAvailable(catalogue, { "demo.ai": false }, "demo.ai")).toBe(false);
    expect(isWorkspaceAvailable(catalogue, { "demo.replies": true }, "demo.replies")).toBe(true);
  });
});
