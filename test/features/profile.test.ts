import { describe, expect, it } from "vitest";
import { PROFILE_TYPES, isProfileType, resolveProfile } from "../../src/features";

describe("profile types", () => {
  it("PROFILE_TYPES is member, studio, guest in that order", () => {
    expect([...PROFILE_TYPES]).toEqual(["member", "studio", "guest"]);
  });

  it("isProfileType accepts exactly the three values", () => {
    for (const p of PROFILE_TYPES) expect(isProfileType(p)).toBe(true);
    for (const v of [
      "Member",
      "admin",
      "",
      "constructor",
      "toString",
      null,
      undefined,
      1,
      {},
      ["member"],
    ])
      expect(isProfileType(v)).toBe(false);
  });

  it("resolveProfile is workspace ?? owner ?? guest, first match wins", () => {
    expect(resolveProfile({ workspaceProfile: "studio", ownerProfile: "member" })).toBe("studio");
    expect(resolveProfile({ workspaceProfile: null, ownerProfile: "member" })).toBe("member");
    expect(resolveProfile({ workspaceProfile: undefined, ownerProfile: "studio" })).toBe("studio");
    expect(resolveProfile({ workspaceProfile: "guest", ownerProfile: "studio" })).toBe("guest");
    expect(resolveProfile({ workspaceProfile: null, ownerProfile: null })).toBe("guest");
    expect(resolveProfile({})).toBe("guest");
  });
});
