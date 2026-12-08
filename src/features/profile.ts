// Profile types: what kind of person someone is inside a workspace. One
// studio-wide list, so the word means the same thing in every product.
//
// The database CHECK on `feature_profile_setting.profile` repeats this list
// (src/schema/sql/0005_product_features.sql); a test keeps the two equal.
export const PROFILE_TYPES = ["member", "studio", "guest"] as const;

export type ProfileType = (typeof PROFILE_TYPES)[number];

/** True only for one of the three profile types. Safe on any TEXT column value. */
export function isProfileType(value: unknown): value is ProfileType {
  return PROFILE_TYPES.some((profile) => profile === value);
}

/**
 * The profile a person acts under for one request: their profile in the
 * project's workspace, else their profile in the owner tenant (promoted
 * projects), else `guest` (a direct project member). First match wins.
 */
export function resolveProfile(input: {
  workspaceProfile?: ProfileType | null;
  ownerProfile?: ProfileType | null;
}): ProfileType {
  return input.workspaceProfile ?? input.ownerProfile ?? "guest";
}
