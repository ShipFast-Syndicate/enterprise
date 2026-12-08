// Pure three-level resolver for product features. No database, no
// better-auth: it works in a product where enterprise is switched off.
//
// For a feature key:
//   1. the workspace has it (row ?? catalogue default), else OFF (the cap);
//   2. a user override wins, else the profile row, else the profile default.
//
// Not to be confused with the security entitlements (`Feature`, `FEATURES`,
// `requireFeature` in `/server`), which stay a separate layer.
import type { ProfileType } from "./profile";

export interface FeatureDefinition {
  group: string;
  /** Whether a workspace has the feature when nobody changed it. */
  workspaceDefault: boolean;
  /** Whether each profile type gets it when nobody changed it. */
  profileDefaults: Readonly<Record<ProfileType, boolean>>;
}

export type FeatureCatalogue<K extends string> = Readonly<Record<K, FeatureDefinition>>;

export interface FeatureSettings<K extends string> {
  /** Level 1 rows of this workspace. */
  workspace: Partial<Record<K, boolean>>;
  /** Level 2 rows: this workspace, the subject's profile. */
  profile: Partial<Record<K, boolean>>;
  /** Level 3 rows: this workspace, the subject. */
  user: Partial<Record<K, boolean>>;
}

export type FeatureSource = "workspace" | "user" | "workspace-profile" | "default";

export interface FeatureDecision {
  enabled: boolean;
  source: FeatureSource;
  /** A stored user override of `true` that the workspace cap makes ineffective. */
  inactiveOverride: boolean;
}

function definitionOf<K extends string>(catalogue: FeatureCatalogue<K>, key: K): FeatureDefinition {
  // Own properties only: "constructor" or "__proto__" must not resolve from the prototype chain.
  if (!Object.hasOwn(catalogue, key)) throw new Error(`Unknown feature key "${key}"`);
  return catalogue[key];
}

// A settings row is an own property holding a boolean; anything else is "no row".
function rowOf<K extends string>(rows: Partial<Record<K, boolean>>, key: K): boolean | undefined {
  if (!Object.hasOwn(rows, key)) return undefined;
  const value = rows[key];
  return typeof value === "boolean" ? value : undefined;
}

/** Level 1 only: what background jobs check. */
export function isWorkspaceAvailable<K extends string>(
  catalogue: FeatureCatalogue<K>,
  workspace: Partial<Record<K, boolean>>,
  key: K,
): boolean {
  const definition = definitionOf(catalogue, key);
  return rowOf(workspace, key) ?? definition.workspaceDefault;
}

export function resolveFeature<K extends string>(
  catalogue: FeatureCatalogue<K>,
  settings: FeatureSettings<K>,
  profile: ProfileType,
  key: K,
): FeatureDecision {
  const definition = definitionOf(catalogue, key);
  const userOverride = rowOf(settings.user, key);
  if (!(rowOf(settings.workspace, key) ?? definition.workspaceDefault))
    return { enabled: false, source: "workspace", inactiveOverride: userOverride === true };
  if (userOverride !== undefined)
    return { enabled: userOverride, source: "user", inactiveOverride: false };
  const profileRow = rowOf(settings.profile, key);
  if (profileRow !== undefined)
    return { enabled: profileRow, source: "workspace-profile", inactiveOverride: false };
  return {
    enabled: definition.profileDefaults[profile],
    source: "default",
    inactiveOverride: false,
  };
}

/** Exactly the catalogue's keys; rows for keys not in the catalogue are ignored. */
export function resolveAllFeatures<K extends string>(
  catalogue: FeatureCatalogue<K>,
  settings: FeatureSettings<K>,
  profile: ProfileType,
): Record<K, FeatureDecision> {
  const result: Partial<Record<K, FeatureDecision>> = {};
  // Object.keys loses the key union; the catalogue's own keys are K by construction.
  for (const key of Object.keys(catalogue) as K[])
    result[key] = resolveFeature(catalogue, settings, profile, key);
  return result as Record<K, FeatureDecision>;
}
